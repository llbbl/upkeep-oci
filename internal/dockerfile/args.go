package dockerfile

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

type argument struct {
	text    string
	missing []string
}

// A Dockerfile can chain ARGs that double each other, so each expansion is charged its largest possible
// result before it runs. maxValue limits what one expansion reads and what the inside of one substitution
// can build, and maxTotal limits what a whole file can build.
const (
	maxValue      = 64 << 10
	maxTotal      = 4 << 20
	maxUnresolved = 1024
)

type arguments struct {
	values map[string]argument
	lex    *shell.Lex
	escape rune
	total  int64
}

func (v *arguments) declare(cmd *instructions.ArgCommand) error {
	for _, arg := range cmd.Args {
		if arg.Value == nil {
			continue
		}
		value, err := v.expand(*arg.Value)
		if err != nil {
			return err
		}
		v.values[arg.Key] = value
	}
	return nil
}

func (v *arguments) Get(key string) (string, bool) {
	value, ok := v.values[key]
	return value.text, ok
}

func (v *arguments) Keys() []string { return slices.Collect(maps.Keys(v.values)) }

func (v *arguments) expand(raw string) (argument, error) {
	read, size := v.bound(raw)
	if read > maxValue {
		return argument{}, errors.New("variable expansion exceeds 64 KiB")
	}
	if err := v.charge(size); err != nil {
		return argument{}, err
	}
	text, _, err := v.lex.ProcessWord(raw, v)
	if err != nil {
		return argument{}, err
	}
	names := map[string]struct{}{}
	v.dependencies(raw, names)
	if len(names) > maxUnresolved {
		return argument{}, errors.New("more than 1024 unresolved variables in one value")
	}
	missing := slices.Sorted(maps.Keys(names))
	if len(missing) > 0 {
		text = raw
	}
	// The names of unresolved variables are kept with each value, so they count as well.
	if err := v.charge(16 * int64(len(missing))); err != nil {
		return argument{}, err
	}
	return argument{text: text, missing: missing}, nil
}

// Every expansion counts, not only ARG values, because each result is kept.
func (v *arguments) charge(size int64) error {
	if v.total += size; v.total > maxTotal {
		return errors.New("variable expansions exceed 4 MiB in total")
	}
	return nil
}

// substitution is one "${name...}" the scan is inside. matches is set when the form holds a pattern, and
// pattern until the "/" that ends a replacement's pattern, because a "}" before it does not close the form.
type substitution struct {
	value, inner          int64
	all, pattern, matches bool
}

// bound returns how many bytes expanding raw reads, counting each value it names, and the most bytes the
// lexer can build from them. The first is over maxValue when a pattern could grow past it, and past
// maxTotal the second only says that the limit is exceeded.
func (v *arguments) bound(raw string) (read, size int64) {
	if len(raw) > maxValue {
		return maxValue + 1, maxTotal + 1
	}
	// A quote inside a substitution can hide a closing brace from this scan. After one, every open
	// substitution is taken to run to the end of the word, which only raises the bound.
	closable := true
	stack := []substitution{{}}
	read = int64(len(raw))
	closeTop := func() {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		// A pattern is compiled as a regular expression, which costs far more memory than its length, so
		// nothing inside a form that holds one may grow past the limit for one expansion.
		if top.matches && top.inner > maxValue {
			read = maxValue + 1
		}
		size := top.value + top.inner
		if top.all {
			// Replacing every match emits the replacement at most once per byte of the value and once more,
			// and a "$0" in the replacement costs two bytes for each match it repeats.
			size = (top.value + 1) * (top.inner + 1)
		}
		parent := &stack[len(stack)-1]
		parent.inner = min(parent.inner+size, maxTotal+1)
	}
	for i := 0; i < len(raw); i++ {
		top := &stack[len(stack)-1]
		top.inner++
		escaped := i > 0 && (raw[i-1] == '\\' || rune(raw[i-1]) == v.escape)
		switch {
		case raw[i] == '$':
			start := i + 1
			braced := start < len(raw) && raw[start] == '{'
			if braced {
				start++
			}
			end, outer := start+nameLength(raw[start:]), len(stack)-1
			value := int64(len(v.values[raw[start:end]].text))
			read += value
			if !braced {
				top.inner += value
			} else {
				all, replace := strings.HasPrefix(raw[end:], "//"), strings.HasPrefix(raw[end:], "/")
				if all {
					end += 2
				} else if replace {
					end++
				}
				matches := replace || strings.HasPrefix(raw[end:], "#") || strings.HasPrefix(raw[end:], "%")
				stack = append(stack, substitution{value: value, all: all, pattern: replace, matches: matches})
			}
			stack[outer].inner += int64(end - i - 1)
			i = end - 1
		case (raw[i] == '\'' || raw[i] == '"') && len(stack) > 1:
			closable = false
		case raw[i] == '/' && top.pattern && !escaped:
			top.pattern = false
		case raw[i] == '}' && closable && len(stack) > 1 && !top.pattern && !escaped:
			closeTop()
		}
	}
	for len(stack) > 1 {
		closeTop()
	}
	return read, stack[0].inner
}

// nameLength follows the lexer's rule for where a variable name ends, so the scan looks up the value the
// lexer will: a leading digit takes only digits, and a special parameter is one character.
func nameLength(s string) int {
	n := 0
	for n < len(s) {
		r, width := utf8.DecodeRuneInString(s[n:])
		if n == 0 && unicode.IsDigit(r) {
			for n < len(s) {
				if r, width = utf8.DecodeRuneInString(s[n:]); !unicode.IsDigit(r) {
					break
				}
				n += width
			}
			return n
		}
		if n == 0 && strings.ContainsRune("@*#?-$!", r) {
			return width
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			break
		}
		n += width
	}
	return n
}

// The shell lexer reports even unset variables protected by a fallback and evaluates unused
// operands. Track dependencies of the selected operand separately to avoid false unresolved results.
func (v *arguments) dependencies(raw string, missing map[string]struct{}) {
	var quote byte
	for i := 0; i < len(raw); i++ {
		if rune(raw[i]) == v.escape && quote != '\'' {
			i++
			continue
		}
		if raw[i] == '\'' || raw[i] == '"' {
			switch quote {
			case raw[i]:
				quote = 0
			case 0:
				quote = raw[i]
			}
			continue
		}
		if raw[i] != '$' || quote == '\'' {
			continue
		}
		start := i + 1
		braced := start < len(raw) && raw[start] == '{'
		if braced {
			start++
		}
		end := start
		for end < len(raw) {
			r, width := utf8.DecodeRuneInString(raw[end:])
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
				break
			}
			end += width
		}
		if end == start {
			continue
		}
		name := raw[start:end]
		value, found := v.values[name]
		if braced && end+1 < len(raw) && raw[end] == ':' && (raw[end+1] == '-' || raw[end+1] == '+') {
			stop := closingBrace(raw, end+2, v.escape)
			if stop < 0 {
				continue // The shell lexer returns the syntax error before this pass.
			}
			for _, inherited := range value.missing {
				missing[inherited] = struct{}{}
			}
			set := found && value.text != ""
			if (raw[end+1] == '-' && !set) || (raw[end+1] == '+' && set) {
				v.dependencies(raw[end+2:stop], missing)
			}
			i = stop
			continue
		}
		if !found {
			missing[name] = struct{}{}
		} else {
			for _, inherited := range value.missing {
				missing[inherited] = struct{}{}
			}
		}
		i = end - 1
	}
}

func closingBrace(raw string, start int, escape rune) int {
	quotes := []byte{0}
	for i := start; i < len(raw); i++ {
		quote := &quotes[len(quotes)-1]
		if rune(raw[i]) == escape && *quote != '\'' {
			i++
			continue
		}
		if raw[i] == '\'' || raw[i] == '"' {
			switch *quote {
			case raw[i]:
				*quote = 0
			case 0:
				*quote = raw[i]
			}
			continue
		}
		if *quote == '\'' {
			continue
		}
		if strings.HasPrefix(raw[i:], "${") {
			quotes = append(quotes, 0)
			i++
		} else if raw[i] == '}' && *quote == 0 {
			quotes = quotes[:len(quotes)-1]
			if len(quotes) == 0 {
				return i
			}
		}
	}
	return -1
}
