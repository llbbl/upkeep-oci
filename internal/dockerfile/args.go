package dockerfile

import (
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

type arguments struct {
	values map[string]argument
	lex    *shell.Lex
	escape rune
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

func (v *arguments) expand(raw string) (argument, error) {
	env := make([]string, 0, len(v.values))
	for key, value := range v.values {
		env = append(env, key+"="+value.text)
	}
	text, _, err := v.lex.ProcessWord(raw, shell.EnvsFromSlice(env))
	if err != nil {
		return argument{}, err
	}
	missing := v.dependencies(raw)
	if len(missing) > 0 {
		text = raw
	}
	return argument{text: text, missing: missing}, nil
}

// The shell lexer reports even unset variables protected by a fallback and evaluates unused
// operands. Track dependencies of the selected operand separately to avoid false unresolved results.
func (v *arguments) dependencies(raw string) []string {
	var missing []string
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
			if len(value.missing) > 0 {
				missing = append(missing, value.missing...)
			}
			set := found && value.text != ""
			if (raw[end+1] == '-' && !set) || (raw[end+1] == '+' && set) {
				missing = append(missing, v.dependencies(raw[end+2:stop])...)
			}
			i = stop
			continue
		}
		if !found {
			missing = append(missing, name)
		} else {
			missing = append(missing, value.missing...)
		}
		i = end - 1
	}
	return missing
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
