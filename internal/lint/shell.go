package lint

import (
	"errors"
	"strings"
	"unicode"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

func runCommands(run *instructions.RunCommand) [][]string {
	var result [][]string
	for _, command := range parsedCommands(run) {
		result = append(result, command.args)
	}
	return result
}

// maxRunLength is the longest RUN text that is checked. Every command in it is held at once, and
// 4 MiB of two-word commands needed about 250 MiB.
const maxRunLength = 256 << 10

type shellCommand struct {
	args     []string
	rawWords []string
	previous string
	shell    bool
}

func parsedCommands(run *instructions.RunCommand) []shellCommand {
	if !run.PrependShell {
		return []shellCommand{{args: run.CmdLine}}
	}
	// Inline scripts are not interpreted. Never expand variables or substitutions.
	if len(run.Files) > 0 {
		return nil
	}
	joined := strings.Join(run.CmdLine, " ")
	if len(joined) > maxRunLength {
		return nil
	}
	text := []rune(withoutComment(joined))
	if len(text) == 0 {
		return nil
	}
	for len(text) > 0 && unicode.IsSpace(text[len(text)-1]) {
		text = text[:len(text)-1]
	}
	var commands []shellCommand
	current := shellCommand{shell: true}
	redirect := false
	// The text is walked by position: copying what is left for every command made a long RUN quadratic.
	for start := 0; ; {
		for start < len(text) && unicode.IsSpace(text[start]) {
			start++
		}
		if start < len(text) && text[start] == '#' {
			break
		}
		args, position, err := shellWords(text, start)
		if err != nil {
			return nil
		}
		end := len(text)
		if position >= 0 {
			end = position
		}
		rawWords := rawShellWords(string(text[start:end]))
		if len(rawWords) != len(args) {
			rawWords = make([]string, len(args))
		}
		if redirect && len(args) > 0 {
			args = args[1:]
			rawWords = rawWords[1:]
		}
		current.args = append(current.args, args...)
		current.rawWords = append(current.rawWords, rawWords...)
		if position < 0 {
			commands = append(commands, normalized(current))
			break
		}
		remaining := text[position:]
		for len(remaining) > 1 && remaining[0] >= '0' && remaining[0] <= '9' {
			remaining = remaining[1:]
		}
		redirect = remaining[0] == '<' || remaining[0] == '>'
		operator := remaining[0]
		remaining = remaining[1:]
		separator := string(operator)
		if operator == '&' && len(remaining) > 0 && remaining[0] == '>' {
			redirect = true
			remaining = remaining[1:]
		}
		if len(remaining) > 0 && remaining[0] == operator {
			separator += string(operator)
			remaining = remaining[1:]
		}
		if redirect {
			if len(remaining) > 0 && remaining[0] == '&' {
				remaining = remaining[1:]
			}
		} else {
			commands = append(commands, normalized(current))
			current = shellCommand{previous: separator, shell: true}
		}
		if len(remaining) == 0 {
			break
		}
		start = len(text) - len(remaining)
	}
	return commands
}

// shellWords reads words from text[start:] up to the first unquoted operator and returns its index,
// or -1 at the end. It follows go-shellwords with expansion off, quirks included; that parser copies
// its buffer for every character, which made one long word or substitution quadratic.
func shellWords(text []rune, start int) ([]string, int, error) {
	args := []string{}
	var word strings.Builder
	var first, last rune
	write := func(r rune) {
		if word.Len() == 0 {
			first = r
		}
		last = r
		word.WriteRune(r)
	}
	var escaped, double, single, backtick, substitution, got bool
	position := -1
loop:
	for i := start; i < len(text); i++ {
		r := text[i]
		quoted := single || double || backtick || substitution
		switch {
		case escaped:
			escaped, got = false, true
			write(r)
			continue
		case r == '\\':
			if single {
				write(r)
			} else {
				escaped = true
			}
			continue
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			if quoted {
				write(r)
			} else if got {
				args = append(args, word.String())
				word.Reset()
				got = false
			}
			continue
		case r == '`' && !single && !double && !substitution:
			backtick = !backtick
		case r == ')' && !single && !double && !backtick:
			substitution = !substitution
		case r == '(' && !single && !double && !backtick:
			if substitution || word.Len() == 0 || last != '$' {
				return nil, -1, errors.New("invalid command line string")
			}
			substitution = true
			write(r)
			continue
		case r == '"' && !single && !substitution:
			got = got || double
			double = !double
			continue
		case r == '\'' && !double && !substitution:
			got = got || single
			single = !single
			continue
		case strings.ContainsRune(";&|<>", r) && !quoted:
			position = i
			// A descriptor before a redirection, as in 2>, is not a word.
			if r == '>' && word.Len() > 0 && first >= '0' && first <= '9' {
				position, got = i-1, false
			}
			break loop
		}
		got = true
		write(r)
	}
	if got {
		args = append(args, word.String())
	}
	if escaped || single || double || backtick || substitution {
		return nil, -1, errors.New("invalid command line string")
	}
	return args, position, nil
}

func normalized(command shellCommand) shellCommand {
	// Leading environment assignments do not change the command's argument boundaries.
	for len(command.args) > 0 && strings.Contains(command.args[0], "=") {
		command.args = command.args[1:]
		command.rawWords = command.rawWords[1:]
	}
	return command
}

func rawShellWords(text string) []string {
	lex := shell.NewLex('\\')
	lex.RawQuotes, lex.RawEscapes, lex.SkipUnsetEnv = true, true, true
	words, err := lex.ProcessWords(text, shell.EnvsFromSlice(nil))
	if err != nil {
		return nil
	}
	return words
}

func expandsGlob(word string) bool {
	var quote rune
	escaped := false
	for _, r := range word {
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '*' {
			return true
		}
		if r == '\'' || r == '"' || r == '`' {
			quote = r
		}
	}
	return false
}

func withoutComment(text string) string {
	var quote rune
	escaped, boundary := false, true
	for i, r := range text {
		if escaped {
			escaped, boundary = false, false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '#' && boundary {
			return text[:i]
		}
		if r == '\'' || r == '"' || r == '`' {
			quote = r
		}
		boundary = strings.ContainsRune(" \t\r\n;&|<>", r)
	}
	return text
}
