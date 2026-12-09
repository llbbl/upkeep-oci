package compose

import (
	"fmt"
	"slices"
	"strings"

	"github.com/compose-spec/compose-go/v2/template"
)

func interpolate(raw string, variables map[string]string) (string, []string, error) {
	missing := map[string]bool{}
	var expand func(string) (string, error)
	expand = func(text string) (string, error) {
		return template.SubstituteWithOptions(text, nil, template.WithoutLogging,
			template.WithReplacementFunction(func(token string, _ template.Mapping, _ *template.Config) (string, error) {
				if token == "$$" {
					return "$", nil
				}
				expr, rest := strings.TrimPrefix(token, "$"), ""
				if strings.HasPrefix(expr, "{") {
					depth, end := 0, -1
					for i, ch := range expr {
						if ch == '{' {
							depth++
						}
						if ch == '}' {
							depth--
							if depth == 0 {
								end = i
								break
							}
						}
					}
					if end < 0 {
						return "", fmt.Errorf("invalid interpolation %q", token)
					}
					expr, rest = expr[1:end], expr[end+1:]
				}
				name, operator, operand := expr, "", ""
				if i := strings.IndexAny(expr, ":-+?"); i >= 0 {
					name, operator = expr[:i], expr[i:i+1]
					if operator == ":" && i+1 < len(expr) {
						operator = expr[i : i+2]
					}
					operand = expr[i+len(operator):]
				}
				if name == "" {
					return "", fmt.Errorf("invalid interpolation %q", token)
				}
				value, set := variables[name]
				switch operator {
				case "-", ":-":
					if !set || (operator == ":-" && value == "") {
						var err error
						value, err = expand(operand)
						if err != nil {
							return "", err
						}
					}
				case "+", ":+":
					if set && (operator == "+" || value != "") {
						var err error
						value, err = expand(operand)
						if err != nil {
							return "", err
						}
					} else {
						value = ""
					}
				case "", "?", ":?":
					if !set || (operator == ":?" && value == "") {
						missing[name] = true
					}
				default:
					return "", fmt.Errorf("invalid interpolation %q", token)
				}
				suffix, err := expand(rest)
				return value + suffix, err
			}))
	}
	value, err := expand(raw)
	names := make([]string, 0, len(missing))
	for name := range missing {
		names = append(names, name)
	}
	slices.Sort(names)
	if len(names) != 0 {
		value = raw
	}
	return value, names, err
}
