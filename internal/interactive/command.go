package interactive

import (
	"fmt"
	"strings"
)

// ParseCommands converts a finding's CLICommand text into argument arrays.
//
// Commands are never run through a shell: resource names and tags are
// attacker-influenced strings, and interpolating them into `bash -c` would
// be command injection. Only the `aws` binary is allowed, shell
// metacharacters outside quotes are rejected, and each argument stays a
// single argv entry.
func ParseCommands(cliCommand string) ([][]string, error) {
	// Join line continuations first.
	joined := strings.ReplaceAll(cliCommand, "\\\n", " ")
	var commands [][]string
	for _, line := range strings.Split(joined, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		argv, err := tokenize(line)
		if err != nil {
			return nil, err
		}
		if len(argv) == 0 {
			continue
		}
		if argv[0] != "aws" {
			return nil, fmt.Errorf("refusing to run non-aws command %q", argv[0])
		}
		commands = append(commands, argv)
	}
	if len(commands) == 0 {
		return nil, fmt.Errorf("no executable aws command in finding")
	}
	return commands, nil
}

func tokenize(line string) ([]string, error) {
	var argv []string
	var cur strings.Builder
	inSingle, inDouble, escaped, hasToken := false, false, false, false
	flush := func() {
		if hasToken {
			argv = append(argv, cur.String())
			cur.Reset()
			hasToken = false
		}
	}
	for _, r := range line {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
			hasToken = true
		case r == '\\' && !inSingle:
			escaped = true
			hasToken = true
		case r == '\'' && !inDouble:
			inSingle = !inSingle
			hasToken = true
		case r == '"' && !inSingle:
			inDouble = !inDouble
			hasToken = true
		case (r == ' ' || r == '\t') && !inSingle && !inDouble:
			flush()
		case strings.ContainsRune(";&|<>`$\n", r) && !inSingle && !inDouble:
			return nil, fmt.Errorf("shell metacharacter %q is not allowed in fix commands", r)
		default:
			cur.WriteRune(r)
			hasToken = true
		}
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote in fix command")
	}
	flush()
	return argv, nil
}
