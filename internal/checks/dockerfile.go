package checks

import (
	"bytes"
	"regexp"
	"strings"
)

var pipeShellRe = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh|dash)\b`)

func isDockerfilePath(base string) bool {
	return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile")
}

func inspectDockerfile(content []byte, c *collector) error {
	lines := bytes.Split(content, []byte{'\n'})
	if len(lines) > maxLines {
		return errLimit
	}
	stages := map[string]bool{}
	var logical strings.Builder
	logicalStart := 0
	flush := func() error {
		if logical.Len() == 0 {
			return nil
		}
		stmt := strings.TrimSpace(logical.String())
		line := logicalStart
		logical.Reset()
		logicalStart = 0
		return checkDockerfileStatement(stmt, line, stages, c)
	}

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(strings.TrimSuffix(string(raw), "\r"))
		if logical.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			logicalStart = lineNum
		}
		if strings.HasSuffix(trimmed, `\`) {
			logical.WriteString(strings.TrimSuffix(trimmed, `\`))
			logical.WriteByte(' ')
			continue
		}
		logical.WriteString(trimmed)
		if err := flush(); err != nil {
			return err
		}
	}
	return flush()
}

func checkDockerfileStatement(stmt string, line int, stages map[string]bool, c *collector) error {
	fields := strings.Fields(stmt)
	if len(fields) == 0 {
		return nil
	}
	switch strings.ToUpper(fields[0]) {
	case "FROM":
		image, alias := parseDockerfileFrom(fields[1:])
		if image == "" {
			return errMalformed
		}
		if alias != "" {
			stages[strings.ToLower(alias)] = true
		}
		lower := strings.ToLower(image)
		if lower == "scratch" || stages[lower] || strings.Contains(image, "$") {
			return nil
		}
		if !pinnedContainer(image) {
			return c.add(ruleContainerUnpinnedBaseImage, line)
		}
	case "RUN":
		if pipeShellRe.MatchString(stmt) {
			return c.add(ruleContainerDownloadExec, line)
		}
	}
	return nil
}

func parseDockerfileFrom(args []string) (image, alias string) {
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "--") {
			continue
		}
		image = args[i]
		if i+2 < len(args) && strings.EqualFold(args[i+1], "AS") {
			alias = args[i+2]
		}
		return image, alias
	}
	return "", ""
}
