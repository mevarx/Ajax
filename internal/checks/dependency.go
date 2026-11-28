package checks

import (
	"encoding/base64"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

// inspectDependency applies offline hygiene rules to Go module metadata.
// A successful parse always returns ErrAdvisoryCoverage because this package
// has no trusted offline vulnerability feed and must not imply advisory
// coverage.
func inspectDependency(filePath string, content []byte, c *collector) error {
	if baseName(filePath) == "go.sum" {
		return inspectGoSum(content)
	}
	return inspectGoMod(content, c)
}

func inspectGoMod(content []byte, c *collector) error {
	if lineCount(content) > maxLines {
		return errLimit
	}
	file, err := modfile.Parse("go.mod", content, nil)
	if err != nil || file == nil || file.Module == nil {
		return errMalformed
	}
	if err := module.CheckImportPath(file.Module.Mod.Path); err != nil {
		return errMalformed
	}
	for _, replace := range file.Replace {
		if replace == nil || replace.Syntax == nil {
			return errMalformed
		}
		rule := ruleDependencyRemoteReplace
		if replace.New.Version == "" {
			rule = ruleDependencyLocalReplace
		}
		if err := c.add(rule, replace.Syntax.Start.Line); err != nil {
			return err
		}
	}
	for _, exclude := range file.Exclude {
		if exclude == nil || exclude.Syntax == nil {
			return errMalformed
		}
		if err := c.add(ruleDependencyExclude, exclude.Syntax.Start.Line); err != nil {
			return err
		}
	}
	return ErrAdvisoryCoverage
}

// inspectGoSum validates the structural integrity of go.sum entries. It does
// not claim that a module version is safe; hashes are checked for shape, not
// authenticity (authenticity requires a trusted go.sum baseline).
func inspectGoSum(content []byte) error {
	if lineCount(content) > maxLines {
		return errLimit
	}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return errMalformed
		}
		modPath, version, hash := fields[0], fields[1], fields[2]
		if err := module.CheckPath(modPath); err != nil {
			return errMalformed
		}
		baseVersion := strings.TrimSuffix(version, "/go.mod")
		if err := module.Check(modPath, baseVersion); err != nil {
			return errMalformed
		}
		if !strings.HasPrefix(hash, "h1:") {
			if looksLikeOtherHash(hash) {
				return errUnsupported
			}
			return errMalformed
		}
		digest, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hash, "h1:"))
		if err != nil || len(digest) != 32 {
			return errMalformed
		}
	}
	return ErrAdvisoryCoverage
}

func looksLikeOtherHash(hash string) bool {
	return len(hash) > 2 && hash[0] == 'h' && hash[1] >= '0' && hash[1] <= '9' && hash[2] == ':'
}
