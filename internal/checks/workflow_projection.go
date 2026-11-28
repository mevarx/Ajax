package checks

import "gopkg.in/yaml.v3"

// PermissionDeclaration exposes only fixed classifications and source locations.
// It must not carry repository-controlled keys, values, or step content.
type PermissionDeclaration struct {
	Line  int
	Job   bool
	Class string
}

// WorkflowPermissions projects explicit workflow- and job-level declarations.
// It does not infer effective permissions from external repository settings.
func WorkflowPermissions(content []byte) ([]PermissionDeclaration, error) {
	root, err := parseYAML(content)
	if err != nil {
		return nil, err
	}
	workflow, err := asMapping(root)
	if err != nil {
		return nil, err
	}
	var out []PermissionDeclaration
	add := func(m *yamlMapping, job bool) error {
		n, ok := m.get("permissions")
		if !ok {
			return nil
		}
		if err := checkPermissions(n, &collector{}); err != nil {
			return err
		}
		class := "permissions: explicit map"
		if n.Kind == yaml.ScalarNode {
			class = "permissions: read-all"
			if n.Value == "write-all" {
				class = "permissions: write-all"
			}
		}
		out = append(out, PermissionDeclaration{Line: n.Line, Job: job, Class: class})
		return nil
	}
	if err := add(workflow, false); err != nil {
		return out, err
	}
	n, ok := workflow.get("jobs")
	if !ok {
		return out, errMalformed
	}
	jobs, err := asMapping(n)
	if err != nil {
		return out, err
	}
	if len(jobs.order) == 0 {
		return out, errMalformed
	}
	for _, id := range jobs.order {
		job, err := asMapping(jobs.values[id])
		if err != nil {
			return out, err
		}
		if err := add(job, true); err != nil {
			return out, err
		}
	}
	return out, nil
}
