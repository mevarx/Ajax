package checks

import (
	"strings"

	"gopkg.in/yaml.v3"
)

func inspectWorkflow(filePath string, content []byte, c *collector) error {
	root, err := parseYAML(content)
	if err != nil {
		return err
	}
	if isActionManifestPath(normalizePath(filePath)) {
		return inspectActionManifest(root, c)
	}
	workflow, err := asMapping(root)
	if err != nil {
		return err
	}

	triggers, ok := workflow.get("on")
	if !ok {
		return errMalformed
	}
	if err := checkTriggers(triggers, c); err != nil {
		return err
	}

	if permissions, ok := workflow.get("permissions"); ok {
		if err := checkPermissions(permissions, c); err != nil {
			return err
		}
	} else if err := c.add(ruleWorkflowPermissionsGap, 1); err != nil {
		return err
	}

	jobsNode, ok := workflow.get("jobs")
	if !ok || jobsNode.Kind != yaml.MappingNode {
		return errMalformed
	}
	jobs, err := asMapping(jobsNode)
	if err != nil {
		return err
	}
	if len(jobs.order) == 0 {
		return errMalformed
	}
	for _, id := range jobs.order {
		if err := checkJob(jobs.values[id], c); err != nil {
			return err
		}
	}
	return nil
}

func checkTriggers(node *yaml.Node, c *collector) error {
	seen := make(map[string]bool)
	record := func(name string, line int) error {
		switch name {
		case "pull_request_target", "workflow_run":
			if seen[name] {
				return nil
			}
			seen[name] = true
			return c.add(ruleWorkflowTrigger, line)
		default:
			return nil
		}
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Value == "" {
			return errMalformed
		}
		return record(node.Value, node.Line)
	case yaml.SequenceNode:
		if len(node.Content) == 0 {
			return errMalformed
		}
		for _, child := range node.Content {
			if child.Kind != yaml.ScalarNode || child.Value == "" {
				return errUnsupported
			}
			if err := record(child.Value, child.Line); err != nil {
				return err
			}
		}
		return nil
	case yaml.MappingNode:
		if len(node.Content) == 0 {
			return errMalformed
		}
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Value == "" {
				return errUnsupported
			}
			if err := record(key.Value, key.Line); err != nil {
				return err
			}
		}
		return nil
	default:
		return errUnsupported
	}
}

func checkPermissions(node *yaml.Node, c *collector) error {
	switch node.Kind {
	case yaml.ScalarNode:
		switch node.Value {
		case "write-all":
			return c.add(ruleWorkflowWriteAll, node.Line)
		case "read-all":
			return nil
		default:
			return errUnsupported
		}
	case yaml.MappingNode:
		for i := 0; i < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Kind != yaml.ScalarNode || key.Value == "" || value.Kind != yaml.ScalarNode {
				return errUnsupported
			}
			switch value.Value {
			case "read", "none":
			case "write":
				if err := c.add(ruleWorkflowWriteScope, key.Line); err != nil {
					return err
				}
			default:
				return errUnsupported
			}
		}
		return nil
	default:
		return errUnsupported
	}
}

func checkJob(node *yaml.Node, c *collector) error {
	job, err := asMapping(node)
	if err != nil {
		return err
	}
	if permissions, ok := job.get("permissions"); ok {
		if err := checkPermissions(permissions, c); err != nil {
			return err
		}
	}

	uses, hasUses := job.get("uses")
	steps, hasSteps := job.get("steps")
	if hasUses && hasSteps {
		return errUnsupported
	}
	if !hasUses && !hasSteps {
		return errMalformed
	}
	if hasUses {
		if uses.Kind != yaml.ScalarNode {
			return errUnsupported
		}
		if err := checkActionUse(uses.Value, uses.Line, false, c); err != nil {
			return err
		}
		if _, ok := job.get("runs-on"); ok {
			return errUnsupported
		}
		if err := checkJobSecrets(job, c); err != nil {
			return err
		}
		return nil
	}

	runsOn, ok := job.get("runs-on")
	if !ok {
		return errMalformed
	}
	if err := checkRunsOn(runsOn, c); err != nil {
		return err
	}
	if container, ok := job.get("container"); ok {
		if err := checkContainer(container, c); err != nil {
			return err
		}
	}
	if services, ok := job.get("services"); ok {
		if err := checkServices(services, c); err != nil {
			return err
		}
	}
	return checkSteps(steps, c)
}

func checkJobSecrets(job *yamlMapping, c *collector) error {
	secrets, ok := job.get("secrets")
	if !ok {
		return nil
	}
	if secrets.Kind == yaml.ScalarNode {
		if secrets.Value == "inherit" {
			return c.add(ruleWorkflowSecretsInherit, secrets.Line)
		}
		return errUnsupported
	}
	if secrets.Kind == yaml.MappingNode {
		for i := 0; i < len(secrets.Content); i += 2 {
			if secrets.Content[i+1].Kind != yaml.ScalarNode {
				return errUnsupported
			}
		}
		return nil
	}
	return errUnsupported
}

func checkSteps(node *yaml.Node, c *collector) error {
	if node.Kind != yaml.SequenceNode || len(node.Content) == 0 {
		return errUnsupported
	}
	for _, step := range node.Content {
		mapping, err := asMapping(step)
		if err != nil {
			return err
		}
		uses, hasUses := mapping.get("uses")
		run, hasRun := mapping.get("run")
		if hasUses == hasRun {
			return errUnsupported
		}
		if hasUses {
			if uses.Kind != yaml.ScalarNode {
				return errUnsupported
			}
			if err := checkActionUse(uses.Value, uses.Line, true, c); err != nil {
				return err
			}
		}
		if hasRun {
			if run.Kind != yaml.ScalarNode || run.Value == "" {
				return errUnsupported
			}
			if hasScriptInjection(run.Value) {
				if err := c.add(ruleWorkflowScriptInjection, run.Line); err != nil {
					return err
				}
			}
		}
		if with, ok := mapping.get("with"); ok && with.Kind != yaml.MappingNode {
			return errUnsupported
		}
		if env, ok := mapping.get("env"); ok && env.Kind != yaml.MappingNode {
			return errUnsupported
		}
	}
	return nil
}

func checkActionUse(value string, line int, dockerAllowed bool, c *collector) error {
	use := strings.TrimSpace(value)
	if use == "" || strings.ContainsAny(use, " \t\r\n") {
		return errUnsupported
	}
	if strings.Contains(use, "${{") || strings.Contains(use, "}}") {
		return errUnsupported
	}
	if strings.HasPrefix(use, "./") {
		if !safeLocalActionUse(use) {
			return errUnsupported
		}
		return nil
	}
	if strings.HasPrefix(use, "docker://") {
		if !dockerAllowed {
			return errUnsupported
		}
		if pinnedContainer(strings.TrimPrefix(use, "docker://")) {
			return nil
		}
		return c.add(ruleWorkflowUnpinnedImage, line)
	}
	at := strings.LastIndexByte(use, '@')
	if at <= 0 || at == len(use)-1 {
		return c.add(ruleWorkflowUnpinnedAction, line)
	}
	if isCommitRef(use[at+1:]) {
		return nil
	}
	return c.add(ruleWorkflowUnpinnedAction, line)
}

func safeLocalActionUse(use string) bool {
	if strings.Contains(use, `\`) {
		return false
	}
	for _, segment := range strings.Split(strings.TrimPrefix(use, "./"), "/") {
		if segment == ".." {
			return false
		}
	}
	return true
}

func isCommitRef(ref string) bool {
	if len(ref) != 40 && len(ref) != 64 {
		return false
	}
	for i := 0; i < len(ref); i++ {
		ch := ref[i]
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F') {
			return false
		}
	}
	return true
}

func pinnedContainer(image string) bool {
	at := strings.LastIndexByte(image, '@')
	if at <= 0 || at == len(image)-1 {
		return false
	}
	digest := image[at+1:]
	const prefix = "sha256:"
	if !strings.HasPrefix(digest, prefix) {
		return false
	}
	return isCommitRef(digest[len(prefix):]) && len(digest[len(prefix):]) == 64
}

func checkRunsOn(node *yaml.Node, c *collector) error {
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Value == "" {
			return errUnsupported
		}
		if strings.Contains(node.Value, "${{") {
			return nil
		}
		if node.Value == "self-hosted" {
			return c.add(ruleWorkflowSelfHosted, node.Line)
		}
		return nil
	case yaml.SequenceNode:
		for _, label := range node.Content {
			if label.Kind != yaml.ScalarNode {
				return errUnsupported
			}
			if label.Value == "self-hosted" {
				return c.add(ruleWorkflowSelfHosted, label.Line)
			}
		}
		return nil
	case yaml.MappingNode:
		mapping, err := asMapping(node)
		if err != nil {
			return err
		}
		if labels, ok := mapping.get("labels"); ok {
			if labels.Kind == yaml.MappingNode {
				return errUnsupported
			}
			return checkRunsOn(labels, c)
		}
		return nil
	default:
		return errUnsupported
	}
}

func checkContainer(node *yaml.Node, c *collector) error {
	image, err := containerImage(node)
	if err != nil {
		return err
	}
	if err := checkPinnedImage(image, c); err != nil {
		return err
	}
	if node.Kind == yaml.MappingNode {
		mapping, err := asMapping(node)
		if err != nil {
			return err
		}
		return checkContainerOptions(mapping, c)
	}
	return nil
}

func containerImage(node *yaml.Node) (*yaml.Node, error) {
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Value == "" {
			return nil, errUnsupported
		}
		return node, nil
	case yaml.MappingNode:
		mapping, err := asMapping(node)
		if err != nil {
			return nil, err
		}
		image, ok := mapping.get("image")
		if !ok || image.Kind != yaml.ScalarNode || image.Value == "" {
			return nil, errMalformed
		}
		return image, nil
	default:
		return nil, errUnsupported
	}
}

func checkPinnedImage(image *yaml.Node, c *collector) error {
	if image.Kind != yaml.ScalarNode || image.Value == "" {
		return errUnsupported
	}
	if strings.Contains(image.Value, "${{") {
		return nil
	}
	if strings.ContainsAny(image.Value, " \t\r\n") {
		return errUnsupported
	}
	if pinnedContainer(image.Value) {
		return nil
	}
	return c.add(ruleWorkflowUnpinnedImage, image.Line)
}

func checkServices(node *yaml.Node, c *collector) error {
	services, err := asMapping(node)
	if err != nil {
		return err
	}
	for _, name := range services.order {
		service := services.values[name]
		if service.Kind != yaml.MappingNode {
			return errUnsupported
		}
		image, err := containerImage(service)
		if err != nil {
			return err
		}
		if err := checkPinnedImage(image, c); err != nil {
			return err
		}
		if service.Kind == yaml.MappingNode {
			mapping, err := asMapping(service)
			if err != nil {
				return err
			}
			if err := checkContainerOptions(mapping, c); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkContainerOptions(mapping *yamlMapping, c *collector) error {
	options, ok := mapping.get("options")
	if !ok {
		return nil
	}
	if options.Kind != yaml.ScalarNode {
		return errUnsupported
	}
	value := strings.ToLower(options.Value)
	if strings.Contains(value, "${{") {
		return nil
	}
	for _, marker := range []string{
		"--privileged",
		"--cap-add",
		"--network=host", "--network host",
		"--pid=host", "--pid host",
		"--ipc=host", "--ipc host",
		"--userns=host", "--userns host",
		"/var/run/docker.sock",
		"seccomp=unconfined", "apparmor=unconfined",
	} {
		if strings.Contains(value, marker) {
			return c.add(ruleWorkflowPrivileged, options.Line)
		}
	}
	return nil
}

func inspectActionManifest(root *yaml.Node, c *collector) error {
	manifest, err := asMapping(root)
	if err != nil {
		return err
	}
	runsNode, ok := manifest.get("runs")
	if !ok {
		return errMalformed
	}
	runs, err := asMapping(runsNode)
	if err != nil {
		return err
	}
	using, ok := runs.get("using")
	if !ok || using.Kind != yaml.ScalarNode || using.Value == "" {
		return errMalformed
	}
	switch {
	case using.Value == "composite":
		steps, ok := runs.get("steps")
		if !ok {
			return errMalformed
		}
		return checkSteps(steps, c)
	case using.Value == "docker":
		image, ok := runs.get("image")
		if !ok || image.Kind != yaml.ScalarNode || image.Value == "" {
			return errMalformed
		}
		if !strings.HasPrefix(image.Value, "docker://") {
			return nil
		}
		if pinnedContainer(strings.TrimPrefix(image.Value, "docker://")) {
			return nil
		}
		return c.add(ruleWorkflowUnpinnedImage, image.Line)
	case isNodeRuntime(using.Value):
		main, ok := runs.get("main")
		if !ok || main.Kind != yaml.ScalarNode || main.Value == "" {
			return errMalformed
		}
		return nil
	default:
		return errUnsupported
	}
}

func isNodeRuntime(using string) bool {
	if !strings.HasPrefix(using, "node") || len(using) == len("node") {
		return false
	}
	for i := len("node"); i < len(using); i++ {
		if using[i] < '0' || using[i] > '9' {
			return false
		}
	}
	return true
}

var untrustedEventContexts = []string{
	"github.event.issue.title",
	"github.event.issue.body",
	"github.event.pull_request.title",
	"github.event.pull_request.body",
	"github.event.comment.body",
	"github.event.review.body",
	"github.event.review_comment.body",
	"github.event.discussion.title",
	"github.event.discussion.body",
	"github.event.head_ref",
	"github.head_ref",
	"github.event.commits",
}

func hasScriptInjection(script string) bool {
	rest := script
	for {
		start := strings.Index(rest, "${{")
		if start < 0 {
			return false
		}
		rest = rest[start+3:]
		end := strings.Index(rest, "}}")
		if end < 0 {
			return false
		}
		expr := strings.ToLower(rest[:end])
		for _, ctx := range untrustedEventContexts {
			if strings.Contains(expr, ctx) {
				return true
			}
		}
		rest = rest[end+2:]
	}
}
