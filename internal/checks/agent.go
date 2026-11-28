package checks

import (
	"net/url"
	"strings"

	"gopkg.in/yaml.v3"
)

type agentKind uint8

const (
	agentUnknown agentKind = iota
	agentMCP
	agentClaudeSettings
	agentPlugin
	agentSkill
)

func agentKindForPath(filePath string) agentKind {
	segments := strings.Split(strings.ToLower(normalizePath(filePath)), "/")
	if len(segments) == 0 {
		return agentUnknown
	}
	base := segments[len(segments)-1]
	parent := ""
	if len(segments) > 1 {
		parent = segments[len(segments)-2]
	}
	switch base {
	case ".mcp.json", "claude_desktop_config.json", "mcp_config.json":
		return agentMCP
	case "mcp.json":
		return agentMCP
	case "settings.json", "settings.local.json":
		if parent == ".claude" {
			return agentClaudeSettings
		}
	case "plugin.json":
		if len(segments) == 1 || strings.HasSuffix(parent, "-plugin") {
			return agentPlugin
		}
	case "skill.md":
		return agentSkill
	}
	return agentUnknown
}

func inspectAgent(filePath string, content []byte, c *collector) error {
	kind := agentKindForPath(filePath)
	if kind == agentSkill {
		return checkSkillManifest(content, c)
	}
	root, err := decodeJSON(content)
	if err != nil {
		return err
	}
	if root.kind != jsonObject {
		return errUnsupported
	}
	switch kind {
	case agentMCP:
		return checkMCPConfig(root, c)
	case agentClaudeSettings:
		return checkClaudeSettings(root, c)
	case agentPlugin:
		return checkPluginManifest(root, c)
	default:
		return errUnsupported
	}
}

// checkSkillManifest inspects the bounded YAML frontmatter of a SKILL.md
// manifest. The Markdown body is treated as opaque data and is never parsed.
func checkSkillManifest(content []byte, c *collector) error {
	frontmatter, ok, err := splitFrontmatter(content)
	if err != nil || !ok {
		return err
	}
	node, err := parseYAML(frontmatter)
	if err != nil {
		return err
	}
	manifest, err := asMapping(node)
	if err != nil {
		return err
	}
	tools, hasHyphen := manifest.get("allowed-tools")
	toolsUnderscore, hasUnderscore := manifest.get("allowed_tools")
	if hasHyphen && hasUnderscore {
		return errUnsupported
	}
	if !hasHyphen {
		tools = toolsUnderscore
	}
	if tools == nil {
		return nil
	}
	switch tools.Kind {
	case yaml.ScalarNode:
		for _, entry := range splitToolList(tools.Value) {
			if err := checkAllowedTool(entry, tools.Line+1, c); err != nil {
				return err
			}
		}
		return nil
	case yaml.SequenceNode:
		for _, entry := range tools.Content {
			if entry.Kind != yaml.ScalarNode {
				return errUnsupported
			}
			for _, tool := range splitToolList(entry.Value) {
				if err := checkAllowedTool(tool, entry.Line+1, c); err != nil {
					return err
				}
			}
		}
		return nil
	default:
		return errUnsupported
	}
}

func checkAllowedTool(tool string, line int, c *collector) error {
	if unrestrictedBash(tool) {
		return c.add(ruleAgentUnrestrictedBash, line)
	}
	if wildcardMCP(tool) {
		return c.add(ruleAgentMCPWildcard, line)
	}
	return nil
}

func checkMCPConfig(root *jsonNode, c *collector) error {
	mcpServers, hasMCP := root.field("mcpServers")
	servers, hasServers := root.field("servers")
	if hasMCP && hasServers {
		return errUnsupported
	}
	node := mcpServers
	if !hasMCP {
		node = servers
	}
	if (!hasMCP && !hasServers) || node.kind != jsonObject {
		return errUnsupported
	}
	for _, name := range node.order {
		if err := checkMCPServer(node.objects[name], c); err != nil {
			return err
		}
	}
	return nil
}

func checkMCPServer(server *jsonNode, c *collector) error {
	if server.kind != jsonObject {
		return errUnsupported
	}
	command, hasCommand := server.field("command")
	args, hasArgs := server.field("args")
	remote, hasURL := server.field("url")

	if hasCommand && (command.kind != jsonString || strings.TrimSpace(command.text) == "") {
		return errUnsupported
	}
	if hasArgs {
		if args.kind != jsonArray {
			return errUnsupported
		}
		for _, arg := range args.array {
			if arg.kind != jsonString {
				return errUnsupported
			}
		}
	}
	if hasURL && (remote.kind != jsonString || strings.TrimSpace(remote.text) == "") {
		return errUnsupported
	}
	if hasCommand == hasURL {
		// A server must select exactly one transport.
		return errUnsupported
	}
	if env, ok := server.field("env"); ok {
		if env.kind != jsonObject {
			return errUnsupported
		}
		for _, key := range env.order {
			if env.objects[key].kind != jsonString {
				return errUnsupported
			}
		}
	}
	if headers, ok := server.field("headers"); ok {
		if headers.kind != jsonObject {
			return errUnsupported
		}
		for _, key := range headers.order {
			if headers.objects[key].kind != jsonString {
				return errUnsupported
			}
		}
	}
	if transport, ok := server.field("type"); ok && transport.kind != jsonString {
		return errUnsupported
	}

	if hasCommand {
		if err := checkMCPCommand(command, args, c); err != nil {
			return err
		}
	}
	if hasURL {
		if err := checkMCPURL(remote, c); err != nil {
			return err
		}
	}
	return nil
}

func checkMCPCommand(command, args *jsonNode, c *collector) error {
	fields := strings.Fields(command.text)
	if len(fields) == 0 {
		return errUnsupported
	}
	executable := executableBase(command.text)
	if !knownExecutable(executable) {
		executable = executableBase(fields[0])
	}
	// Scan both the array form and tokens already present in the command string.
	// A runner with a suspicious inline invocation is reported as a runner even
	// when its args array is empty; known shell wrappers are reported separately.
	if packageRunnerCommands[executable] && ((len(fields) > 1 && !(executable == "npm" && fields[1] == "install")) || len(fields) == 1) {
		if err := c.add(ruleAgentPackageRunner, command.line); err != nil {
			return err
		}
	}
	if downloadCommands[executable] {
		if err := c.add(ruleAgentDownloadExec, command.line); err != nil {
			return err
		}
	}
	if shellCommands[executable] {
		if err := c.add(ruleAgentShellWrapper, command.line); err != nil {
			return err
		}
	}
	if (executable == "bun" && (argsContain(args, "x") || fieldsToken(fields[1:], "x"))) ||
		(executable == "npm" && (argsContain(args, "exec") || argsContain(args, "x") || fieldsToken(fields[1:], "exec") || fieldsToken(fields[1:], "x"))) ||
		((executable == "yarn" || executable == "pnpm") && (argsContain(args, "dlx") || fieldsToken(fields[1:], "dlx"))) {
		if err := c.add(ruleAgentPackageRunner, command.line); err != nil {
			return err
		}
	}
	if executable == "docker" || executable == "podman" {
		image := dockerImageArg(args)
		if image == nil && (fieldsToken(fields[1:], "run") || fieldsToken(fields[1:], "create")) {
			image = inlineDockerImage(fields[1:])
		}
		if (argsContain(args, "run") || argsContain(args, "create") || fieldsToken(fields[1:], "run") || fieldsToken(fields[1:], "create")) && image != nil && !pinnedContainer(image.text) {
			if err := c.add(ruleAgentUnpinnedImage, image.line); err != nil {
				return err
			}
		}
	}
	for _, field := range fields[1:] {
		if dangerousFlag(field) {
			if err := c.add(ruleAgentDangerousFlag, command.line); err != nil {
				return err
			}
			break
		}
	}
	if args != nil {
		for _, arg := range args.array {
			if dangerousFlag(arg.text) {
				if err := c.add(ruleAgentDangerousFlag, arg.line); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}

func fieldsToken(fields []string, value string) bool {
	for _, f := range fields {
		if f == value {
			return true
		}
	}
	return false
}

func inlineDockerImage(fields []string) *jsonNode {
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "--entrypoint", "-e", "--env", "-v", "--volume", "-p", "--publish", "-w", "--workdir", "--name", "--network", "--user", "-u", "--label", "-l":
			i++
		case "--rm", "-it", "-i", "-t", "--detach", "-d", "--privileged", "--read-only":
			continue
		default:
			if !strings.HasPrefix(fields[i], "-") {
				return &jsonNode{text: fields[i]}
			}
		}
	}
	return nil
}

func dangerousFlag(value string) bool {
	name := value
	if index := strings.IndexByte(name, '='); index >= 0 {
		name = name[:index]
	}
	return dangerousFlags[strings.ToLower(name)]
}

func argsContain(args *jsonNode, want string) bool {
	if args == nil {
		return false
	}
	for _, arg := range args.array {
		if arg.text == want {
			return true
		}
	}
	return false
}

func dockerImageArg(args *jsonNode) *jsonNode {
	if args == nil {
		return nil
	}
	seenRun := false
	skipValue := false
	for _, arg := range args.array {
		value := arg.text
		if !seenRun {
			if value == "run" || value == "create" {
				seenRun = true
			}
			continue
		}
		if skipValue {
			skipValue = false
			continue
		}
		if value == "--" {
			continue
		}
		if strings.HasPrefix(value, "-") {
			if dockerOptionsWithValue[value] {
				skipValue = true
			}
			continue
		}
		return arg
	}
	return nil
}

func checkMCPURL(remote *jsonNode, c *collector) error {
	if strings.ContainsAny(remote.text, " \t\r\n") {
		return errUnsupported
	}
	parsed, err := url.Parse(remote.text)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return errUnsupported
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(parsed.Hostname())
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return nil
		}
		return c.add(ruleAgentInsecureURL, remote.line)
	default:
		return errUnsupported
	}
}

func checkClaudeSettings(root *jsonNode, c *collector) error {
	if permissions, ok := root.field("permissions"); ok {
		if permissions.kind != jsonObject {
			return errUnsupported
		}
		if mode, ok := permissions.field("defaultMode"); ok {
			if mode.kind != jsonString {
				return errUnsupported
			}
			switch mode.text {
			case "default", "acceptEdits", "plan":
			case "bypassPermissions":
				if err := c.add(ruleAgentBypassMode, mode.line); err != nil {
					return err
				}
			default:
				return errUnsupported
			}
		}
		for _, listName := range []string{"allow", "ask", "deny"} {
			list, ok := permissions.field(listName)
			if !ok {
				continue
			}
			if list.kind != jsonArray {
				return errUnsupported
			}
			for _, entry := range list.array {
				if entry.kind != jsonString {
					return errUnsupported
				}
				if listName != "allow" {
					continue
				}
				if unrestrictedBash(entry.text) {
					if err := c.add(ruleAgentUnrestrictedBash, entry.line); err != nil {
						return err
					}
				} else if wildcardMCP(entry.text) {
					if err := c.add(ruleAgentMCPWildcard, entry.line); err != nil {
						return err
					}
				}
			}
		}
	}

	if autoTrust, ok := root.field("enableAllProjectMcpServers"); ok {
		if autoTrust.kind != jsonBool {
			return errUnsupported
		}
		if autoTrust.text == "true" {
			if err := c.add(ruleAgentAutoTrustMCP, autoTrust.line); err != nil {
				return err
			}
		}
	}

	for _, key := range []string{"dangerouslySkipPermissions", "bypassPermissions"} {
		value, ok := root.field(key)
		if !ok {
			continue
		}
		if value.kind != jsonBool {
			return errUnsupported
		}
		if value.text == "true" {
			if err := c.add(ruleAgentBypassMode, value.line); err != nil {
				return err
			}
		}
	}

	if hooks, ok := root.field("hooks"); ok {
		switch hooks.kind {
		case jsonNull:
		case jsonObject:
			if len(hooks.order) > 0 {
				if err := c.add(ruleAgentProjectHooks, hooks.line); err != nil {
					return err
				}
			}
		default:
			return errUnsupported
		}
	}

	for _, key := range []string{"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport"} {
		value, ok := root.field(key)
		if !ok {
			continue
		}
		if value.kind != jsonString {
			return errUnsupported
		}
		if strings.TrimSpace(value.text) != "" {
			if err := c.add(ruleAgentCredentialHelper, value.line); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkPluginManifest(root *jsonNode, c *collector) error {
	if hooks, ok := root.field("hooks"); ok {
		switch hooks.kind {
		case jsonNull:
		case jsonObject:
			if len(hooks.order) > 0 {
				if err := c.add(ruleAgentProjectHooks, hooks.line); err != nil {
					return err
				}
			}
		case jsonString:
			if strings.TrimSpace(hooks.text) == "" {
				return errUnsupported
			}
			if err := c.add(ruleAgentProjectHooks, hooks.line); err != nil {
				return err
			}
		default:
			return errUnsupported
		}
	}
	mcpServers, ok := root.field("mcpServers")
	if !ok {
		return nil
	}
	switch mcpServers.kind {
	case jsonString:
		// A path reference is reviewed as its own repository file.
		return nil
	case jsonObject:
		for _, name := range mcpServers.order {
			if err := checkMCPServer(mcpServers.objects[name], c); err != nil {
				return err
			}
		}
		return nil
	default:
		return errUnsupported
	}
}

func unrestrictedBash(entry string) bool {
	value := strings.TrimSpace(entry)
	if value == "Bash" {
		return true
	}
	if !strings.HasPrefix(value, "Bash(") || !strings.HasSuffix(value, ")") {
		return false
	}
	inner := strings.TrimSpace(value[len("Bash(") : len(value)-1])
	return inner == "" || strings.HasPrefix(inner, "*") || inner == ":*"
}

func wildcardMCP(entry string) bool {
	value := strings.ToLower(strings.TrimSpace(entry))
	return strings.HasPrefix(value, "mcp__") && strings.Contains(value, "*")
}

// splitToolList accepts both comma-separated and whitespace-separated
// allowed-tools declarations. Whitespace inside parentheses is part of one
// Bash(pattern) entry.
func splitToolList(value string) []string {
	var tools []string
	depth := 0
	start := -1
	for index, char := range value {
		switch char {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',', ' ', '	', '\r', '\n':
			if depth == 0 {
				if start >= 0 {
					tools = append(tools, strings.TrimSpace(value[start:index]))
					start = -1
				}
				continue
			}
		}
		if start < 0 && char != ' ' && char != '	' && char != '\r' && char != '\n' {
			start = index
		}
	}
	if start >= 0 {
		tools = append(tools, strings.TrimSpace(value[start:]))
	}
	return tools
}

func executableBase(command string) string {
	command = strings.TrimSpace(command)
	if index := strings.LastIndexAny(command, `/\`); index >= 0 {
		command = command[index+1:]
	}
	command = strings.ToLower(command)
	for _, suffix := range []string{".exe", ".cmd", ".bat"} {
		if strings.HasSuffix(command, suffix) {
			return strings.TrimSuffix(command, suffix)
		}
	}
	return command
}

func knownExecutable(name string) bool {
	return shellCommands[name] || downloadCommands[name] || packageRunnerCommands[name] ||
		name == "docker" || name == "podman" || name == "npm" || name == "yarn" || name == "pnpm" || name == "bun"
}

var shellCommands = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true,
	"cmd": true, "powershell": true, "pwsh": true,
	"env": true, "nice": true, "timeout": true, "sudo": true,
}

var downloadCommands = map[string]bool{
	"curl": true, "wget": true, "iwr": true, "invoke-webrequest": true,
	"invoke-restmethod": true, "invoke-expression": true, "iex": true,
	"bitsadmin": true, "certutil": true,
}

var packageRunnerCommands = map[string]bool{
	"npx": true, "bunx": true, "uvx": true, "pipx": true,
}

var dangerousFlags = map[string]bool{
	"--allow-all":       true,
	"--allow-all-tools": true,
	"--auto-approve":    true,
	"--dangerously-bypass-approvals-and-sandbox": true,
	"--dangerously-skip-permissions":             true,
	"--disable-sandbox":                          true,
	"--full-auto":                                true,
	"--no-sandbox":                               true,
	"--privileged":                               true,
	"--trust-all-tools":                          true,
	"--yolo":                                     true,
}

var dockerOptionsWithValue = map[string]bool{
	"-e": true, "--env": true, "--env-file": true,
	"-v": true, "--volume": true, "--mount": true,
	"-p": true, "--publish": true, "--expose": true,
	"--name": true, "--network": true, "--net": true,
	"-w": true, "--workdir": true, "--entrypoint": true,
	"-u": true, "--user": true, "--label": true,
	"--platform": true, "--hostname": true, "-h": true,
	"--cidfile": true, "--device": true, "--gpus": true,
	"--health-cmd": true, "--log-driver": true, "--log-opt": true,
	"--restart": true, "--runtime": true, "--security-opt": true,
	"--shm-size": true, "--ulimit": true, "--add-host": true,
}
