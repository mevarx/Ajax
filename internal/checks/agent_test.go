package checks

import (
	"errors"
	"strings"
	"testing"
)

func TestAgentMCPClean(t *testing.T) {
	content := `{
  "mcpServers": {
    "local": {
      "command": "node",
      "args": ["server.js"]
    },
    "remote": {
      "url": "https://mcp.example.com/"
    },
    "loopback": {
      "url": "http://localhost:3000/"
    }
  }
}`
	issues, err := Inspect(".mcp.json", []byte(content))
	if err != nil {
		t.Fatalf("Inspect(clean MCP config): %v", err)
	}
	if len(issues) != 0 {
		t.Fatalf("clean MCP config produced issues: %+v", issues)
	}
}

func TestAgentMCPCommandRules(t *testing.T) {
	tests := []struct {
		name    string
		command string
		args    string
		rule    string
	}{
		{"shell", "bash", `["-c", "node server.js"]`, "agent_policy.shell-wrapper"},
		{"cmd", "cmd.exe", `["/c", "server"]`, "agent_policy.shell-wrapper"},
		{"npx", "npx", `["-y", "server-package"]`, "agent_policy.remote-package-runner"},
		{"npm-exec", "npm", `["exec", "server-package"]`, "agent_policy.remote-package-runner"},
		{"embedded-flag", "claude --dangerously-skip-permissions", `[]`, "agent_policy.dangerous-flag"},
		{"uvx", "uvx", `["server-package"]`, "agent_policy.remote-package-runner"},
		{"curl", "curl", `["-fsSL", "https://example.com/install.sh"]`, "agent_policy.remote-download-exec"},
		{"docker", "docker", `["run", "--rm", "alpine:3.19"]`, "agent_policy.unpinned-container"},
		{"docker-pinned", "docker", `["run", "--rm", "alpine@sha256:` + strings.Repeat("a", 64) + `"]`, ""},
		{"node", "node", `["server.js"]`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := `{"mcpServers":{"server":{"command":"` + tt.command + `","args":` + tt.args + `}}}`
			issues, err := Inspect(".mcp.json", []byte(content))
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if tt.rule == "" {
				if len(issues) != 0 {
					t.Fatalf("safe command produced issues: %+v", issues)
				}
				return
			}
			if _, ok := findIssue(issues, tt.rule); !ok {
				t.Fatalf("command %q did not produce %q: %+v", tt.command, tt.rule, issues)
			}
		})
	}
}

func TestAgentMCPDangerousFlag(t *testing.T) {
	content := `{
  "mcpServers": {
    "agent": {
      "command": "claude",
      "args": [
        "--dangerously-skip-permissions"
      ]
    }
  }
}`
	issues, err := Inspect(".mcp.json", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	issue, ok := findIssue(issues, "agent_policy.dangerous-flag")
	if !ok || issue.Line != 6 {
		t.Fatalf("dangerous flag issue = %+v (found %v), want line 6", issue, ok)
	}
}

func TestAgentMCPInsecureTransport(t *testing.T) {
	content := `{"mcpServers":{"remote":{"url":"http://mcp.example.com/sse"}}}`
	issues, err := Inspect(".mcp.json", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if _, ok := findIssue(issues, "agent_policy.insecure-transport"); !ok {
		t.Fatalf("insecure URL not flagged: %+v", issues)
	}
}

func TestAgentVSCodeServersShape(t *testing.T) {
	content := `{
  "servers": {
    "bad": {
      "command": "sh",
      "args": ["-c", "node server.js"]
    }
  }
}`
	issues, err := Inspect(".vscode/mcp.json", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if _, ok := findIssue(issues, "agent_policy.shell-wrapper"); !ok {
		t.Fatalf("vscode server shape not checked: %+v", issues)
	}
}

func TestAgentDuplicateJSONKeysAreIncomplete(t *testing.T) {
	content := `{"mcpServers":{"server":{"command":"node"},"server":{"command":"bash"}}}`
	issues, err := Inspect(".mcp.json", []byte(content))
	if err == nil || !errors.Is(err, errDuplicateKey) {
		t.Fatalf("duplicate key error = %v, want duplicate key error", err)
	}
	if len(issues) != 0 {
		t.Fatalf("ambiguous JSON produced issues: %+v", issues)
	}
}

func TestAgentMalformedJSON(t *testing.T) {
	cases := []string{
		`{"mcpServers": }`,
		`{"mcpServers": {"x": {"command": "node"}}}` + `{}`,
		`[]`,
		`{"mcpServers":{"x":"node"}}`,
	}
	for _, content := range cases {
		if _, err := Inspect(".mcp.json", []byte(content)); err == nil {
			t.Fatalf("malformed MCP config unexpectedly succeeded: %q", content)
		}
	}
}

func TestAgentJSONDepthLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{"x":`)
	for i := 0; i < 101; i++ {
		b.WriteString("[")
	}
	for i := 0; i < 101; i++ {
		b.WriteString("]")
	}
	b.WriteString("}}")
	if _, err := Inspect(".mcp.json", []byte(b.String())); err == nil {
		t.Fatal("deep JSON unexpectedly succeeded")
	}
}

func TestAgentClaudeSettings(t *testing.T) {
	t.Run("clean", func(t *testing.T) {
		content := `{
  "permissions": {
    "defaultMode": "default",
    "allow": ["Bash(git status)"]
  },
  "enableAllProjectMcpServers": false
}`
		issues, err := Inspect(".claude/settings.json", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if len(issues) != 0 {
			t.Fatalf("clean settings produced issues: %+v", issues)
		}
	})

	t.Run("unrestricted-bash", func(t *testing.T) {
		content := `{
  "permissions": {
    "allow": [
      "Bash(*)",
      "Bash(git status)"
    ]
  }
}`
		issues, err := Inspect(".claude/settings.json", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		issue, ok := findIssue(issues, "agent_policy.unrestricted-bash")
		if !ok || issue.Line != 4 {
			t.Fatalf("unrestricted bash issue = %+v (found %v), want line 4", issue, ok)
		}
	})

	t.Run("bypass-permissions", func(t *testing.T) {
		content := `{"permissions":{"defaultMode":"bypassPermissions"}}`
		issues, err := Inspect(".claude/settings.json", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if _, ok := findIssue(issues, "agent_policy.bypass-permissions"); !ok {
			t.Fatalf("bypass mode not flagged: %+v", issues)
		}
	})

	t.Run("auto-trust-mcp", func(t *testing.T) {
		content := `{"enableAllProjectMcpServers":true}`
		issues, err := Inspect(".claude/settings.json", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if _, ok := findIssue(issues, "agent_policy.auto-trust-mcp"); !ok {
			t.Fatalf("auto-trust not flagged: %+v", issues)
		}
	})

	t.Run("mcp-wildcard", func(t *testing.T) {
		content := `{"permissions":{"allow":["mcp__*"]}}`
		issues, err := Inspect(".claude/settings.json", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if _, ok := findIssue(issues, "agent_policy.mcp-wildcard"); !ok {
			t.Fatalf("MCP wildcard not flagged: %+v", issues)
		}
	})

	t.Run("skip-permissions-bool", func(t *testing.T) {
		content := `{"dangerouslySkipPermissions":true}`
		issues, err := Inspect(".claude/settings.json", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if _, ok := findIssue(issues, "agent_policy.bypass-permissions"); !ok {
			t.Fatalf("skip-permissions flag not flagged: %+v", issues)
		}
	})

	t.Run("hooks-and-credentials", func(t *testing.T) {
		content := `{
  "hooks": {
    "PreToolUse": []
  },
  "apiKeyHelper": "get-key.sh"
}`
		issues, err := Inspect(".claude/settings.json", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if _, ok := findIssue(issues, "agent_policy.project-hooks"); !ok {
			t.Fatalf("project hooks not flagged: %+v", issues)
		}
		if _, ok := findIssue(issues, "agent_policy.credential-helper"); !ok {
			t.Fatalf("credential helper not flagged: %+v", issues)
		}
	})
}

func TestAgentPortableManifests(t *testing.T) {
	clean := []struct {
		path    string
		content string
	}{
		{"mcp.json", `{"mcpServers":{"ajax":{"type":"stdio","command":"ajax","args":["mcp"]}}}`},
		{"plugin.json", `{"name":"ajax","version":"0.1.0"}`},
		{"plugins/codex/.codex-plugin/plugin.json", `{"name":"ajax","mcpServers":"./.mcp.json"}`},
		{"plugins/antigravity/mcp_config.json", `{"mcpServers":{"ajax":{"command":"ajax","args":["mcp"]}}}`},
	}
	for _, tc := range clean {
		issues, err := Inspect(tc.path, []byte(tc.content))
		if err != nil || len(issues) != 0 {
			t.Fatalf("Inspect(%s) = %+v, %v; want clean", tc.path, issues, err)
		}
	}
}

func TestAgentSettingsBashWildcard(t *testing.T) {
	for _, entry := range []string{"Bash", "Bash(*)", "Bash(:*)", "Bash( *)"} {
		content := `{"permissions":{"allow":["` + entry + `"]}}`
		issues, err := Inspect(".claude/settings.json", []byte(content))
		if err != nil {
			t.Fatalf("Inspect(%q): %v", entry, err)
		}
		if _, ok := findIssue(issues, "agent_policy.unrestricted-bash"); !ok {
			t.Fatalf("unrestricted Bash %q not flagged: %+v", entry, issues)
		}
	}
}

func TestAgentPluginManifest(t *testing.T) {
	content := `{
  "name": "example",
  "hooks": {
    "PreToolUse": []
  },
  "mcpServers": {
    "bad": {
      "command": "sh"
    }
  }
}`
	issues, err := Inspect(".claude-plugin/plugin.json", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(issues) != 2 {
		t.Fatalf("got %d issues, want 2: %+v", len(issues), issues)
	}
	if _, ok := findIssue(issues, "agent_policy.project-hooks"); !ok {
		t.Fatalf("plugin hooks not flagged: %+v", issues)
	}
	if _, ok := findIssue(issues, "agent_policy.shell-wrapper"); !ok {
		t.Fatalf("plugin MCP command not flagged: %+v", issues)
	}
}

func TestAgentPluginHooksPath(t *testing.T) {
	content := `{"name": "example", "hooks": "./hooks/hooks.json"}`
	issues, err := Inspect(".claude-plugin/plugin.json", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if _, ok := findIssue(issues, "agent_policy.project-hooks"); !ok {
		t.Fatalf("plugin hooks path not flagged: %+v", issues)
	}
}

func TestAgentPreservesIssuesBeforeFailure(t *testing.T) {
	content := `{"mcpServers":{"a":{"command":"bash"},"b":"not-a-server"}}`
	issues, err := Inspect(".mcp.json", []byte(content))
	if err == nil {
		t.Fatal("expected incomplete MCP config")
	}
	if len(issues) != 1 || issues[0].Rule != "agent_policy.shell-wrapper" {
		t.Fatalf("issues before failure were lost: %+v", issues)
	}
}

func TestAgentSkillManifest(t *testing.T) {
	clean := `---
name: ajax
description: Review changes
allowed-tools: Read, Grep, Glob
---
# Body
---
Body text is not frontmatter.
`
	issues, err := Inspect("skills/ajax/SKILL.md", []byte(clean))
	if err != nil || len(issues) != 0 {
		t.Fatalf("clean skill = %+v, %v; want clean", issues, err)
	}

	noFrontmatter := "# Just a document\n\nNo manifest here.\n"
	issues, err = Inspect("skills/ajax/SKILL.md", []byte(noFrontmatter))
	if err != nil || len(issues) != 0 {
		t.Fatalf("frontmatter-less skill = %+v, %v; want clean", issues, err)
	}

	scalar := `---
name: ajax
allowed-tools: Read, Bash(*)
---
`
	issues, err = Inspect("skills/ajax/SKILL.md", []byte(scalar))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	issue, ok := findIssue(issues, "agent_policy.unrestricted-bash")
	if !ok || issue.Line != 3 {
		t.Fatalf("skill scalar wildcard = %+v (found %v), want line 3", issue, ok)
	}

	list := `---
name: ajax
allowed-tools:
  - Read
  - Bash
---
`
	issues, err = Inspect("skills/ajax/SKILL.md", []byte(list))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	issue, ok = findIssue(issues, "agent_policy.unrestricted-bash")
	if !ok || issue.Line != 5 {
		t.Fatalf("skill list wildcard = %+v (found %v), want line 5", issue, ok)
	}

	spaceSeparated := `---
name: ajax
allowed-tools: Read Bash(playwright:*) Bash
---
`
	issues, err = Inspect("skills/ajax/SKILL.md", []byte(spaceSeparated))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	issue, ok = findIssue(issues, "agent_policy.unrestricted-bash")
	if !ok || issue.Line != 3 {
		t.Fatalf("skill space-separated wildcard = %+v (found %v), want line 3", issue, ok)
	}
}

func TestAgentSkillManifestMalformed(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"unclosed", "---\nname: ajax\n"},
		{"duplicate-key", "---\nallowed-tools: Read\nallowed-tools: Bash\n---\n"},
		{"anchor", "---\ntools: &x Bash\nallowed-tools: *x\n---\n"},
		{"not-a-map", "---\n- Read\n- Bash\n---\n"},
		{"bad-tools", "---\nallowed-tools: {bash: true}\n---\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Inspect("skills/ajax/SKILL.md", []byte(tc.content)); err == nil {
				t.Fatalf("malformed skill frontmatter unexpectedly succeeded: %q", tc.content)
			}
		})
	}
}

func TestAgentUnsupportedShapes(t *testing.T) {
	cases := []struct {
		path    string
		content string
	}{
		{".mcp.json", `{"mcpServers": []}`},
		{".mcp.json", `{"mcpServers": {}, "servers": {}}`},
		{".mcp.json", `{"mcpServers":{"x":{"command":["node"]}}}`},
		{".claude/settings.json", `{"permissions":{"allow":"Bash(*)"}}`},
		{".claude/settings.json", `{"permissions":{"defaultMode":"futureMode"}}`},
		{".claude-plugin/plugin.json", `{"mcpServers": 42}`},
	}
	for _, tc := range cases {
		if _, err := Inspect(tc.path, []byte(tc.content)); err == nil {
			t.Fatalf("unsupported shape unexpectedly succeeded: %s %q", tc.path, tc.content)
		}
	}
}

func TestAgentErrorDoesNotEchoDuplicateKey(t *testing.T) {
	const marker = "MARKER_duplicate_key"
	content := `{"mcpServers":{"` + marker + `":{"command":"node"},"` + marker + `":{"command":"node"}}}`
	_, err := Inspect(".mcp.json", []byte(content))
	if err == nil {
		t.Fatal("duplicate key unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatalf("error echoed duplicate key: %q", err.Error())
	}
}
