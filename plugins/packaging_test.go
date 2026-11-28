package plugins

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type manifest struct {
	Schema  string `json:"$schema"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type mcpServer struct {
	Type    string            `json:"type"`
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	CWD     string            `json:"cwd"`
}

type mcpConfig struct {
	Schema  string               `json:"$schema"`
	Servers map[string]mcpServer `json:"mcpServers"`
}

func readJSON[T any](t *testing.T, path string) T {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return value
}

func canonical(t *testing.T) manifest {
	t.Helper()
	root := readJSON[manifest](t, filepath.Join("..", "plugin.json"))
	if root.Schema != "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json" {
		t.Fatalf("root plugin schema: %q", root.Schema)
	}
	if root.Name != "ajax" || root.Version == "" {
		t.Fatalf("root plugin identity: %+v", root)
	}
	return root
}

func TestCanonicalPackage(t *testing.T) {
	root := canonical(t)
	config := readJSON[mcpConfig](t, filepath.Join("..", "mcp.json"))
	if config.Schema != "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json" {
		t.Fatalf("root mcp schema: %q", config.Schema)
	}
	server, ok := config.Servers["ajax"]
	if !ok || len(config.Servers) != 1 {
		t.Fatalf("root package must expose exactly one server named ajax: %+v", config.Servers)
	}
	if server.Type != "stdio" || server.Command != "ajax" || len(server.Args) != 1 || server.Args[0] != "mcp" {
		t.Fatalf("root server entry: %+v", server)
	}
	if len(server.Env) != 1 || server.Env["AJAX_WORKSPACE"] != "${workspaceFolder}" || server.CWD != "" {
		t.Fatalf("portable mcp.json must bind only the workspace placeholder: %+v", server)
	}

	skill, err := os.ReadFile(filepath.Join("..", "skills", "ajax", "SKILL.md"))
	if err != nil {
		t.Fatalf("read skill: %v", err)
	}
	text := string(skill)
	if !strings.HasPrefix(text, "---\nname: ajax\n") || !strings.Contains(text, "\ndescription: ") {
		t.Fatalf("skill frontmatter is missing name/description:\n%s", text[:min(len(text), 200)])
	}
	if !strings.Contains(text, "review_staged") || !strings.Contains(text, "review_range") {
		t.Fatal("skill does not name both tools")
	}
	if !strings.Contains(text, "ajax version") || !strings.Contains(text, "ajax doctor") {
		t.Fatal("skill must name both operator preflights")
	}
	if root.Version != transportVersion(t) {
		t.Fatalf("manifest version %q does not match MCP server version %q", root.Version, transportVersion(t))
	}
}

func transportVersion(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "internal", "mcp", "serve.go"))
	if err != nil {
		t.Fatalf("read transport: %v", err)
	}
	match := regexp.MustCompile(`(?m)^var Version = "([^"]+)"$`).FindStringSubmatch(string(raw))
	if len(match) != 2 {
		t.Fatal("cannot find Version in internal/mcp/serve.go")
	}
	return match[1]
}

func TestHostOverlays(t *testing.T) {
	root := canonical(t)
	overlays := []struct {
		host     string
		manifest string
		config   string
	}{
		{"claude-code", "claude-code/.claude-plugin/plugin.json", "claude-code/.mcp.json"},
		{"codex", "codex/.codex-plugin/plugin.json", "codex/.mcp.json"},
		{"cursor", "cursor/.cursor-plugin/plugin.json", "cursor/.cursor/mcp.json"},
		{"antigravity", "antigravity/.antigravity-plugin/plugin.json", "antigravity/mcp_config.json"},
		{"devin", "devin/.devin-plugin/plugin.json", "devin/.mcp.json"},
	}
	for _, overlay := range overlays {
		t.Run(overlay.host, func(t *testing.T) {
			entry := readJSON[manifest](t, filepath.FromSlash(overlay.manifest))
			if entry.Name != "ajax" || entry.Version != root.Version {
				t.Fatalf("%s manifest identity drift: %+v", overlay.host, entry)
			}
			config := readJSON[mcpConfig](t, filepath.FromSlash(overlay.config))
			server, ok := config.Servers["ajax"]
			if !ok || len(config.Servers) != 1 {
				t.Fatalf("%s must expose exactly one ajax server: %+v", overlay.host, config.Servers)
			}
			if server.Command != "ajax" || len(server.Args) != 1 || server.Args[0] != "mcp" {
				t.Fatalf("%s server entry: %+v", overlay.host, server)
			}
			if server.Env != nil || server.CWD != "" {
				t.Fatalf("%s config must not carry env or cwd: %+v", overlay.host, server)
			}
		})
	}
}

func TestPackagesAssemble(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not available")
	}
	script, err := filepath.Abs("package.sh")
	if err != nil {
		t.Fatal(err)
	}
	script = filepath.ToSlash(script)
	root := canonical(t)

	for _, host := range []string{"hermes", "antigravity"} {
		t.Run(host, func(t *testing.T) {
			out := filepath.ToSlash(filepath.Join(t.TempDir(), "pkg"))
			cmd := exec.Command(bash, script, host, out)
			cmd.Dir = "."
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("package %s: %v\n%s", host, err, output)
			}
			for _, name := range []string{"plugin.json", "mcp.json", "README.md", "LICENSE", filepath.Join("skills", "ajax", "SKILL.md")} {
				if _, err := os.Stat(filepath.Join(out, name)); err != nil {
					t.Fatalf("package %s missing %s: %v", host, name, err)
				}
			}
			packed := readJSON[manifest](t, filepath.Join(out, "plugin.json"))
			if packed.Name != "ajax" || packed.Version != root.Version {
				t.Fatalf("packed manifest drift: %+v", packed)
			}
			config := readJSON[mcpConfig](t, filepath.Join(out, "mcp.json"))
			if config.Servers["ajax"].Command != "ajax" {
				t.Fatalf("packed MCP entry: %+v", config.Servers)
			}

			again := exec.Command(bash, script, host, out)
			again.Dir = "."
			var exitErr *exec.ExitError
			if err := again.Run(); !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
				t.Fatalf("packager must refuse a non-empty destination, got %v", err)
			}
		})
	}
}

func TestOverlaySpecificFiles(t *testing.T) {
	checks := map[string][]string{
		"claude-code": {".claude-plugin/plugin.json", ".mcp.json"},
		"codex":       {".codex-plugin/plugin.json", ".mcp.json"},
		"cursor":      {".cursor-plugin/plugin.json", ".cursor/mcp.json"},
		"antigravity": {".antigravity-plugin/plugin.json", "mcp_config.json"},
		"devin":       {".devin-plugin/plugin.json", ".mcp.json"},
	}
	for host, files := range checks {
		for _, name := range files {
			if _, err := os.Stat(filepath.Join(host, filepath.FromSlash(name))); err != nil {
				t.Errorf("%s overlay missing %s: %v", host, name, err)
			}
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
