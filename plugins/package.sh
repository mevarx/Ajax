#!/usr/bin/env bash
# Assemble the canonical Ajax package plus one host overlay.
set -euo pipefail

usage() {
  echo "usage: $0 <hermes|claude-code|codex|cursor|antigravity|devin> <empty-output-dir>" >&2
  exit 2
}

host="${1:-}"
out="${2:-}"
[ -n "$host" ] && [ -n "$out" ] || usage
case "$host" in
  hermes|claude-code|codex|cursor|antigravity|devin) ;;
  *) usage ;;
esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
mkdir -p "$out"
if [ -n "$(ls -A "$out")" ]; then
  echo "refusing to write into non-empty directory: $out" >&2
  exit 3
fi

cp "$root/plugin.json" "$root/mcp.json" "$root/LICENSE" "$out/"
cp -R "$root/skills" "$out/skills"
cp "$here/$host/README.md" "$out/README.md"

case "$host" in
  hermes) ;;
  claude-code)
    cp -R "$here/claude-code/.claude-plugin" "$out/.claude-plugin"
    cp "$here/claude-code/.mcp.json" "$out/.mcp.json"
    ;;
  codex)
    cp -R "$here/codex/.codex-plugin" "$out/.codex-plugin"
    cp "$here/codex/.mcp.json" "$out/.mcp.json"
    ;;
  cursor)
    cp -R "$here/cursor/.cursor-plugin" "$out/.cursor-plugin"
    cp -R "$here/cursor/.cursor" "$out/.cursor"
    ;;
  antigravity)
    cp -R "$here/antigravity/.antigravity-plugin" "$out/.antigravity-plugin"
    cp "$here/antigravity/mcp_config.json" "$out/mcp_config.json"
    ;;
  devin)
    cp -R "$here/devin/.devin-plugin" "$out/.devin-plugin"
    cp "$here/devin/.mcp.json" "$out/.mcp.json"
    ;;
esac

printf '%s\n' "$out"
