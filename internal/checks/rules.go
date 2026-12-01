package checks

// Rule identifiers are stable, static API. They intentionally describe the
// deterministic policy family rather than a severity; policy is owned by the
// calling orchestrator.
const (
	ruleDependencyLocalReplace  = "dependency_policy.local-replace"
	ruleDependencyRemoteReplace = "dependency_policy.remote-replace"
	ruleDependencyExclude       = "dependency_policy.exclude"

	ruleWorkflowWriteAll        = "workflow_policy.write-all-permissions"
	ruleWorkflowWriteScope      = "workflow_policy.write-scope"
	ruleWorkflowPermissionsGap  = "workflow_policy.permissions-unset"
	ruleWorkflowUnpinnedAction  = "workflow_policy.unpinned-action"
	ruleWorkflowUnpinnedImage   = "workflow_policy.unpinned-container"
	ruleWorkflowPrivileged      = "workflow_policy.privileged-container"
	ruleWorkflowTrigger         = "workflow_policy.privileged-trigger"
	ruleWorkflowSecretsInherit  = "workflow_policy.secrets-inherit"
	ruleWorkflowSelfHosted      = "workflow_policy.self-hosted-runner"
	ruleWorkflowScriptInjection = "workflow_policy.script-injection"

	ruleContainerUnpinnedBaseImage = "container_policy.unpinned-base-image"
	ruleContainerDownloadExec      = "container_policy.remote-download-exec"

	ruleAgentShellWrapper     = "agent_policy.shell-wrapper"
	ruleAgentPackageRunner    = "agent_policy.remote-package-runner"
	ruleAgentDownloadExec     = "agent_policy.remote-download-exec"
	ruleAgentUnpinnedImage    = "agent_policy.unpinned-container"
	ruleAgentInsecureURL      = "agent_policy.insecure-transport"
	ruleAgentDangerousFlag    = "agent_policy.dangerous-flag"
	ruleAgentUnrestrictedBash = "agent_policy.unrestricted-bash"
	ruleAgentMCPWildcard      = "agent_policy.mcp-wildcard"
	ruleAgentBypassMode       = "agent_policy.bypass-permissions"
	ruleAgentProjectHooks     = "agent_policy.project-hooks"
	ruleAgentCredentialHelper = "agent_policy.credential-helper"
	ruleAgentAutoTrustMCP     = "agent_policy.auto-trust-mcp"
)

// Remediation text is static: it never includes a value read from the file.
func remediation(rule string) string {
	switch rule {
	case ruleDependencyLocalReplace:
		return "Remove the local replace or review the replacement directory; it redirects a dependency outside the module source."
	case ruleDependencyRemoteReplace:
		return "Review the replacement module and version; replace directives substitute dependency source."
	case ruleDependencyExclude:
		return "Remove the exclusion or select a patched version; excluded versions can hide security updates."
	case ruleWorkflowWriteAll:
		return "Replace write-all with explicit read-only permissions and grant only required write scopes."
	case ruleWorkflowWriteScope:
		return "Grant write access only to jobs that need it and keep other scopes read-only."
	case ruleWorkflowPermissionsGap:
		return "Declare top-level read-only permissions explicitly so jobs inherit a least-privilege default."
	case ruleWorkflowUnpinnedAction:
		return "Pin the external action to a full commit SHA reviewed in the snapshot."
	case ruleWorkflowUnpinnedImage, ruleAgentUnpinnedImage:
		return "Pin the container image by sha256 digest."
	case ruleWorkflowPrivileged:
		return "Remove privileged container options; run with the least capability, network, and host access required."
	case ruleWorkflowTrigger:
		return "Review the privileged trigger and keep repository secrets away from untrusted code."
	case ruleWorkflowSecretsInherit:
		return "Pass only the specific secrets required instead of inheriting all secrets."
	case ruleWorkflowSelfHosted:
		return "Run untrusted changes on a GitHub-hosted runner; self-hosted runners need dedicated isolation."
	case ruleWorkflowScriptInjection:
		return "Pass untrusted GitHub event expressions through an environment variable instead of inline ${{ ... }} interpolation in run steps."
	case ruleContainerUnpinnedBaseImage:
		return "Pin the container base image by sha256 digest."
	case ruleContainerDownloadExec:
		return "Download verified artifacts with checksum validation instead of piping remote content directly to a shell."
	case ruleAgentShellWrapper:
		return "Invoke a fixed executable directly instead of wrapping the MCP server in a shell."
	case ruleAgentPackageRunner:
		return "Install the MCP server from a reviewed lockfile or pinned artifact instead of a package runner."
	case ruleAgentDownloadExec:
		return "Use a locally reviewed MCP server binary instead of downloading or executing remote content."
	case ruleAgentInsecureURL:
		return "Use HTTPS or a loopback address for the MCP endpoint."
	case ruleAgentDangerousFlag:
		return "Remove agent flags that disable approvals, sandboxing, or tool confirmation."
	case ruleAgentUnrestrictedBash:
		return "Replace unrestricted Bash approval with a specific command allowlist."
	case ruleAgentMCPWildcard:
		return "Grant MCP tools individually instead of approving a wildcard server or tool set."
	case ruleAgentBypassMode:
		return "Use the default permission mode instead of bypassing approvals."
	case ruleAgentProjectHooks:
		return "Treat project hooks as executable code and prefer user-level configuration after review."
	case ruleAgentCredentialHelper:
		return "Move credential helpers to trusted user-level configuration."
	case ruleAgentAutoTrustMCP:
		return "Enable project MCP servers explicitly instead of auto-trusting repository configuration."
	default:
		return "Review the finding and apply the repository security policy."
	}
}
