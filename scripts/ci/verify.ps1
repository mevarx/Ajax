# Local verification for Ajax contributors on Windows.
#
# This is ordinary contributor CI: it builds, vets, and tests the checkout it is
# run in. It is not the security gate, it is not loaded from a trusted revision,
# and a pull request can change it. The enforcement check is
# .github/workflows/ajax-gate.yml, described in docs/github-ci.md.
#
# Usage: pwsh -NoProfile -File scripts/ci/verify.ps1 [-Race]

[CmdletBinding()]
param(
    [switch]$Race
)

$ErrorActionPreference = 'Stop'

function Stop-Verify {
    param([string]$Message)
    Write-Error "verify.ps1: $Message" -ErrorAction Continue
    exit 1
}

function Write-Step {
    param([string]$Message)
    Write-Host ''
    Write-Host "==> $Message"
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $repoRoot
$env:GOFLAGS = if ($env:GOFLAGS) { $env:GOFLAGS } else { '-mod=vendor' }
$env:GOTOOLCHAIN = 'local'

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    Stop-Verify 'Go is not on PATH; install Go 1.26 or newer'
}
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Stop-Verify 'Git is not on PATH; the fixture tests need it'
}

$goVersion = (& go env GOVERSION)
if ($LASTEXITCODE -ne 0) { Stop-Verify 'go env GOVERSION failed' }
$goVersion = "$goVersion".Trim()
if ($goVersion -notmatch '^go1\.(\d+)') {
    Stop-Verify "cannot parse the Go version: $goVersion"
}
if ([int]$Matches[1] -lt 25) {
    Stop-Verify "Go 1.26 or newer is required; found $goVersion"
}

Write-Host "repository: $repoRoot"
Write-Host "go:         $goVersion"
Write-Host "git:        $(& git --version)"
Write-Host "race:       $(if ($Race) { 'enabled' } else { 'disabled' })"

Write-Step 'gofmt'
if (Get-Command gofmt -ErrorAction SilentlyContinue) {
    # Third-party sources stay as vendored. Format-check Ajax's own source trees.
    $unformatted = @(& gofmt -l cmd internal plugins)
    if ($LASTEXITCODE -ne 0) { Stop-Verify 'gofmt failed' }
    if ($unformatted.Count -gt 0) {
        Write-Host 'gofmt reported unformatted files:'
        $unformatted | ForEach-Object { Write-Host "  $_" }
        exit 1
    }
    Write-Host 'all Go files are formatted'
}
else {
    Write-Host 'gofmt not found; skipping formatting check'
}

Write-Step 'go build ./...'
& go build ./...
if ($LASTEXITCODE -ne 0) { Stop-Verify 'go build failed' }

Write-Step 'go vet ./...'
& go vet ./...
if ($LASTEXITCODE -ne 0) { Stop-Verify 'go vet failed' }

if ($Race) {
    Write-Step 'go test -race -count=1 ./...'
    & go test -race -count=1 ./...
    if ($LASTEXITCODE -ne 0) { Stop-Verify 'race-enabled tests failed' }
}
else {
    Write-Step 'go test -count=1 ./...'
    & go test -count=1 ./...
    if ($LASTEXITCODE -ne 0) { Stop-Verify 'tests failed' }
}

Write-Host ''
Write-Host 'verify.ps1: ok'
