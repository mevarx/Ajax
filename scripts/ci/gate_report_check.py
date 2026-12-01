#!/usr/bin/env python3
"""Validate and interpret the reports produced by the Ajax gate.

This validator is loaded from the trusted base revision by
``.github/workflows/ajax-gate.yml``, so it must stay dependency-free (standard
library only) and must not trust the report it is given: every field that
decides the verdict is re-checked against the exact commit identities the
workflow asked for.

Contract (see ``docs/github-ci.md``):

  report JSON is an object with exactly these members
    schema_version  int, must be 1
    verdict         "pass" | "blocked" | "incomplete"
    scope           "range"
    snapshot_id     lowercase hex digest of the frozen snapshot (absent only
                    when the run could not capture one, which forces incomplete)
    policy_digest   optional lowercase hex digest of the trusted policy
    base_commit     full lowercase commit id that was evaluated (same rule)
    head_commit     full lowercase commit id that was evaluated (same rule)
    check           non-empty rule set / check name
    findings        list of {rule, path, line, remediation, disposition}
    coverage        list of {path, status, reason?}
    error           optional text, present when the run could not finish

  coverage status is one of complete, not_applicable, unsupported, failed,
  timed_out, cancelled. Only the first two count as covered.

  disposition is "blocking" (a finding that decides the verdict) or "excepted"
  (evidence preserved by a trusted policy exception).

  pass      -> no blocking findings, no coverage gaps, no error
  blocked   -> at least one blocking finding, no coverage gaps, no error
  incomplete-> an error, a coverage gap, or preserved findings

A report that does not satisfy the contract is treated as ``incomplete``. The
process exit code mirrors the gate: 0 pass, 1 blocked, 2 incomplete/invalid.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_TEXT = 4096
SHA_RE = re.compile(r"\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
# Same credential shapes the gate looks for. A report must never contain one,
# even in a path the gate failed to redact.
TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b"
)
VERDICTS = ("pass", "blocked", "incomplete")
COVERED = frozenset({"complete", "not_applicable"})
GAPS = frozenset({"unsupported", "failed", "timed_out", "cancelled"})
REPORT_KEYS = frozenset(
    {
        "schema_version",
        "verdict",
        "scope",
        "snapshot_id",
        "policy_digest",
        "base_commit",
        "head_commit",
        "message_digest",
        "check",
        "findings",
        "coverage",
        "error",
    }
)
REQUIRED_KEYS = REPORT_KEYS - {"error", "snapshot_id", "base_commit", "head_commit", "message_digest"}
FINDING_KEYS = frozenset({"rule", "path", "line", "remediation", "disposition", "origin"})
REQUIRED_FINDING_KEYS = FINDING_KEYS - {"origin"}
ORIGINS = frozenset({"introduced", "inherited"})
COVERAGE_KEYS = frozenset({"path", "status", "reason"})
DISPOSITIONS = frozenset({"blocking", "excepted"})


class Invalid(Exception):
    """The report cannot be used to decide anything."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise Invalid(message)


def _text(value: object, field: str, limit: int = MAX_TEXT) -> str:
    _require(isinstance(value, str), f"{field} must be a string")
    assert isinstance(value, str)
    if len(value) > limit:
        raise Invalid(f"{field} exceeds {limit} characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise Invalid(f"{field} contains control characters")
    return value


def _relative_path(value: object, field: str) -> str:
    path = _text(value, field, 1024)
    _require(path != "", f"{field} is empty")
    _require(not path.startswith("/"), f"{field} is absolute")
    _require(not re.match(r"\A[A-Za-z]:", path), f"{field} is an absolute Windows path")
    _require("\\" not in path, f"{field} uses a backslash separator")
    _require(".." not in path.split("/"), f"{field} escapes the repository")
    return path


def _keys(value: dict, allowed: frozenset[str], required: frozenset[str], field: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise Invalid(f"{field} has unsupported members: {', '.join(unknown)}")
    missing = sorted(required - set(value))
    if missing:
        raise Invalid(f"{field} is missing required members: {', '.join(missing)}")


def load_json(path: str) -> object:
    _require(os.path.isfile(path), "report file is missing")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise Invalid(f"report file cannot be read: {exc.strerror}") from None
    _require(size > 0, "report file is empty")
    _require(size <= MAX_REPORT_BYTES, "report file exceeds the 8 MiB limit")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_REPORT_BYTES + 1)
    except OSError as exc:
        raise Invalid(f"report file cannot be read: {exc.strerror}") from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid("report is not UTF-8") from None
    if TOKEN_RE.search(text):
        raise Invalid("report contains credential-shaped text; refusing to use it")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise Invalid(f"report is not valid JSON ({exc.msg})") from None


def validate_report(report: object, base: str, head: str) -> dict[str, object]:
    _require(isinstance(report, dict), "report is not a JSON object")
    assert isinstance(report, dict)
    _keys(report, REPORT_KEYS, REQUIRED_KEYS, "report")

    version = report["schema_version"]
    _require(
        isinstance(version, int) and not isinstance(version, bool) and version == 1,
        "unsupported schema_version",
    )
    verdict = report["verdict"]
    _require(verdict in VERDICTS, "unsupported verdict")
    _require(report["scope"] == "range", "report scope is not 'range'")
    # The tool omits snapshot_id, base_commit and head_commit when it cannot
    # capture the requested objects at all. Such a report may only be
    # incomplete: a pass or a block must always name the exact identities.
    snapshot = report.get("snapshot_id", "")
    if snapshot == "":
        _require(verdict == "incomplete", "snapshot_id is missing")
    else:
        _require(
            isinstance(snapshot, str) and re.fullmatch(r"[0-9a-f]{64}", snapshot) is not None,
            "snapshot_id is not a lowercase hex digest",
        )
    policy_digest = report.get("policy_digest", "")
    _require(
        policy_digest == ""
        or (
            isinstance(policy_digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", policy_digest) is not None
        ),
        "policy_digest is not a lowercase hex digest",
    )
    message_digest = report.get("message_digest", "")
    _require(
        message_digest == ""
        or (
            isinstance(message_digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", message_digest) is not None
        ),
        "message_digest is not a lowercase hex digest",
    )
    for field, expected in (("base_commit", base), ("head_commit", head)):
        value = report.get(field, "")
        if value == "":
            _require(verdict == "incomplete", f"{field} is missing")
            continue
        _require(
            isinstance(value, str) and bool(SHA_RE.match(value)),
            f"{field} is not a full lowercase commit id",
        )
        _require(value == expected, f"{field} does not match the identity that was evaluated")
    _text(report["check"], "check", 256)

    error = report.get("error", "")
    _text(error, "error")

    findings = report["findings"]
    _require(isinstance(findings, list), "findings must be a list")
    assert isinstance(findings, list)
    for index, finding in enumerate(findings):
        where = f"findings[{index}]"
        _require(isinstance(finding, dict), f"{where} is not an object")
        assert isinstance(finding, dict)
        _keys(finding, FINDING_KEYS, REQUIRED_FINDING_KEYS, where)
        _text(finding["rule"], f"{where}.rule", 128)
        _relative_path(finding["path"], f"{where}.path")
        line = finding["line"]
        _require(
            isinstance(line, int) and not isinstance(line, bool) and (line > 0 or (line == 0 and finding["rule"] in {"secrets.github-token-format", "secrets.aws-access-key", "secrets.provider-token-format"})),
            f"{where}.line must be positive or zero for a token path finding",
        )
        _text(finding["remediation"], f"{where}.remediation")
        _require(finding["disposition"] in DISPOSITIONS, f"{where}.disposition is not supported")
        if "origin" in finding:
            _require(finding["origin"] in ORIGINS, f"{where}.origin is not supported")

    coverage = report["coverage"]
    _require(isinstance(coverage, list), "coverage must be a list")
    assert isinstance(coverage, list)
    for index, entry in enumerate(coverage):
        where = f"coverage[{index}]"
        _require(isinstance(entry, dict), f"{where} is not an object")
        assert isinstance(entry, dict)
        _keys(entry, COVERAGE_KEYS, frozenset({"path", "status"}), where)
        _relative_path(entry["path"], f"{where}.path")
        status = entry["status"]
        _require(status in COVERED or status in GAPS, f"{where}.status is not supported")
        reason = entry.get("reason", "")
        _text(reason, f"{where}.reason")
        if status in GAPS:
            _require(reason != "", f"{where} is a coverage gap without a reason")

    gaps = sum(1 for entry in coverage if entry["status"] in GAPS)
    blocking = sum(1 for finding in findings if finding["disposition"] == "blocking")
    if verdict == "pass":
        _require(blocking == 0, "pass report contains a blocking finding")
        _require(gaps == 0, "pass report contains a coverage gap")
        _require(error == "", "pass report carries an error")
    elif verdict == "blocked":
        _require(blocking > 0, "blocked report contains no blocking finding")
        _require(gaps == 0, "blocked report contains a coverage gap")
        _require(error == "", "blocked report carries an error")
    else:
        _require(
            bool(error) or gaps > 0 or bool(findings),
            "incomplete report gives no reason",
        )

    # A short, tool-authored explanation for the job summary. Risk reasons are
    # fixed strings from the gate ("cannot read staged Git blob"), never content.
    if error:
        summary_reason = error
    elif gaps:
        first_gap = next(entry for entry in coverage if entry["status"] in GAPS)
        summary_reason = f"{first_gap['status']}: {first_gap['reason']}"
    else:
        summary_reason = ""

    return {
        "verdict": verdict,
        "findings": len(findings),
        "blocking": blocking,
        "coverage": len(coverage),
        "gaps": gaps,
        "snapshot_id": snapshot,
        "error": summary_reason[:300],
    }


def validate_sarif(report: object) -> None:
    _require(isinstance(report, dict), "SARIF document is not a JSON object")
    assert isinstance(report, dict)
    _require(report.get("version") == "2.1.0", "SARIF version is not 2.1.0")
    runs = report.get("runs")
    _require(isinstance(runs, list) and bool(runs), "SARIF document has no runs")
    assert isinstance(runs, list)
    for index, run in enumerate(runs):
        where = f"runs[{index}]"
        _require(isinstance(run, dict), f"{where} is not an object")
        assert isinstance(run, dict)
        tool = run.get("tool")
        _require(isinstance(tool, dict), f"{where}.tool is missing")
        assert isinstance(tool, dict)
        driver = tool.get("driver")
        _require(isinstance(driver, dict), f"{where}.tool.driver is missing")
        assert isinstance(driver, dict)
        _text(driver.get("name"), f"{where}.tool.driver.name", 256)


def write_summary(path: str, summary: dict[str, object]) -> None:
    lines = [
        f"verdict={summary['verdict']}",
        f"findings={summary['findings']}",
        f"blocking={summary['blocking']}",
        f"coverage={summary['coverage']}",
        f"gaps={summary['gaps']}",
        f"snapshot={summary['snapshot_id']}",
        f"error={summary['error']}",
    ]
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError as exc:
        raise Invalid(f"cannot write summary file: {exc.strerror}") from None


def exit_for(verdict: object) -> int:
    return {"pass": 0, "blocked": 1}.get(str(verdict), 2)


def cmd_report(args: argparse.Namespace) -> int:
    base, head = args.base, args.head
    if not SHA_RE.match(base) or not SHA_RE.match(head):
        print(
            "ajax-report-check: base and head must be full lowercase commit ids",
            file=sys.stderr,
        )
        return 2
    try:
        summary = validate_report(load_json(args.report), base, head)
        if args.summary_out:
            write_summary(args.summary_out, summary)
    except Invalid as exc:
        print(f"ajax-report-check: {exc}", file=sys.stderr)
        print("decision=incomplete")
        return 2
    print(
        "decision={verdict} findings={findings} coverage={coverage} gaps={gaps}".format(
            **summary
        )
    )
    return exit_for(summary["verdict"])


def cmd_sarif(args: argparse.Namespace) -> int:
    try:
        validate_sarif(load_json(args.report))
    except Invalid as exc:
        print(f"ajax-sarif-check: {exc}", file=sys.stderr)
        return 2
    print("sarif=ok")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gate_report_check.py",
        description="Validate Ajax gate JSON and SARIF reports without trusting them.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    report = commands.add_parser("report", help="validate a gate JSON report")
    report.add_argument("--report", required=True, help="path to the JSON report")
    report.add_argument("--base", required=True, help="base commit id that was evaluated")
    report.add_argument("--head", required=True, help="head commit id that was evaluated")
    report.add_argument("--summary-out", default="", help="write key=value summary here")
    report.set_defaults(func=cmd_report)
    sarif = commands.add_parser("sarif", help="validate a SARIF 2.1.0 document")
    sarif.add_argument("--report", required=True, help="path to the SARIF document")
    sarif.set_defaults(func=cmd_sarif)
    return parser


def main(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
