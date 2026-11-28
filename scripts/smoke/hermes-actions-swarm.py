"""Run real Hermes child dispatch on synthetic staged workflows, with a loopback model fixture.

Usage: <Hermes venv python> hermes-actions-swarm.py <Hermes source checkout> <built ajax binary>
The Hermes checkout needs its upstream test fixtures. No user profile or live model is used.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(here, *args, stdin=None, expected=0):
    result = subprocess.run(args, cwd=here, input=stdin, capture_output=True,
                            encoding="utf-8", timeout=30)
    if result.returncode != expected:
        raise RuntimeError(f"{args[0]}: expected exit {expected}, got {result.returncode}: {result.stderr}")
    return result.stdout


def smoke(scratch, ajax):
    from run_agent import AIAgent
    from tests.fakes.fake_llm_provider import FakeLLMServer, Text, write_hermes_home
    from tools.delegate_tool import delegate_task

    repo = scratch / "fixture"
    repo.mkdir()
    run(repo, "git", "init", "--quiet", "--template=")
    relative = ".github/workflows/fixture.yml"
    workflow = repo / relative
    workflow.parent.mkdir(parents=True)
    source = """on: push
permissions: write-all
jobs:
  sample:
    permissions: write-all
    runs-on: ubuntu-latest
    steps:
      - run: echo PACKET_MUST_NOT_INCLUDE_THIS
"""
    workflow.write_text(source, encoding="utf-8")
    run(repo, "git", "add", "--", relative)
    workflow.write_text(source.replace("write-all", "read-all"), encoding="utf-8")
    focus = ("--staged", "--focus=actions-write-all")
    bundle = json.loads(run(repo, ajax, "swarm", *focus))
    assert len(bundle["packets"]) == 2
    assert all(p["status"] == "ready" for p in bundle["packets"])
    projections = {}
    for p in bundle["packets"]:
        projections[p["packet_id"]] = {
            "packet_id": p["packet_id"],
            "files": [{"file": f["file"], "lines": f["lines"]} for f in p["files"]],
        }
    tasks = [{"goal": p["focus"] + " Return only JSON with packet_id and findings (file and line).",
              "context": json.dumps(projections[p["packet_id"]])} for p in bundle["packets"]]

    def respond(request):
        # Deterministic fixture, not a model-quality test. The actual Hermes
        # worker supplies the prompt; the loopback fixture reads only that prompt.
        body = request["body"]
        assert not body.get("tools"), "child inherited callable tools"
        assert [m["role"] for m in body["messages"]] == ["system", "user"]
        text = body["messages"][1]["content"]
        assert text.startswith("CONTEXT:\n")
        packet = json.loads(text.removeprefix("CONTEXT:\n").split("\n\nTASK:\n", 1)[0])
        assert packet == projections[packet["packet_id"]]
        findings = [{"file": f["file"], "line": i} for f in packet["files"]
                    for i, line in enumerate(f["lines"], 1) if line == "permissions: write-all"]
        return Text(json.dumps({"packet_id": packet["packet_id"], "findings": findings}))

    with FakeLLMServer(respond, aux=respond) as server:
        write_hermes_home(Path(os.environ["HERMES_HOME"]), server.base_url,
                          extra_config="updates:\n  check: false\nmodels_dev:\n  url: http://127.0.0.1:9/api.json\n")
        parent = AIAgent(provider="custom", base_url=server.base_url, api_key="fixture-only",
                         model="fake-model", enabled_toolsets=["delegation"], platform="cli",
                         skip_context_files=True, skip_memory=True, quiet_mode=True)
        try:
            assert set(parent.valid_tool_names) == {"delegate_task"}, "parent must be delegation-only"
            dispatch = json.loads(delegate_task(tasks=tasks, background=False, parent_agent=parent))
        finally:
            parent.close()
        assert len(server.main_requests()) + len(server.aux_requests()) == 2, dispatch
    entries = dispatch["results"]
    assert len({entry["subagent_id"] for entry in entries}) == 2
    replies = [json.loads(entry["summary"]) for entry in entries]
    assert {reply["packet_id"] for reply in replies} == set(projections)
    report = json.loads(run(repo, ajax, "swarm", "collect", *focus, stdin=json.dumps(replies)))
    gate = json.loads(run(repo, ajax, "gate", "--staged", "--format", "json", expected=1))
    assert report["status"] == "complete" and gate["verdict"] == "blocked"
    assert report["snapshot_id"] == gate["snapshot_id"] == bundle["snapshot_id"]
    findings = [(f["path"], f["line"], f["code"]) for worker in report["workers"] for f in worker["findings"]]
    rule = "workflow_policy.write-all-permissions"
    assert sorted(findings) == [(relative, 2, rule), (relative, 5, rule)]
    assert sorted((f["path"], f["line"]) for f in gate["findings"] if f["rule"] == rule) == [
        (relative, 2), (relative, 5),
    ]
    partial = json.loads(run(repo, ajax, "swarm", "collect", *focus, stdin=json.dumps(replies[:1]), expected=2))
    assert partial["status"] == "partial" and any(w["status"] == "missing" for w in partial["workers"])
    run(repo, "git", "add", "--", relative)
    run(repo, ajax, "swarm", "collect", *focus, stdin=json.dumps(replies), expected=2)
    clean = json.loads(run(repo, ajax, "swarm", *focus))
    empty = [{"packet_id": p["packet_id"], "findings": []} for p in clean["packets"]]
    false_positive = [dict(empty[0], findings=[{"file": 1, "line": 2}]), empty[1]]
    run(repo, ajax, "swarm", "collect", *focus, stdin=json.dumps(false_positive), expected=2)
    clean_report = json.loads(run(repo, ajax, "swarm", "collect", *focus, stdin=json.dumps(empty)))
    assert clean_report["status"] == "complete" and not any(w["findings"] for w in clean_report["workers"])
    assert json.loads(run(repo, ajax, "gate", "--staged", "--format", "json"))["verdict"] == "pass"
    print("Hermes: two distinct native workers, zero child tools, packet-only user input (loopback fixture)")
    print(f"Ajax: {relative}:2 and :5; gate blocked; missing reply partial; stale and false citations rejected; read-all passes")


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--worker":
        _, _, hermes, binary, tmp = sys.argv
        sys.path.insert(0, hermes)
        smoke(Path(tmp), binary)
    else:
        if len(sys.argv) != 3:
            sys.exit(__doc__)
        hermes, binary = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
        # The process must exit before removing Hermes' Windows log lock.
        with tempfile.TemporaryDirectory(prefix="ajax-hermes-swarm-") as tmp:
            env = dict(os.environ, HERMES_HOME=str(Path(tmp) / "home"),
                       HERMES_SKIP_DOTENV="1", HERMES_DISABLE_LAZY_INSTALLS="1")
            result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--worker",
                                     str(hermes), str(binary), tmp], cwd=tmp, env=env, timeout=75)
        sys.exit(result.returncode)
