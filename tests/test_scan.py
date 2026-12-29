"""Tests for the Nmap parser, rules, prompt and report (no API calls)."""

import json
from pathlib import Path
from types import SimpleNamespace

from scan_prioritizer import ai
from scan_prioritizer.cli import main, render_report
from scan_prioritizer.scan import find_risks, parse_nmap_xml

SAMPLE = Path(__file__).parent.parent / "samples" / "lab_scan.xml"
HOSTS = parse_nmap_xml(SAMPLE.read_text())
RISKS = find_risks(HOSTS)


def test_parses_only_hosts_that_are_up():
    assert [h.address for h in HOSTS] == ["192.0.2.10", "192.0.2.20", "192.0.2.30", "192.0.2.40"]
    assert HOSTS[0].hostname == "fileserver.lab" and HOSTS[0].os == "Windows Server 2016"


def test_flags_risky_services_and_old_versions():
    found = {(r.host, r.port) for r in RISKS}
    for expected in [("192.0.2.30", 23), ("192.0.2.30", 6379), ("192.0.2.10", 21),
                     ("192.0.2.10", 445), ("192.0.2.10", 3389), ("192.0.2.20", 3306)]:
        assert expected in found
    issues = " ".join(r.issue for r in RISKS)
    assert "OpenSSH 7.2p2" in issues and "Apache httpd 2.2.34" in issues and "vsftpd 2.3.4" in issues


def test_patched_host_is_clean():
    assert not [r for r in RISKS if r.host == "192.0.2.40"]


def test_critical_first():
    assert RISKS[0].severity == "critical"


def test_prompt_has_inventory_and_findings():
    p = ai.build_prompt(HOSTS, RISKS)
    assert "6379/tcp redis" in p and "[critical]" in p


class FakeStream:
    def __init__(self, msg):
        self.msg = msg
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False
    def get_final_message(self):
        return self.msg


PLAN = {"overall_risk": "critical", "executive_summary": "Several services are exposed.",
        "priorities": [{"rank": 1, "severity": "critical", "title": "Lock down Redis",
                        "affected": ["192.0.2.30:6379"], "why_it_matters": "No auth.",
                        "fix_steps": ["Bind to 127.0.0.1", "Set requirepass"], "effort": "quick win"}],
        "false_positives": []}


def fake_client(stop_reason="end_turn"):
    msg = SimpleNamespace(stop_reason=stop_reason, content=[SimpleNamespace(type="text", text=json.dumps(PLAN))])
    calls = {}
    def stream(**kw):
        calls.update(kw)
        return FakeStream(msg)
    return SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(stream=stream))), calls


def test_analyze_and_refusal():
    client, calls = fake_client()
    assert ai.analyze(HOSTS, RISKS, client=client)["overall_risk"] == "critical"
    assert calls["model"] == "claude-opus-5-5"
    client, _ = fake_client("refusal")
    try:
        ai.analyze(HOSTS, RISKS, client=client)
    except ai.AnalysisRefused:
        return
    raise AssertionError("expected AnalysisRefused")


def test_report_and_cli(tmp_path):
    md = render_report("lab_scan.xml", HOSTS, RISKS, PLAN)
    assert "Overall Risk: **CRITICAL**" in md and "1. Bind to 127.0.0.1" in md
    out = tmp_path / "plan.md"
    assert main([str(SAMPLE), "--no-ai", "-o", str(out)]) == 0
    assert "192.0.2.30:6379" in out.read_text()


def test_bad_xml(tmp_path):
    bad = tmp_path / "bad.xml"
    bad.write_text("not xml")
    assert main([str(bad), "--no-ai"]) == 1
