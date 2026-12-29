"""AI step: Claude turns scan results into a prioritized remediation plan."""

from __future__ import annotations

import json

import anthropic

from .scan import Host, Risk

MODEL = "claude-opus-5-5"

SYSTEM_PROMPT = """You are a vulnerability management analyst helping a defender fix their own network.
You get Nmap service-scan results and the issues automated rules flagged.
Produce a remediation plan ordered by real-world risk: weigh how exposed each service is,
how easy it is to exploit, and how much damage it could cause. Group related fixes so an admin
can work through them in order. Note any rule results that look like false positives, and any
risks the rules missed (for example unusual services or risky combinations on one host).
Write fixes as concrete steps a junior admin can follow. Do not invent CVE numbers; only cite a
CVE if you are confident it applies to the exact product and version shown."""

SCHEMA = {
    "type": "object",
    "properties": {
        "overall_risk": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
        "executive_summary": {"type": "string"},
        "priorities": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "rank": {"type": "integer"},
                    "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
                    "title": {"type": "string"},
                    "affected": {"type": "array", "items": {"type": "string"},
                                 "description": "host:port entries"},
                    "why_it_matters": {"type": "string"},
                    "fix_steps": {"type": "array", "items": {"type": "string"}},
                    "effort": {"type": "string", "enum": ["quick win", "moderate", "project"]},
                },
                "required": ["rank", "severity", "title", "affected", "why_it_matters", "fix_steps", "effort"],
                "additionalProperties": False,
            },
        },
        "false_positives": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["overall_risk", "executive_summary", "priorities", "false_positives"],
    "additionalProperties": False,
}


class AnalysisRefused(RuntimeError):
    """Claude declined the request (stop_reason == 'refusal')."""


def build_prompt(hosts: list[Host], risks: list[Risk]) -> str:
    inventory = []
    for h in hosts:
        title = h.address + (f" ({h.hostname})" if h.hostname else "") + (f" - OS: {h.os}" if h.os else "")
        inventory.append(title)
        inventory += [f"  {s.port}/{s.protocol} {s.name} {s.label}" for s in h.services] or ["  no open ports"]
    flagged = "\n".join(f"- [{r.severity}] {r.host}:{r.port} {r.issue}" for r in risks) or "- none"
    return f"RULE FINDINGS:\n{flagged}\n\nSCAN INVENTORY:\n" + "\n".join(inventory)


def analyze(hosts: list[Host], risks: list[Risk], client: anthropic.Anthropic | None = None) -> dict:
    client = client or anthropic.Anthropic()
    with client.beta.messages.stream(
        model=MODEL,
        max_tokens=32000,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": build_prompt(hosts, risks)}],
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": SCHEMA}},
        # If a safety classifier declines, retry on a fallback model automatically.
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
    ) as stream:
        response = stream.get_final_message()

    if response.stop_reason == "refusal":
        raise AnalysisRefused("Claude declined to analyze this scan.")
    if response.stop_reason == "max_tokens":
        raise RuntimeError("The plan was cut off (max_tokens). Try scanning fewer hosts at once.")
    return json.loads(next(b.text for b in response.content if b.type == "text"))
