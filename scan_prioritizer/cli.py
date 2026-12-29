"""Command line entry point: python -m scan_prioritizer <scan.xml> [--no-ai] [-o plan.md]"""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from .scan import Host, Risk, find_risks, parse_nmap_xml

ICONS = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}
NO_CREDS = ("No Anthropic credentials found. Run `ant auth login` or set ANTHROPIC_API_KEY, "
            "or use --no-ai to run only the local rules.")


def render_report(path: str, hosts: list[Host], risks: list[Risk], ai: dict | None) -> str:
    out = [
        f"# Remediation Plan: `{Path(path).name}`",
        "",
        f"- Hosts up: **{len(hosts)}**",
        f"- Open services: **{sum(len(h.services) for h in hosts)}**",
        f"- Rule findings: **{len(risks)}**",
    ]
    if ai:
        out += ["", f"## Overall Risk: **{ai['overall_risk'].upper()}**", "", ai["executive_summary"],
                "", "## Prioritized Fixes"]
        for p in sorted(ai["priorities"], key=lambda x: x["rank"]):
            out += [
                "",
                f"### {p['rank']}. {ICONS.get(p['severity'], '')} {p['title']} ({p['effort']})",
                f"**Affected:** {', '.join(f'`{a}`' for a in p['affected'])}",
                "",
                p["why_it_matters"],
                "",
                *[f"{i}. {step}" for i, step in enumerate(p["fix_steps"], 1)],
            ]
        if ai["false_positives"]:
            out += ["", "## Likely False Positives", *[f"- {x}" for x in ai["false_positives"]]]

    out += ["", "## Rule Findings", "", "| Severity | Host:Port | Issue | Fix |", "|---|---|---|---|"]
    out += [f"| {ICONS[r.severity]} {r.severity} | `{r.host}:{r.port}` | {r.issue} | {r.fix} |" for r in risks]
    if not risks:
        out.append("| - | - | No risky services found | - |")

    out += ["", "## Inventory"]
    for h in hosts:
        out.append(f"- **{h.address}** {h.hostname} {('- ' + h.os) if h.os else ''}".rstrip())
        out += [f"  - {s.port}/{s.protocol} {s.name} {s.label}" for s in h.services]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scan_prioritizer",
                                     description="Turn Nmap XML results into a prioritized fix plan with Claude.")
    parser.add_argument("scan", help="Nmap XML file (nmap -sV -oX scan.xml <your network>)")
    parser.add_argument("--no-ai", action="store_true", help="run only the local rules (no API call)")
    parser.add_argument("-o", "--output", help="write the Markdown plan to this file")
    args = parser.parse_args(argv)

    try:
        hosts = parse_nmap_xml(Path(args.scan).read_text())
    except OSError as err:
        print(f"Could not read {args.scan}: {err}", file=sys.stderr)
        return 1
    except ET.ParseError as err:
        print(f"{args.scan} is not valid Nmap XML ({err}). Save scans with -oX.", file=sys.stderr)
        return 1

    risks = find_risks(hosts)
    ai_result = None
    if not args.no_ai:
        import anthropic

        from .ai import AnalysisRefused, analyze

        print("Asking Claude to prioritize the fixes...", file=sys.stderr)
        try:
            ai_result = analyze(hosts, risks)
        except AnalysisRefused as err:
            print(f"{err} Showing rule findings only.", file=sys.stderr)
        except anthropic.AuthenticationError:
            print(NO_CREDS, file=sys.stderr)
            return 1
        except TypeError as err:  # SDK raises this before sending when no credentials exist
            if "authentication" not in str(err):
                raise
            print(NO_CREDS, file=sys.stderr)
            return 1
        except anthropic.APIConnectionError:
            print("Could not reach the Anthropic API. Check your connection, or use --no-ai.", file=sys.stderr)
            return 1
        except anthropic.APIStatusError as err:
            print(f"Anthropic API error ({err.status_code}): {err.message}", file=sys.stderr)
            return 1

    report = render_report(args.scan, hosts, risks, ai_result)
    if args.output:
        Path(args.output).write_text(report)
        print(f"Plan written to {args.output}", file=sys.stderr)
    else:
        print(report)
    return 0
