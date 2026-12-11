"""Human-readable and machine-readable exports."""

import json
import re
from collections import Counter
from html import escape


def markdown(value):
    return re.sub(r"([\\*_`\[\]])", r"\\\1", escape(value, quote=False))


def render(report, output_format):
    if output_format == "json":
        return json.dumps(report, ensure_ascii=True, indent=2) + "\n"
    coverage = report["coverage"]
    score = f"{coverage['percent']}%" if coverage["percent"] is not None else "—"
    stats = report["stats"]
    issues = report["issues"]
    counts = Counter(issue["severity"] for issue in issues)
    heading = [
        f"# LogGuard report for {markdown(report['repository']) if output_format != 'text' else report['repository']}",
        "",
        f"Coverage **{score}** · {coverage['covered']}/{coverage['total']} failure points",
        f"{stats['parsed_files']}/{stats['files']} files parsed · {stats['functions']} functions · "
        f"{stats['call_edges']} resolved calls · {stats['elapsed_ms']} ms",
        f"{len(issues)} findings · {counts['high']} high · {counts['medium']} medium · {counts['low']} low",
        "",
    ]
    if stats["skipped"]:
        heading.append(
            "Analysis limits and skips — "
            + ", ".join(f"{key.replace('_', ' ')} ({count})" for key, count in stats["skipped"].items())
        )
        heading.append("")
    if output_format == "text":
        lines = [line.replace("**", "").removeprefix("# ") for line in heading]
        for issue in issues:
            lines.extend(
                (
                    f"{issue['severity'].upper():6} {issue['path']}:{issue['line']} "
                    f"{issue['rule']} [{issue['id']}]",
                    f"       {issue['reason']}",
                )
            )
            if issue["patch"]:
                lines.append(issue["patch"]["diff"].rstrip())
        return "\n".join(lines) + "\n"
    architecture = report["architecture"]
    heading.extend(
        [
            "## Repository overview",
            "",
            "Languages · "
            + ", ".join(f"{name} ({count})" for name, count in sorted(architecture["languages"].items())),
            "",
        ]
    )
    for label, key in (
        ("Frameworks", "frameworks"),
        ("Dependencies", "dependencies"),
        ("Logging adapters", "logger_frameworks"),
    ):
        if architecture[key]:
            heading.extend([f"{label} · " + ", ".join(map(markdown, architecture[key])), ""])
    for layer, paths in architecture["layers"].items():
        heading.append(f"- {layer.capitalize()} · " + ", ".join(map(markdown, paths)))
    if architecture["layers"]:
        heading.append("")
    if report["ai"]["provider"] != "off":
        ai = report["ai"]
        heading.extend(
            [
                f"AI advisory · {ai['provider']} · {ai['enriched']} findings enriched · "
                f"{ai['input_tokens']} input and {ai['output_tokens']} output tokens reported",
                "",
            ]
        )
    for issue in issues:
        heading.extend(
            [
                f"## {issue['rule'].replace('-', ' ').title()} · {markdown(issue['path'])}:{issue['line']}",
                "",
                f"{issue['severity'].title()} severity · {issue['confidence']:.0%} confidence · "
                f"{issue['language']} · ID {issue['id']}",
                "",
                f"{markdown(issue['failure'])} {issue['reason']}",
                "",
                issue["benefit"],
                "",
                f"Event level **{issue['level']}**",
                "",
            ]
        )
        for flow in issue["execution_flows"]:
            heading.append("- " + " → ".join(map(markdown, flow)))
        for label, key in (
            ("Original excerpt, literals masked", "original_code"),
            ("Suggested change", "suggested_code"),
        ):
            heading.extend(["", label, "", "~~~", issue[key].replace("~~~", "~ ~ ~"), "~~~"])
        if issue.get("ai_advice"):
            heading.extend(["", issue["ai_advice"]])
        if issue["patch"]:
            heading.extend(["", "~~~diff", issue["patch"]["diff"].rstrip(), "~~~"])
        heading.append("")
    return "\n".join(heading) + "\n"
