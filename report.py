
"""report.py: writes the email security audit as one HTML page."""

from __future__ import annotations

from html import escape
from pathlib import Path

STYLE = """
@page { size: A4; margin: 14mm 13mm; }
* { box-sizing: border-box; }
body { font-family: Arial, sans-serif; color: #222; font-size: 10pt;
       line-height: 1.45; margin: 0 auto; max-width: 860px; padding: 28px 24px; }
h1 { font-size: 21pt; margin-bottom: 4px; }
h2 { font-size: 13pt; margin: 22px 0 6px; border-bottom: 2px solid #4b3fd6; padding-bottom: 3px; }
h3 { font-size: 11pt; margin: 0 0 8px; }
p { margin: 0 0 8px; }
.meta { color: #5d5a75; margin-bottom: 14px; }
table { border-collapse: collapse; width: 100%; margin: 4px 0 10px; }
th, td { text-align: left; padding: 5px 7px; border-bottom: 1px solid #ddd; vertical-align: top; }
th { background: #f2f1fa; }
td.num, th.num { text-align: right; white-space: nowrap; }
.level { display: inline-block; padding: 2px 8px; border-radius: 9px; font-weight: bold; }
.low { background: #e3f4e8; color: #17603a; }
.medium { background: #fff2cc; color: #6e5200; }
.high { background: #ffe3d1; color: #8f3400; }
.very-high { background: #fbdde2; color: #911126; }
section.email { border: 1px solid #ddd; border-radius: 8px; padding: 10px 14px; margin: 12px 0; }
table.facts th { width: 22%; background: none; }
code { font-family: Consolas, monospace; font-size: 9pt; word-break: break-all; }
.notes { background: #f7f6fc; border-left: 4px solid #4b3fd6; padding: 8px 12px; }
footer { color: #6d6a85; font-size: 8.5pt; margin-top: 18px; }
"""


def _level(level, score=None):
    css = level.lower().replace(" ", "-")
    shown = f"{level} · {score}" if score is not None else level
    return f'<span class="level {css}">{escape(str(shown))}</span>'


def _row(*cells, nums=()):
    return "<tr>" + "".join(
        f'<td class="num">{c}</td>' if i in nums else f"<td>{c}</td>"
        for i, c in enumerate(cells)
    ) + "</tr>"


def _email(a):
    s = a.sender

    sent_from = escape(
        f"{s.name} <{s.address}>" if s.name else s.address
    )

    checks = ", ".join(
        f'{m.upper()} {escape(a.auth.get(m, "none"))}'
        for m in ("spf", "dkim", "dmarc")
    )

    links = "<br>".join(
        f'{escape(l.text[:60])} → <code>{escape(l.href)}</code>'
        for l in a.links
    ) or "none"

    facts = [
        ("Subject", escape(a.subject) or "(none)"),
        ("From", sent_from),
        ("Reply-To", escape(s.reply_domain) or "-"),
        ("Bounces to", escape(s.return_domain) or "-"),
        ("SPF, DKIM, DMARC", checks),
        ("Route", "<br>".join(escape(h) for h in a.route) or "-"),
        ("Links", links),
        ("Attachments", escape(", ".join(a.attachments)) or "none")
    ]

    rows = "".join(
        f"<tr><th>{k}</th><td>{v}</td></tr>"
        for k, v in facts
    )

    if a.findings:
        signs = "".join(
            _row(
                f"+{f.points}",
                escape(f.message),
                escape(f.evidence)
            )
            for f in a.findings
        )

        signs = (
            "<table><tr><th>Points</th><th>Sign</th>"
            f"<th>Evidence</th></tr>{signs}</table>"
        )
    else:
        signs = "<p>No signs of phishing found.</p>"

    total = sum(
        f.points for f in {f.sign: f for f in a.findings}.values()
    )

    note = (
        f"<p class='meta'>Total points before score limit: {total}.</p>"
        if total > 100 else ""
    )

    return (
        f'<section class="email">'
        f'<h3><span>{escape(a.file)}</span> {_level(a.level, a.score)}</h3>'
        f'<table class="facts">{rows}</table>'
        f'{signs}{note}</section>'
    )


def write_report(path: Path, analyses: list, source: str, notes: str = ""):
    order = sorted(analyses, key=lambda a: (-a.score, a.file))

    counts = {
        name: sum(a.level == name for a in analyses)
        for name in ("Low", "Medium", "High", "Very high")
    }

    summary = ", ".join(
        f"{n} {name}" for name, n in counts.items()
    )

    rows = "".join(
        _row(
            _level(a.level),
            str(a.score),
            escape(Path(a.file).stem),
            escape(a.sender.address),
            escape(a.subject),
            nums=(1,)
        )
        for a in order
    )

    paragraphs = [
        p.strip() for p in notes.split("\n\n") if p.strip()
    ]

    notes_html = "".join(
        f"<p>{escape(' '.join(p.split()))}</p>"
        for p in paragraphs
    )

    if notes_html:
        notes_html = (
            "<h2>Analyst's notes</h2>"
            f'<div class="notes">{notes_html}</div>'
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Email Security Audit</title>
<style>{STYLE}</style>
</head>
<body>
<h1>Email Security Audit</h1>
<p class="meta">{len(analyses)} emails analysed by Mail Check.</p>

<h2>Summary</h2>
<p>{summary}.</p>

<table>
<tr>
<th>Risk</th><th class="num">Score</th>
<th>Email</th><th>From</th><th>Subject</th>
</tr>
{rows}
</table>

{notes_html}

<h2>Each Email</h2>
{''.join(_email(a) for a in order)}

<footer>
Mail Check reads email files only. It never opens links or attachments.
A score is a guide for human review, not a final verdict.
</footer>
</body>
</html>
"""

    Path(path).write_text(html, encoding="utf-8")
