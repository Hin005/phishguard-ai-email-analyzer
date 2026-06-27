from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from phishguard.models import EmailAnalysis


def write_json_report(analyses: list[EmailAnalysis], output_path: str | Path) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "email_count": len(analyses),
        "verdict_counts": dict(Counter(item.verdict for item in analyses)),
        "analyses": [item.to_dict() for item in analyses],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_html_report(analyses: list[EmailAnalysis], output_path: str | Path) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html_report(analyses), encoding="utf-8")


def render_html_report(analyses: list[EmailAnalysis]) -> str:
    verdict_counts = Counter(item.verdict for item in analyses)
    signal_counts = Counter(signal.signal_id for item in analyses for signal in item.signals)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = "\n".join(_render_analysis_row(item) for item in sorted(analyses, key=lambda x: -x.risk_score))
    top_signals = "\n".join(
        f"<li><span>{html.escape(rule)}</span><strong>{count}</strong></li>"
        for rule, count in signal_counts.most_common(6)
    )
    if not top_signals:
        top_signals = "<li><span>No signals</span><strong>0</strong></li>"

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PhishGuard AI Report</title>
  <style>
    :root {{
      --bg: #f5f7fb;
      --panel: #ffffff;
      --ink: #172033;
      --muted: #647084;
      --line: #d7deea;
      --accent: #0f766e;
      --bad: #b91c1c;
      --warn: #b45309;
      --review: #2563eb;
      --good: #2f7d32;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }}
    header {{
      padding: 42px max(24px, calc((100vw - 1180px) / 2));
      background: #111827;
      color: #fff;
    }}
    header p {{ color: #cbd5e1; max-width: 820px; margin: 8px 0 0; }}
    main {{ width: min(1180px, calc(100vw - 32px)); margin: 24px auto 48px; }}
    h1, h2 {{ margin: 0; letter-spacing: 0; }}
    h1 {{ font-size: 34px; }}
    h2 {{ font-size: 18px; margin-bottom: 14px; }}
    .metrics {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; }}
    .metric, .panel {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      box-shadow: 0 12px 30px rgba(23, 32, 51, 0.07);
    }}
    .metric {{ padding: 18px; }}
    .metric span {{ color: var(--muted); display: block; font-size: 13px; }}
    .metric strong {{ display: block; font-size: 30px; margin-top: 6px; }}
    .layout {{ display: grid; grid-template-columns: 1fr 320px; gap: 18px; margin-top: 18px; align-items: start; }}
    .panel {{ padding: 20px; overflow: hidden; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ border-bottom: 1px solid var(--line); padding: 12px 10px; text-align: left; vertical-align: top; }}
    th {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0; }}
    .badge {{ display: inline-block; border-radius: 999px; color: #fff; padding: 3px 9px; font-size: 12px; font-weight: 700; }}
    .malicious {{ background: var(--bad); }}
    .suspicious {{ background: var(--warn); }}
    .needs_review {{ background: var(--review); }}
    .benign {{ background: var(--good); }}
    ul {{ list-style: none; padding: 0; margin: 0; }}
    li {{ display: flex; justify-content: space-between; gap: 12px; border-bottom: 1px solid var(--line); padding: 10px 0; }}
    li:last-child {{ border-bottom: 0; }}
    code {{ background: #eef2f7; padding: 2px 6px; border-radius: 5px; }}
    .muted {{ color: var(--muted); }}
    @media (max-width: 860px) {{
      .metrics, .layout {{ grid-template-columns: 1fr; }}
      .table-wrap {{ overflow-x: auto; }}
      table {{ min-width: 820px; }}
      h1 {{ font-size: 28px; }}
    }}
  </style>
</head>
<body>
  <header>
    <h1>PhishGuard AI Email Threat Report</h1>
    <p>Explainable phishing triage for suspicious email samples, including sender authentication, URL risk, brand impersonation, threat-intelligence matches, attachment risk, and social-engineering signals.</p>
    <p class="muted">Generated at {generated_at}</p>
  </header>
  <main>
    <section class="metrics">
      <div class="metric"><span>Emails analyzed</span><strong>{len(analyses)}</strong></div>
      <div class="metric"><span>Malicious</span><strong>{verdict_counts["malicious"]}</strong></div>
      <div class="metric"><span>Suspicious</span><strong>{verdict_counts["suspicious"]}</strong></div>
      <div class="metric"><span>Needs review</span><strong>{verdict_counts["needs_review"]}</strong></div>
    </section>
    <section class="layout">
      <div class="panel">
        <h2>Email Queue</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Verdict</th>
                <th>Score</th>
                <th>Subject</th>
                <th>Sender</th>
                <th>URLs</th>
                <th>Signals</th>
              </tr>
            </thead>
            <tbody>
              {rows}
            </tbody>
          </table>
        </div>
      </div>
      <aside class="panel">
        <h2>Top Signals</h2>
        <ul>{top_signals}</ul>
      </aside>
    </section>
  </main>
</body>
</html>
"""


def _render_analysis_row(item: EmailAnalysis) -> str:
    signals = ", ".join(f"{signal.signal_id} ({signal.weight})" for signal in item.signals)
    if not signals:
        signals = "No risky signals"
    return f"""<tr>
  <td><span class="badge {html.escape(item.verdict)}">{html.escape(item.verdict.upper())}</span></td>
  <td>{item.risk_score}</td>
  <td>{html.escape(item.subject)}</td>
  <td>{html.escape(item.sender)}</td>
  <td>{item.url_count}</td>
  <td>{html.escape(signals)}</td>
</tr>"""
