from __future__ import annotations

import html
import json
import sys

from .models import RunResult

COLORS = {"vulnerable": "\033[1;31m", "safe": "\033[32m", "inconclusive": "\033[33m",
         "skipped": "\033[90m"}
RESET = "\033[0m"


def to_json(result: RunResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=True)


def to_console(result: RunResult) -> str:
    use_color = sys.stdout.isatty()

    def c(v: str, text: str) -> str:
        return f"{COLORS.get(v,'')}{text}{RESET}" if use_color else text

    counts = result.counts()
    out = [f"DiffAuth | target: {result.base_url}",
           f"Requests tested: {len(result.results)}   "
           f"vulnerable={counts['vulnerable']} inconclusive={counts['inconclusive']} "
           f"safe={counts['safe']} skipped={counts['skipped']}", ""]
    for r in result.results:
        out.append(c(r.verdict, f"[{r.verdict.upper()}]") + f" {r.spec.id} "
                   f"{r.spec.method} {r.spec.path} (owner: {r.spec.owner}) - {r.spec.note}")
        for f in r.findings:
            out.append(f"    {f.severity.upper():8} {f.rule_id} vs {f.other_session}: {f.title}")
            out.append(f"      evidence: {f.evidence}")
            out.append(f"      fix:      {f.recommendation}")
        out.append("")
    if counts["vulnerable"]:
        out.append(f"RESULT: {counts['vulnerable']} likely broken-authorization finding(s). "
                   "Verify manually before reporting.")
    else:
        out.append("RESULT: no likely broken-authorization findings in the tested requests.")
    return "\n".join(out)


_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DiffAuth report</title>
<style>
:root{{--bg:#fff;--fg:#1a1a1a;--card:#f4f4f6;--line:#dcdce0;--muted:#666}}
@media (prefers-color-scheme: dark){{:root{{--bg:#16161a;--fg:#ececf0;--card:#222228;--line:#34343c;--muted:#9a9aa5}}}}
body{{font-family:system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px;max-width:960px;margin:auto}}
h1{{margin:0 0 4px}} .muted{{color:var(--muted);font-size:14px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px;min-width:110px}}
.card b{{display:block;font-size:26px}}
.req{{border:1px solid var(--line);border-left-width:6px;border-radius:8px;padding:10px 14px;margin:10px 0;background:var(--card)}}
.vulnerable{{border-left-color:#c0182b}} .inconclusive{{border-left-color:#d9a400}}
.safe{{border-left-color:#2a8fb0}} .skipped{{border-left-color:#888}}
.tag{{font-weight:700;text-transform:uppercase;font-size:12px}}
code{{background:var(--bg);padding:2px 5px;border-radius:4px;word-break:break-word}}
.finding{{margin:6px 0 6px 10px;padding:6px 10px;border-left:3px solid var(--line)}}
</style></head><body>
<h1>DiffAuth report</h1>
<div class="muted">Target: {target} &middot; Generated {when}</div>
<div class="cards">
<div class="card"><span class="muted">Vulnerable</span><b>{vulnerable}</b></div>
<div class="card"><span class="muted">Inconclusive</span><b>{inconclusive}</b></div>
<div class="card"><span class="muted">Safe</span><b>{safe}</b></div>
<div class="card"><span class="muted">Skipped</span><b>{skipped}</b></div>
</div>
<h2>Requests</h2>
{body}
<p class="muted">Differential testing based on response status and size only. Always verify
manually before reporting a vulnerability.</p>
</body></html>"""


def to_html(result: RunResult) -> str:
    e = html.escape
    counts = result.counts()
    blocks = []
    for r in result.results:
        findings_html = "".join(
            f'<div class="finding"><b>{e(f.severity.upper())}</b> {e(f.rule_id)} vs '
            f'{e(f.other_session)}: {e(f.title)}<br><span class="muted">Evidence:</span> '
            f'<code>{e(f.evidence)}</code><br><span class="muted">Fix:</span> {e(f.recommendation)}</div>'
            for f in r.findings)
        blocks.append(
            f'<div class="req {e(r.verdict)}"><span class="tag">{e(r.verdict)}</span> '
            f'{e(r.spec.id)} &middot; {e(r.spec.method)} <code>{e(r.spec.path)}</code> '
            f'&middot; owner: {e(r.spec.owner)}<br><span class="muted">{e(r.spec.note)}</span>'
            + findings_html + "</div>")
    return _HTML.format(target=e(result.base_url), when=e(result.generated_at),
                        vulnerable=counts["vulnerable"], inconclusive=counts["inconclusive"],
                        safe=counts["safe"], skipped=counts["skipped"],
                        body="\n".join(blocks) or "<p>No requests.</p>")
