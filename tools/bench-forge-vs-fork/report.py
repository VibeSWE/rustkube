#!/usr/bin/env python3
"""Render standalone HTML report and Markdown step summary for Forge vs Fork."""
from __future__ import annotations

import argparse
import html
import json
import math
from pathlib import Path
from typing import Any


def esc(v: Any) -> str:
    return html.escape(str(v), quote=True)


def delta(base: float, cand: float, *, higher_is_better: bool) -> tuple[str, str]:
    if not base or not math.isfinite(base) or not math.isfinite(cand):
        return "n/a", "neutral"
    pct = (cand - base) / base * 100.0
    sign = "+" if pct >= 0 else ""
    if abs(pct) < 1.0:
        return f"{sign}{pct:.1f}%", "neutral"
    good = pct > 0 if higher_is_better else pct < 0
    return f"{sign}{pct:.1f}%", ("good" if good else "bad")


def render_markdown(data: dict[str, Any]) -> str:
    ub, fb = data["builds"]["upstream"], data["builds"]["fork"]
    us, fs = data["size"]["upstream"], data["size"]["fork"]
    uc, fc = data["cold_start"]["upstream"], data["cold_start"]["fork"]
    ui, fi = data["import"]["upstream"], data["import"]["fork"]
    ua, fa = data["api"]["upstream"], data["api"]["fork"]

    rows = [
        ("Raw binary (MiB)", f"{us['raw_mib']:.2f}", f"{fs['raw_mib']:.2f}", delta(us["raw_mib"], fs["raw_mib"], higher_is_better=False)[0]),
        ("Compressed xz -6 (MiB)", f"{us['xz_mib']:.2f}", f"{fs['xz_mib']:.2f}", delta(us["xz_mib"], fs["xz_mib"], higher_is_better=False)[0]),
        (".eh_frame (KiB)", f"{us['sections_bytes'].get('.eh_frame', 0)/1024:.1f}", f"{fs['sections_bytes'].get('.eh_frame', 0)/1024:.1f}", delta(us['sections_bytes'].get('.eh_frame', 0), fs['sections_bytes'].get('.eh_frame', 0), higher_is_better=False)[0]),
        ("Build wall time (s)", f"{ub['wall_s']:.1f}", f"{fb['wall_s']:.1f}", delta(ub["wall_s"], fb["wall_s"], higher_is_better=False)[0]),
        ("Build peak RSS (MiB)", f"{ub['peak_rss_mib']:.0f}", f"{fb['peak_rss_mib']:.0f}", delta(ub["peak_rss_mib"], fb["peak_rss_mib"], higher_is_better=False)[0]),
    ]
    u_hwm = ub.get("max_single_proc_hwm_mib")
    f_hwm = fb.get("max_single_proc_hwm_mib")
    if u_hwm is not None or f_hwm is not None:
        uv = float(u_hwm or 0.0)
        fv = float(f_hwm or 0.0)
        rows.append((
            "Build max single-proc HWM (MiB)",
            f"{uv:.0f}" if u_hwm is not None else "n/a",
            f"{fv:.0f}" if f_hwm is not None else "n/a",
            delta(uv, fv, higher_is_better=False)[0] if (u_hwm is not None and f_hwm is not None) else "n/a",
        ))
    rows.extend([
        ("Cold start (ms)", f"{uc['median_ms']:.2f}", f"{fc['median_ms']:.2f}", delta(uc["median_ms"], fc["median_ms"], higher_is_better=False)[0]),
        (f"Snapshot import {data['import']['objects']} (obj/s)", f"{ui['obj_s']:,.0f}", f"{fi['obj_s']:,.0f}", delta(ui["obj_s"], fi["obj_s"], higher_is_better=True)[0]),
        ("API CRUD throughput (ops/s)", f"{ua['ops_s']:,.1f}", f"{fa['ops_s']:,.1f}", delta(ua["ops_s"], fa["ops_s"], higher_is_better=True)[0]),
        ("API get p99 (ms)", f"{ua['p99_get_ms']:.3f}", f"{fa['p99_get_ms']:.3f}", delta(ua["p99_get_ms"], fa["p99_get_ms"], higher_is_better=False)[0]),
        ("Server peak HWM (MiB)", f"{ua['hwm_mib']:.1f}", f"{fa['hwm_mib']:.1f}", delta(ua["hwm_mib"], fa["hwm_mib"], higher_is_better=False)[0]),
    ])
    lines = [
        f"## Forge Upstream ({ub['version']}) vs Fork ({fb['version']})",
        "",
        f"Commit `{data['commit'][:10]}` · policy `{data['policy']}` · `-j{data['build_jobs']}` · `{data['rustc']}` · fork unwind tables `{fb['unwind_tables']}`",
        "",
        "| Metric | Upstream | Fork | Delta |",
        "|---|---:|---:|---:|",
    ]
    for label, u_val, f_val, d in rows:
        lines.append(f"| {label} | {u_val} | {f_val} | {d} |")
    lines.append("")
    if ub.get("peak_procs") or fb.get("peak_procs"):
        lines.extend(["### Peak Build RSS Attribution", ""])
        for variant, title in (("upstream", "Upstream"), ("fork", "Fork")):
            b = data["builds"].get(variant, {})
            procs = b.get("peak_procs") or []
            if not procs:
                continue
            t_s = b.get("peak_t_s")
            t_str = f" at `t={float(t_s):.1f}s`" if t_s is not None else ""
            extras = []
            if b.get("peak_rss_anon_mib") is not None:
                extras.append(f"anon {float(b['peak_rss_anon_mib']):.0f} MiB")
            if b.get("peak_swap_mib"):
                extras.append(f"swap {float(b['peak_swap_mib']):.0f} MiB")
            extra_str = f" ({', '.join(extras)})" if extras else ""
            lines.extend([
                f"**{title}**{t_str}{extra_str}",
                "",
                "| Process | PID | RSS (MiB) | Anon (MiB) |",
                "|---|---:|---:|---:|",
            ])
            for p in procs:
                lines.append(
                    f"| `{p.get('label', 'unknown')}` | {p.get('pid', '')} | "
                    f"{float(p.get('rss_mib', 0.0)):.1f} | {float(p.get('anon_mib', 0.0)):.1f} |"
                )
            lines.append("")
    return "\n".join(lines)


def _bar_pair(label: str, u_val: float, f_val: float, unit: str, *, higher_is_better: bool, fmt: str = ".1f") -> str:
    mx = max(u_val, f_val, 1e-9) * 1.08
    uw = u_val / mx * 100.0
    fw = f_val / mx * 100.0
    d_txt, d_cls = delta(u_val, f_val, higher_is_better=higher_is_better)
    return f"""
    <div class="metric-card">
      <div class="metric-head">
        <span class="metric-name">{esc(label)}</span>
        <span class="badge {d_cls}">{esc(d_txt)}</span>
      </div>
      <div class="bar-line"><span class="tag">Upstream</span><div class="track"><div class="fill up" style="width:{uw:.1f}%"></div></div><span class="num">{format(u_val, fmt)}{esc(unit)}</span></div>
      <div class="bar-line"><span class="tag">Fork</span><div class="track"><div class="fill fk" style="width:{fw:.1f}%"></div></div><span class="num">{format(f_val, fmt)}{esc(unit)}</span></div>
    </div>"""


def render_html(data: dict[str, Any]) -> str:
    ub, fb = data["builds"]["upstream"], data["builds"]["fork"]
    us, fs = data["size"]["upstream"], data["size"]["fork"]
    uc, fc = data["cold_start"]["upstream"], data["cold_start"]["fork"]
    ui, fi = data["import"]["upstream"], data["import"]["fork"]
    ua, fa = data["api"]["upstream"], data["api"]["fork"]

    kpis = [
        ("Raw Binary", f"{fs['raw_mib']:.2f} MiB", f"vs {us['raw_mib']:.2f} MiB", *delta(us["raw_mib"], fs["raw_mib"], higher_is_better=False)),
        ("xz -6 Archive", f"{fs['xz_mib']:.2f} MiB", f"vs {us['xz_mib']:.2f} MiB", *delta(us["xz_mib"], fs["xz_mib"], higher_is_better=False)),
        ("Peak Build RAM", f"{fb['peak_rss_mib']:,.0f} MiB", f"vs {ub['peak_rss_mib']:,.0f} MiB", *delta(ub["peak_rss_mib"], fb["peak_rss_mib"], higher_is_better=False)),
        ("Build Wall Time", f"{fb['wall_s']:.1f} s", f"vs {ub['wall_s']:.1f} s", *delta(ub["wall_s"], fb["wall_s"], higher_is_better=False)),
        ("Snapshot Import", f"{fi['obj_s']:,.0f} obj/s", f"vs {ui['obj_s']:,.0f} obj/s", *delta(ui["obj_s"], fi["obj_s"], higher_is_better=True)),
        ("API Throughput", f"{fa['ops_s']:,.0f} ops/s", f"vs {ua['ops_s']:,.0f} ops/s", *delta(ua["ops_s"], fa["ops_s"], higher_is_better=True)),
    ]
    kpi_html = "".join(
        f'<div class="kpi"><div class="kpi-lbl">{esc(k)}</div><div class="kpi-val">{esc(v)}</div>'
        f'<div class="kpi-sub"><span class="badge {cls}">{esc(dt)}</span> {esc(sub)}</div></div>'
        for k, v, sub, dt, cls in kpis
    )

    charts_html = "".join([
        _bar_pair("Raw binary size (lower is better)", us["raw_mib"], fs["raw_mib"], " MiB", higher_is_better=False, fmt=".2f"),
        _bar_pair("xz -6 compressed size (lower is better)", us["xz_mib"], fs["xz_mib"], " MiB", higher_is_better=False, fmt=".2f"),
        _bar_pair("Build peak RSS (lower is better)", ub["peak_rss_mib"], fb["peak_rss_mib"], " MiB", higher_is_better=False, fmt=",.0f"),
        _bar_pair("Build wall time (lower is better)", ub["wall_s"], fb["wall_s"], " s", higher_is_better=False, fmt=".1f"),
        _bar_pair("Snapshot import (higher is better)", ui["obj_s"], fi["obj_s"], " obj/s", higher_is_better=True, fmt=",.0f"),
        _bar_pair("API CRUD throughput (higher is better)", ua["ops_s"], fa["ops_s"], " ops/s", higher_is_better=True, fmt=",.1f"),
    ])

    sec_rows = []
    for sec in (".text", ".eh_frame", ".eh_frame_hdr", ".rela.dyn", ".relr.dyn", ".rodata", ".data.rel.ro", ".data"):
        uv = us["sections_bytes"].get(sec, 0) / 1024.0
        fv = fs["sections_bytes"].get(sec, 0) / 1024.0
        diff = fv - uv
        d_txt, d_cls = delta(uv, fv, higher_is_better=False) if uv > 0 else ("n/a", "neutral")
        sec_rows.append(
            f"<tr><td>{esc(sec)}</td><td>{uv:,.1f} KiB</td><td>{fv:,.1f} KiB</td>"
            f"<td>{diff:+,.1f} KiB</td><td><span class='badge {d_cls}'>{esc(d_txt)}</span></td></tr>"
        )

    verb_rows = []
    for verb, key in (("GET", "p99_get_ms"), ("CREATE", "p99_create_ms"), ("LIST", "p99_list_ms"), ("UPDATE", "p99_update_ms"), ("DELETE", "p99_delete_ms")):
        uv, fv = ua[key], fa[key]
        d_txt, d_cls = delta(uv, fv, higher_is_better=False)
        verb_rows.append(
            f"<tr><td>{verb} p99</td><td>{uv:.3f} ms</td><td>{fv:.3f} ms</td>"
            f"<td><span class='badge {d_cls}'>{esc(d_txt)}</span></td></tr>"
        )

    u_hwm = ub.get("max_single_proc_hwm_mib")
    f_hwm = fb.get("max_single_proc_hwm_mib")
    build_hwm_row = ""
    if u_hwm is not None or f_hwm is not None:
        uv = float(u_hwm or 0.0)
        fv = float(f_hwm or 0.0)
        d_txt, d_cls = delta(uv, fv, higher_is_better=False) if (u_hwm is not None and f_hwm is not None) else ("n/a", "neutral")
        u_txt = f"{uv:,.0f} MiB" if u_hwm is not None else "n/a"
        f_txt = f"{fv:,.0f} MiB" if f_hwm is not None else "n/a"
        build_hwm_row = (
            f'<tr><td>Build max single-proc HWM</td><td>{u_txt}</td><td>{f_txt}</td>'
            f'<td><span class="badge {d_cls}">{esc(d_txt)}</span></td></tr>'
        )

    rss_panels = []
    for variant, title in (("upstream", "Upstream"), ("fork", "Fork")):
        b = data["builds"].get(variant, {})
        procs = b.get("peak_procs") or []
        if not procs:
            continue
        t_s = b.get("peak_t_s")
        t_str = f" at t={float(t_s):.1f}s" if t_s is not None else ""
        extras = [f"peak {float(b.get('peak_rss_mib', 0.0)):,.0f} MiB"]
        if b.get("peak_rss_anon_mib") is not None:
            extras.append(f"anon {float(b['peak_rss_anon_mib']):,.0f} MiB")
        if b.get("peak_swap_mib"):
            extras.append(f"swap {float(b['peak_swap_mib']):,.0f} MiB")
        if b.get("max_single_proc_hwm_mib") is not None:
            extras.append(f"max single HWM {float(b['max_single_proc_hwm_mib']):,.0f} MiB")
        p_rows = "".join(
            f"<tr><td><code>{esc(p.get('label', 'unknown'))}</code></td>"
            f"<td>{esc(p.get('pid', ''))}</td>"
            f"<td>{float(p.get('rss_mib', 0.0)):,.1f} MiB</td>"
            f"<td>{float(p.get('anon_mib', 0.0)):,.1f} MiB</td></tr>"
            for p in procs
        )
        rss_panels.append(
            f'<div class="panel">'
            f'<div class="metric-head"><span class="metric-name">{esc(title)}{esc(t_str)}</span>'
            f'<span class="tag">{esc(" · ".join(extras))}</span></div>'
            f'<table><thead><tr><th>Process</th><th>PID</th><th>RSS</th><th>Anon</th></tr></thead>'
            f'<tbody>{p_rows}</tbody></table></div>'
        )
    rss_section = (
        f'<h2>Peak Build RSS Attribution</h2>'
        f'<div class="grid2">{"".join(rss_panels)}</div>'
    ) if rss_panels else ""

    api_meta = data.get("api", {})
    api_note = f"{api_meta.get('rounds', len(ua.get('runs', [])))} rounds &middot; {api_meta.get('aggregation', 'median')} &middot; {api_meta.get('storage', 'default')}"

    chron_runs = []
    for variant, label in (("upstream", "Upstream"), ("fork", "Fork")):
        for idx, run in enumerate(api_meta.get(variant, {}).get("runs", []), start=1):
            chron_runs.append((run.get("order", idx * 2 + (0 if variant == "upstream" else 1)), run.get("round", idx), label, run))
    chron_runs.sort(key=lambda t: t[0])
    round_rows = "".join(
        f"<tr><td>#{order} (r{rnd}) {esc(label)}</td>"
        f"<td>{r.get('ops_s', 0.0):,.1f}</td>"
        f"<td>{r.get('p99_get_ms', 0.0):.3f} ms</td>"
        f"<td>{r.get('p99_list_ms', 0.0):.3f} ms</td>"
        f"<td>{r.get('p99_create_ms', 0.0):.3f} ms</td>"
        f"<td>{r.get('p99_update_ms', 0.0):.3f} ms</td>"
        f"<td>{r.get('p99_delete_ms', 0.0):.3f} ms</td>"
        f"<td>{r.get('hwm_mib', 0.0):.1f} MiB</td></tr>"
        for order, rnd, label, r in chron_runs
    )
    rounds_section = (
        f'<h2>Per-Round API Results (chronological)</h2>'
        f'<div class="panel"><table>'
        f'<thead><tr><th>Run</th><th>ops/s</th><th>GET p99</th><th>LIST p99</th><th>CREATE p99</th><th>UPDATE p99</th><th>DELETE p99</th><th>HWM</th></tr></thead>'
        f'<tbody>{round_rows}</tbody></table></div>'
    ) if round_rows else ""

    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Forge Upstream vs Fork Benchmark</title>
<style>
  :root, [data-theme="dark"] {{
    --bg: #0f1115; --card: #161922; --border: #252a38; --text: #e6e9f0; --muted: #8b93a7;
    --track: #222736; --up: #64748b; --fk: #22c55e; --good: #22c55e; --good-bg: rgba(34,197,94,.14);
    --bad: #ef4444; --bad-bg: rgba(239,68,68,.14); --neu: #94a3b8; --neu-bg: rgba(148,163,184,.14);
  }}
  [data-theme="light"] {{
    --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; --text: #0f172a; --muted: #64748b;
    --track: #e2e8f0; --up: #64748b; --fk: #16a34a; --good: #15803d; --good-bg: rgba(22,163,74,.12);
    --bad: #b91c1c; --bad-bg: rgba(185,28,28,.12); --neu: #475569; --neu-bg: rgba(71,85,105,.1);
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 24px 20px 48px; background: var(--bg); color: var(--text); font-family: system-ui, -apple-system, sans-serif; font-size: 14px; line-height: 1.5; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  h1 {{ font-size: 22px; margin: 0 0 6px; letter-spacing: -0.02em; }}
  h2 {{ font-size: 15px; margin: 28px 0 12px; color: var(--text); }}
  .meta {{ color: var(--muted); font-size: 12.5px; margin-bottom: 20px; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.92em; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 22px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .kpi-lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
  .kpi-val {{ font-family: ui-monospace, monospace; font-size: 20px; font-weight: 700; margin: 4px 0; }}
  .kpi-sub {{ font-size: 11.5px; color: var(--muted); display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }}
  .charts {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 12px; }}
  .metric-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .metric-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; gap: 8px; }}
  .metric-name {{ font-size: 12.5px; font-weight: 600; }}
  .bar-line {{ display: grid; grid-template-columns: 70px 1fr 96px; align-items: center; gap: 10px; margin: 6px 0; font-size: 12px; }}
  .tag {{ color: var(--muted); }}
  .track {{ height: 14px; background: var(--track); border-radius: 4px; overflow: hidden; }}
  .fill {{ height: 100%; border-radius: 4px; }}
  .fill.up {{ background: var(--up); }}
  .fill.fk {{ background: var(--fk); }}
  .num {{ font-family: ui-monospace, monospace; text-align: right; font-size: 12px; }}
  .badge {{ display: inline-block; padding: 1px 7px; border-radius: 999px; font-family: ui-monospace, monospace; font-size: 11px; font-weight: 600; }}
  .badge.good {{ color: var(--good); background: var(--good-bg); }}
  .badge.bad {{ color: var(--bad); background: var(--bad-bg); }}
  .badge.neutral {{ color: var(--neu); background: var(--neu-bg); }}
  .grid2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }}
  .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ padding: 7px 8px; border-bottom: 1px solid var(--border); text-align: right; white-space: nowrap; }}
  th:first-child, td:first-child {{ text-align: left; }}
  th {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.03em; color: var(--muted); }}
  td {{ font-family: ui-monospace, monospace; font-size: 12px; }}
  tr:last-child td {{ border-bottom: none; }}
</style>
</head>
<body>
<div class="container">
  <h1>Forge Upstream ({esc(ub['version'])}) vs Fork ({esc(fb['version'])})</h1>
  <div class="meta">
    Commit <code>{esc(data['commit'][:10])}</code> &middot;
    Policy <code>{esc(data['policy'])}</code> &middot;
    <code>-j{esc(data['build_jobs'])}</code> &middot;
    <code>{esc(data['rustc'])}</code> &middot;
    {esc(data['platform'])} &middot;
    Fork unwind tables: <code>{esc(fb['unwind_tables'])}</code> &middot;
    API: {api_note} &middot;
    Generated {esc(data['generated_at'])}
  </div>
  <div class="kpis">{kpi_html}</div>
  <h2>Head-to-Head Metrics</h2>
  <div class="charts">{charts_html}</div>
  <h2>ELF Sections &amp; API Tail Latency</h2>
  <div class="grid2">
    <div class="panel">
      <table>
        <thead><tr><th>Section</th><th>Upstream</th><th>Fork</th><th>Diff</th><th>Delta</th></tr></thead>
        <tbody>{''.join(sec_rows)}</tbody>
      </table>
    </div>
    <div class="panel">
      <table>
        <thead><tr><th>Latency / Memory</th><th>Upstream</th><th>Fork</th><th>Delta</th></tr></thead>
        <tbody>
          {''.join(verb_rows)}
          <tr><td>Cold start</td><td>{uc['median_ms']:.2f} ms</td><td>{fc['median_ms']:.2f} ms</td><td><span class="badge {delta(uc['median_ms'], fc['median_ms'], higher_is_better=False)[1]}">{delta(uc['median_ms'], fc['median_ms'], higher_is_better=False)[0]}</span></td></tr>
          <tr><td>Server HWM</td><td>{ua['hwm_mib']:.1f} MiB</td><td>{fa['hwm_mib']:.1f} MiB</td><td><span class="badge {delta(ua['hwm_mib'], fa['hwm_mib'], higher_is_better=False)[1]}">{delta(ua['hwm_mib'], fa['hwm_mib'], higher_is_better=False)[0]}</span></td></tr>
          {build_hwm_row}
        </tbody>
      </table>
    </div>
  </div>
  {rss_section}
  {rounds_section}
</div>
</body>
</html>
"""


def write_report(data: dict[str, Any], html_out: Path, md_out: Path) -> None:
    html_out.write_text(render_html(data), encoding="utf-8")
    md_out.write_text(render_markdown(data), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--html-out", type=Path, required=True)
    p.add_argument("--md-out", type=Path, required=True)
    args = p.parse_args(argv)
    data = json.loads(args.input.read_text(encoding="utf-8"))
    write_report(data, args.html_out, args.md_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
