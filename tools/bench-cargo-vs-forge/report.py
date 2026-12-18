#!/usr/bin/env python3
"""Render standalone HTML benchmark report (with inline SVG graphs) and Markdown summary.

Zero external dependencies: embeds all CSS, SVG charts, and vanilla JS tooltips in a
single offline-capable HTML file suitable as a public GitHub Actions artifact.

Usage:
    python3 tools/bench-cargo-vs-forge/report.py \
        --input bench-out/benchmark-results.json \
        --html-out bench-out/cargo-vs-forge-report.html \
        --md-out bench-out/step-summary.md
"""
from __future__ import annotations

import argparse
import html
import json
import math
import random
import statistics
import sys
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Formatting & delta helpers


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * p
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def compare_samples_pct(
    cargo_vals: list[float] | None,
    forge_vals: list[float] | None,
    *,
    n_boot: int = 2000,
) -> dict[str, Any] | None:
    """Deterministic bootstrap 95% CI for (median(forge) - median(cargo)) / median(cargo) * 100."""
    if not cargo_vals or not forge_vals or len(cargo_vals) < 3 or len(forge_vals) < 3:
        return None
    c = [float(v) for v in cargo_vals if math.isfinite(float(v))]
    f = [float(v) for v in forge_vals if math.isfinite(float(v))]
    if len(c) < 3 or len(f) < 3:
        return None
    cm = statistics.median(c)
    fm = statistics.median(f)
    if cm == 0:
        return None
    rng = random.Random(0)
    nc, nf = len(c), len(f)
    diffs: list[float] = []
    for _ in range(n_boot):
        bc = statistics.median(rng.choices(c, k=nc))
        if bc == 0:
            continue
        bf = statistics.median(rng.choices(f, k=nf))
        diffs.append((bf - bc) / bc * 100.0)
    if not diffs:
        return None
    diffs.sort()
    lo = _percentile(diffs, 0.025)
    hi = _percentile(diffs, 0.975)
    return {
        "n_cargo": nc,
        "n_forge": nf,
        "pct": round((fm - cm) / cm * 100.0, 2),
        "ci95_low": round(lo, 1),
        "ci95_high": round(hi, 1),
        "significant": lo > 0.0 or hi < 0.0,
    }


def fmt_delta_with_ci(
    cargo_v: float,
    forge_v: float,
    *,
    higher_is_better: bool,
    cargo_samples: list[float] | None = None,
    forge_samples: list[float] | None = None,
) -> str:
    d = delta_info(cargo_v, forge_v, higher_is_better=higher_is_better)
    ci = compare_samples_pct(cargo_samples, forge_samples)
    if ci is None:
        return d["text"]
    note = "" if (ci["significant"] or d["winner"] == "tie") else ", ~noise"
    return f"{d['text']} (95% CI [{ci['ci95_low']:+.1f}%, {ci['ci95_high']:+.1f}%]{note})"


def _single_line(val: Any) -> str:
    return " · ".join(line.strip() for line in str(val or "").splitlines() if line.strip())


def _render_three_way_html(data: dict[str, Any]) -> str:
    builds_rel = data["builds"]["release"]
    sizes_rel = data["binary_size"]["release"]
    rt = data["runtime"]
    if "cargo_pgo" not in builds_rel or "cargo_pgo" not in sizes_rel:
        return ""
    rc, rp, rf = builds_rel["cargo"], builds_rel["cargo_pgo"], builds_rel["forge"]
    sc, sp, sf = sizes_rel["cargo"], sizes_rel["cargo_pgo"], sizes_rel["forge"]
    ac, ap, af = rt["api_load"]["cargo"], rt["api_load"].get("cargo_pgo"), rt["api_load"]["forge"]
    uc, up, uf = rt["api_untrained"]["cargo"], rt["api_untrained"].get("cargo_pgo"), rt["api_untrained"]["forge"]
    snap = rt["snapshot_import"]
    sp_snap = snap.get("cargo_pgo")
    rows_html: list[str] = []

    def add_row(label: str, c_s: str, p_s: str, f_s: str, p_v: float, f_v: float, higher: bool, ps: list[float] | None = None, fs: list[float] | None = None) -> None:
        cmp_s = fmt_delta_with_ci(p_v, f_v, higher_is_better=higher, cargo_samples=ps, forge_samples=fs)
        rows_html.append(
            f'<tr><td>{esc(label)}</td><td class="num">{esc(c_s)}</td><td class="num">{esc(p_s)}</td>'
            f'<td class="num">{esc(f_s)}</td><td class="num">{esc(cmp_s)}</td></tr>'
        )

    add_row("Release build wall time", f"{rc['wall_s']:.1f} s", f"{rp['wall_s']:.1f} s", f"{rf['wall_s']:.1f} s", rp["wall_s"], rf["wall_s"], False)
    add_row("Release build peak RAM", f"{rc['peak_rss_mib']:.0f} MiB", f"{rp['peak_rss_mib']:.0f} MiB", f"{rf['peak_rss_mib']:.0f} MiB", rp["peak_rss_mib"], rf["peak_rss_mib"], False)
    add_row("Release binary size (raw)", f"{sc['mib']:.2f} MiB", f"{sp['mib']:.2f} MiB", f"{sf['mib']:.2f} MiB", sp["mib"], sf["mib"], False)
    add_row("Release binary size (xz -6)", f"{sc['xz_mib']:.2f} MiB", f"{sp['xz_mib']:.2f} MiB", f"{sf['xz_mib']:.2f} MiB", sp["xz_mib"], sf["xz_mib"], False)
    if ap:
        add_row("API throughput (CRUD, trained)", f"{ac['throughput_ops_s']:,.1f}/s", f"{ap['throughput_ops_s']:,.1f}/s", f"{af['throughput_ops_s']:,.1f}/s", ap["throughput_ops_s"], af["throughput_ops_s"], True, ap.get("throughput_rounds"), af.get("throughput_rounds"))
        add_row("API worst p99 (CRUD, trained)", f"{ac['worst_p99_ms']:.2f} ms", f"{ap['worst_p99_ms']:.2f} ms", f"{af['worst_p99_ms']:.2f} ms", ap["worst_p99_ms"], af["worst_p99_ms"], False, ap.get("worst_p99_rounds"), af.get("worst_p99_rounds"))
        add_row("Server peak RSS (CRUD)", f"{ac['peak_rss_mib']:.1f} MiB", f"{ap['peak_rss_mib']:.1f} MiB", f"{af['peak_rss_mib']:.1f} MiB", ap["peak_rss_mib"], af["peak_rss_mib"], False, ap.get("peak_rss_rounds"), af.get("peak_rss_rounds"))
        add_row("Server CPU efficiency (CRUD)", f"{ac['ops_per_cpu_s']:,.1f}", f"{ap['ops_per_cpu_s']:,.1f}", f"{af['ops_per_cpu_s']:,.1f}", ap["ops_per_cpu_s"], af["ops_per_cpu_s"], True, ap.get("ops_per_cpu_rounds"), af.get("ops_per_cpu_rounds"))
    if up:
        add_row("API throughput (untrained)", f"{uc['throughput_ops_s']:,.1f}/s", f"{up['throughput_ops_s']:,.1f}/s", f"{uf['throughput_ops_s']:,.1f}/s", up["throughput_ops_s"], uf["throughput_ops_s"], True, up.get("throughput_rounds"), uf.get("throughput_rounds"))
        add_row("API worst p99 (untrained)", f"{uc['worst_p99_ms']:.2f} ms", f"{up['worst_p99_ms']:.2f} ms", f"{uf['worst_p99_ms']:.2f} ms", up["worst_p99_ms"], uf["worst_p99_ms"], False, up.get("worst_p99_rounds"), uf.get("worst_p99_rounds"))
    if sp_snap:
        add_row(f"Snapshot import ({snap['objects']:,} obj)", f"{snap['cargo']['objects_per_s']:,.0f}/s", f"{sp_snap['objects_per_s']:,.0f}/s", f"{snap['forge']['objects_per_s']:,.0f}/s", sp_snap["objects_per_s"], snap["forge"]["objects_per_s"], True, sp_snap.get("objects_per_s_samples"), snap["forge"].get("objects_per_s_samples"))
    return f"""
  <section class="group">
    <h2>3-Way Comparison: Cargo (no PGO) vs Cargo (LLVM PGO) vs Forge (PGO)</h2>
    <article class="card">
      <table class="data-table">
        <thead>
          <tr><th>Metric</th><th class="num">Cargo (no PGO)</th><th class="num">Cargo (LLVM PGO)</th><th class="num">Forge (PGO)</th><th class="num">Forge vs Cargo PGO</th></tr>
        </thead>
        <tbody>{''.join(rows_html)}</tbody>
      </table>
      <p class="desc"><b>What this isolates:</b> Both PGO builds use the exact same training workload (4,096-object dry snapshot import + 6 s ConfigMap API load). Comparing Forge PGO directly against Cargo LLVM PGO separates backend codegen differences from the PGO uplift alone.</p>
    </article>
  </section>"""


def esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def fmt_num(val: float, decimals: int = 1) -> str:
    if not math.isfinite(val):
        return "—"
    if decimals == 0:
        return f"{val:,.0f}"
    return f"{val:,.{decimals}f}"


def delta_info(cargo: float, forge: float, *, higher_is_better: bool) -> dict[str, Any]:
    """Compute human-readable comparison badge between Cargo (baseline) and Forge."""
    if not cargo or not math.isfinite(cargo) or not math.isfinite(forge):
        return {"text": "n/a", "cls": "neutral", "pct": 0.0, "winner": "tie"}
    pct = (forge - cargo) / cargo * 100.0
    if abs(pct) < 1.5:
        return {"text": f"{pct:+.1f}% (~parity)", "cls": "neutral", "pct": pct, "winner": "tie"}
    forge_better = (pct > 0) if higher_is_better else (pct < 0)
    if higher_is_better:
        ratio = forge / cargo if cargo else 1.0
        if ratio >= 1.5:
            label = f"{ratio:.2f}x ({pct:+.1f}%)"
        else:
            label = f"{pct:+.1f}%"
    else:
        ratio = cargo / forge if forge else 1.0
        if forge_better and ratio >= 1.5:
            label = f"{ratio:.2f}x faster ({pct:+.1f}%)"
        else:
            label = f"{pct:+.1f}%"
    return {
        "text": label,
        "cls": "forge-win" if forge_better else "cargo-win",
        "pct": pct,
        "winner": "forge" if forge_better else "cargo",
    }


def nice_max(val: float) -> float:
    if val <= 0:
        return 1.0
    exp = math.floor(math.log10(val))
    base = 10.0 ** exp
    frac = val / base
    for step in (1.0, 1.2, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0):
        if frac <= step:
            return step * base
    return 10.0 * base


# ---------------------------------------------------------------------------
# SVG chart builders (crisp, responsive, tooltip-enabled)


def svg_grouped_hbar(
    rows: list[dict[str, Any]],
    *,
    unit: str,
    higher_is_better: bool,
    decimals: int = 1,
    width: int = 700,
) -> str:
    """Horizontal grouped bar chart comparing Cargo vs Forge across labeled categories."""
    if not rows:
        return '<p class="empty">No data recorded for this chart.</p>'
    max_val = nice_max(max(max(r["cargo"], r["forge"]) for r in rows) * 1.12)
    left = 188
    right = 122
    top = 28
    bottom = 34
    row_h = 54
    bar_h = 16
    bar_gap = 5
    plot_w = width - left - right
    height = top + len(rows) * row_h + bottom

    parts = [
        f'<svg class="chart-svg" viewBox="0 0 {width} {height}" role="img" aria-label="Grouped comparison bar chart">',
        # Legend
        f'<g class="legend" transform="translate({left}, 14)">',
        '<rect x="0" y="-10" width="12" height="12" rx="3" class="bar-cargo"/>',
        '<text x="17" y="0" class="legend-text">Cargo / LLVM</text>',
        '<rect x="115" y="-10" width="12" height="12" rx="3" class="bar-forge"/>',
        '<text x="132" y="0" class="legend-text">Forge</text>',
        f'<text x="{plot_w}" y="0" text-anchor="end" class="axis-hint">'
        f'{"Higher is better ↑" if higher_is_better else "Lower is better ↓"} ({esc(unit)})</text>',
        "</g>",
    ]
    # Vertical gridlines
    ticks = 4
    for i in range(ticks + 1):
        v = max_val * i / ticks
        x = left + plot_w * i / ticks
        parts.append(f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{height - bottom}" class="grid-line"/>')
        parts.append(
            f'<text x="{x:.1f}" y="{height - 12}" text-anchor="middle" class="axis-tick">'
            f'{esc(fmt_num(v, 0 if max_val >= 20 else decimals))}</text>'
        )

    for idx, r in enumerate(rows):
        y0 = top + idx * row_h + 8
        cy_label = y0 + bar_h + bar_gap / 2
        c_val = float(r["cargo"])
        f_val = float(r["forge"])
        cw = max(2.0, plot_w * c_val / max_val) if c_val > 0 else 0.0
        fw = max(2.0, plot_w * f_val / max_val) if f_val > 0 else 0.0
        d = delta_info(c_val, f_val, higher_is_better=higher_is_better)

        parts.append(f'<text x="{left - 12}" y="{cy_label - 2:.1f}" text-anchor="end" class="cat-label">{esc(r["label"])}</text>')
        if r.get("sub"):
            parts.append(f'<text x="{left - 12}" y="{cy_label + 12:.1f}" text-anchor="end" class="cat-sub">{esc(r["sub"])}</text>')

        c_tip = f'{r["label"]} — Cargo: {fmt_num(c_val, decimals)} {unit}'
        f_tip = f'{r["label"]} — Forge: {fmt_num(f_val, decimals)} {unit} ({d["text"]})'

        parts.append(
            f'<rect x="{left}" y="{y0}" width="{cw:.1f}" height="{bar_h}" rx="4" '
            f'class="bar-cargo tip-target" data-tip="{esc(c_tip)}"/>'
        )
        parts.append(
            f'<text x="{left + cw + 6:.1f}" y="{y0 + 12.5:.1f}" class="val-label">'
            f'{esc(fmt_num(c_val, decimals))} {esc(unit)}</text>'
        )
        y1 = y0 + bar_h + bar_gap
        parts.append(
            f'<rect x="{left}" y="{y1}" width="{fw:.1f}" height="{bar_h}" rx="4" '
            f'class="bar-forge tip-target" data-tip="{esc(f_tip)}"/>'
        )
        parts.append(
            f'<text x="{left + fw + 6:.1f}" y="{y1 + 12.5:.1f}" class="val-label val-forge">'
            f'{esc(fmt_num(f_val, decimals))} {esc(unit)}</text>'
        )
        if idx < len(rows) - 1:
            sep_y = top + (idx + 1) * row_h
            parts.append(f'<line x1="{left}" y1="{sep_y}" x2="{left + plot_w}" y2="{sep_y}" class="row-sep"/>')

    parts.append("</svg>")
    return "".join(parts)


def svg_stacked_hbar(
    rows: list[dict[str, Any]],
    segments: list[tuple[str, str, str]],
    *,
    unit: str,
    decimals: int = 2,
    width: int = 700,
) -> str:
    """Horizontal stacked bar chart (used for Forge PGO build phases, incremental splits & ELF sections)."""
    active_segments = [
        seg for seg in segments
        if any(float(r["parts"].get(seg[0], 0.0)) > 0.0 for r in rows)
    ] or segments
    totals = [sum(float(r["parts"].get(k, 0.0)) for k, _, _ in active_segments) for r in rows]
    max_val = nice_max(max(totals, default=1.0) * 1.15)
    left = 150
    right = 110
    bottom = 32
    row_h = 46
    bar_h = 24
    plot_w = width - left - right

    # Layout legend with automatic wrapping so 6-10+ segment legends never clip horizontally.
    legend_items: list[tuple[int, int, str, str]] = []
    lx = left
    ly = 8
    for _, label, color in active_segments:
        item_w = max(72, len(label) * 7 + 28)
        if lx > left and lx + item_w > width - 8:
            lx = left
            ly += 20
        legend_items.append((lx, ly, label, color))
        lx += item_w
    top = ly + 30
    height = top + len(rows) * row_h + bottom

    parts = [f'<svg class="chart-svg" viewBox="0 0 {width} {height}" role="img" aria-label="Stacked breakdown bar chart">']
    for item_x, item_y, label, color in legend_items:
        parts.append(f'<rect x="{item_x}" y="{item_y}" width="11" height="11" rx="2.5" fill="{color}"/>')
        parts.append(f'<text x="{item_x + 15}" y="{item_y + 10}" class="legend-text">{esc(label)}</text>')

    for i in range(5):
        v = max_val * i / 4
        x = left + plot_w * i / 4
        parts.append(f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{height - bottom}" class="grid-line"/>')
        parts.append(
            f'<text x="{x:.1f}" y="{height - 10}" text-anchor="middle" class="axis-tick">'
            f'{esc(fmt_num(v, 0 if max_val >= 20 else decimals))}</text>'
        )

    for idx, r in enumerate(rows):
        y = top + idx * row_h + 10
        parts.append(f'<text x="{left - 12}" y="{y + 16}" text-anchor="end" class="cat-label">{esc(r["label"])}</text>')
        cx = float(left)
        total = 0.0
        for key, seg_label, color in active_segments:
            val = float(r["parts"].get(key, 0.0))
            if val <= 0:
                continue
            total += val
            w = plot_w * val / max_val
            tip = f'{r["label"]} — {seg_label}: {fmt_num(val, decimals)} {unit}'
            parts.append(
                f'<rect x="{cx:.1f}" y="{y}" width="{max(1.0, w):.1f}" height="{bar_h}" '
                f'fill="{color}" class="tip-target" data-tip="{esc(tip)}"/>'
            )
            if w >= 42:
                parts.append(
                    f'<text x="{cx + w / 2:.1f}" y="{y + 16}" text-anchor="middle" class="seg-in-label">'
                    f'{esc(fmt_num(val, 1))}</text>'
                )
            cx += w
        parts.append(
            f'<text x="{cx + 8:.1f}" y="{y + 16}" class="val-label">'
            f'{esc(fmt_num(total, decimals))} {esc(unit)}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def svg_line_timeseries(
    cargo_series: list[dict[str, float]],
    forge_series: list[dict[str, float]],
    *,
    y_key: str,
    y_label: str,
    x_label: str = "Elapsed time (s)",
    width: int = 700,
    height: int = 240,
) -> str:
    """Dual-series line chart comparing Cargo vs Forge over time (RSS MiB or CPU %)."""
    if not cargo_series and not forge_series:
        return '<p class="empty">Time-series samples unavailable on this platform.</p>'
    all_pts = cargo_series + forge_series
    max_t = max((p.get("t", 0.0) for p in all_pts), default=1.0) or 1.0
    max_y = nice_max(max((p.get(y_key, 0.0) for p in all_pts), default=1.0) * 1.1)
    left, right, top, bottom = 64, 24, 30, 38
    pw = width - left - right
    ph = height - top - bottom

    def sx(t: float) -> float:
        return left + pw * (t / max_t)

    def sy(v: float) -> float:
        return top + ph * (1.0 - v / max_y)

    parts = [
        f'<svg class="chart-svg" viewBox="0 0 {width} {height}" role="img" aria-label="Time-series line chart">',
        f'<g class="legend" transform="translate({left}, 16)">',
        '<line x1="0" y1="-4" x2="18" y2="-4" class="line-cargo"/>',
        '<text x="24" y="0" class="legend-text">Cargo / LLVM</text>',
        '<line x1="125" y1="-4" x2="143" y2="-4" class="line-forge"/>',
        '<text x="149" y="0" class="legend-text">Forge</text>',
        f'<text x="{pw}" y="0" text-anchor="end" class="axis-hint">{esc(y_label)}</text>',
        "</g>",
    ]
    # Horizontal gridlines
    for i in range(5):
        v = max_y * i / 4
        y = sy(v)
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + pw}" y2="{y:.1f}" class="grid-line"/>')
        parts.append(
            f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end" class="axis-tick">'
            f'{esc(fmt_num(v, 0 if max_y >= 10 else 1))}</text>'
        )
    # X-axis ticks
    for i in range(5):
        t = max_t * i / 4
        x = sx(t)
        parts.append(f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{top + ph}" class="grid-line grid-v"/>')
        parts.append(f'<text x="{x:.1f}" y="{height - 16}" text-anchor="middle" class="axis-tick">{t:.0f}s</text>')
    parts.append(f'<text x="{left + pw / 2:.1f}" y="{height - 2}" text-anchor="middle" class="axis-hint">{esc(x_label)}</text>')

    def draw_series(pts: list[dict[str, float]], line_cls: str, area_cls: str, name: str) -> None:
        if not pts:
            return
        coords = [(sx(p["t"]), sy(p.get(y_key, 0.0))) for p in pts]
        d_line = " ".join(f'{"M" if i == 0 else "L"}{x:.1f},{y:.1f}' for i, (x, y) in enumerate(coords))
        d_area = f"{d_line} L{coords[-1][0]:.1f},{top + ph:.1f} L{coords[0][0]:.1f},{top + ph:.1f} Z"
        parts.append(f'<path d="{d_area}" class="{area_cls}"/>')
        parts.append(f'<path d="{d_line}" class="{line_cls}"/>')
        # Add sparse interactive markers for hover tooltips (<= 24 points)
        stride = max(1, len(pts) // 24)
        for idx in range(0, len(pts), stride):
            p = pts[idx]
            x, y = coords[idx]
            tip = f'{name} @ {p["t"]:.1f}s: {fmt_num(p.get(y_key, 0.0), 1)} ({y_label})'
            parts.append(
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.2" class="dot-{line_cls} tip-target" data-tip="{esc(tip)}"/>'
            )

    draw_series(cargo_series, "line-cargo", "area-cargo", "Cargo")
    draw_series(forge_series, "line-forge", "area-forge", "Forge")
    parts.append("</svg>")
    return "".join(parts)


def svg_latency_whisker(
    cargo_verbs: dict[str, dict[str, Any]],
    forge_verbs: dict[str, dict[str, Any]],
    verbs: list[str],
    *,
    width: int = 700,
) -> str:
    """Horizontal p50 -> p95 -> p99 latency whisker comparison per API verb (ms)."""
    max_ms = nice_max(
        max(
            (max(cargo_verbs[v]["p99"], forge_verbs[v]["p99"]) for v in verbs if v in cargo_verbs and v in forge_verbs),
            default=1.0,
        ) * 1.15
    )
    left, right, top, bottom = 128, 128, 32, 34
    row_h = 52
    pw = width - left - right
    height = top + len(verbs) * row_h + bottom

    def sx(v: float) -> float:
        return left + pw * (v / max_ms)

    parts = [
        f'<svg class="chart-svg" viewBox="0 0 {width} {height}" role="img" aria-label="Per-verb latency percentiles">',
        f'<g class="legend" transform="translate({left}, 16)">',
        '<circle cx="5" cy="-4" r="4" class="bar-cargo"/>',
        '<text x="14" y="0" class="legend-text">Cargo (● p50, ━ p95, │ p99)</text>',
        '<circle cx="205" cy="-4" r="4" class="bar-forge"/>',
        '<text x="214" y="0" class="legend-text">Forge (● p50, ━ p95, │ p99)</text>',
        f'<text x="{pw}" y="0" text-anchor="end" class="axis-hint">Lower is better ↓ (ms)</text>',
        "</g>",
    ]
    for i in range(5):
        v = max_ms * i / 4
        x = sx(v)
        parts.append(f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{height - bottom}" class="grid-line"/>')
        parts.append(
            f'<text x="{x:.1f}" y="{height - 12}" text-anchor="middle" class="axis-tick">'
            f'{esc(fmt_num(v, 1 if max_ms < 20 else 0))} ms</text>'
        )

    for idx, verb in enumerate(verbs):
        if verb not in cargo_verbs or verb not in forge_verbs:
            continue
        cv, fv = cargo_verbs[verb], forge_verbs[verb]
        y_mid = top + idx * row_h + row_h / 2
        parts.append(f'<text x="{left - 12}" y="{y_mid + 4:.1f}" text-anchor="end" class="cat-label">{esc(verb)}</text>')

        for offset, data, bar_cls, stroke_cls, name in (
            (-10, cv, "bar-cargo", "whisker-cargo", "Cargo"),
            (10, fv, "bar-forge", "whisker-forge", "Forge"),
        ):
            y = y_mid + offset
            x50, x95, x99 = sx(data["p50"]), sx(data["p95"]), sx(data["p99"])
            tip = (
                f'{verb} ({name}): p50={data["p50"]:.2f} ms · p95={data["p95"]:.2f} ms '
                f'· p99={data["p99"]:.2f} ms · mean={data["mean"]:.2f} ms'
            )
            parts.append(f'<g class="tip-target" data-tip="{esc(tip)}">')
            # p50 to p99 whisker line
            parts.append(f'<line x1="{x50:.1f}" y1="{y:.1f}" x2="{x99:.1f}" y2="{y:.1f}" class="{stroke_cls}"/>')
            # Thick band from p50 to p95
            parts.append(
                f'<rect x="{x50:.1f}" y="{y - 3.5:.1f}" width="{max(2.0, x95 - x50):.1f}" height="7" rx="2" class="{bar_cls}" opacity="0.55"/>'
            )
            # p50 dot
            parts.append(f'<circle cx="{x50:.1f}" cy="{y:.1f}" r="4.2" class="{bar_cls}"/>')
            # p99 end cap
            parts.append(f'<line x1="{x99:.1f}" y1="{y - 5.5:.1f}" x2="{x99:.1f}" y2="{y + 5.5:.1f}" class="{stroke_cls}" stroke-width="2.5"/>')
            parts.append(
                f'<text x="{x99 + 7:.1f}" y="{y + 3.5:.1f}" class="val-label">'
                f'{data["p50"]:.2f} / {data["p99"]:.2f} ms</text>'
            )
            parts.append("</g>")
        if idx < len(verbs) - 1:
            sep_y = top + (idx + 1) * row_h
            parts.append(f'<line x1="{left}" y1="{sep_y}" x2="{left + pw}" y2="{sep_y}" class="row-sep"/>')

    parts.append("</svg>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Full HTML report composition


CSS = """
:root {
  color-scheme: light dark;
  --bg: #f6f7f9;
  --panel: #ffffff;
  --panel-soft: #f8fafc;
  --ink: #14181f;
  --muted: #5b6472;
  --line: #e2e8f0;
  --shadow: 0 1px 2px rgb(15 23 42 / 5%), 0 8px 24px rgb(15 23 42 / 5%);
  --cargo: #2563eb;
  --cargo-soft: rgb(37 99 235 / 12%);
  --forge: #ea580c;
  --forge-soft: rgb(234 88 12 / 12%);
  --win: #15803d;
  --win-bg: #dcfce7;
  --cargo-win: #1d4ed8;
  --cargo-win-bg: #dbeafe;
  --neutral: #475569;
  --neutral-bg: #eef2f6;
}
[data-theme="dark"] {
  --bg: #0d1117;
  --panel: #161b22;
  --panel-soft: #1c222b;
  --ink: #e6edf3;
  --muted: #8b949e;
  --line: #30363d;
  --shadow: none;
  --cargo: #60a5fa;
  --cargo-soft: rgb(96 165 250 / 16%);
  --forge: #fb923c;
  --forge-soft: rgb(251 146 60 / 16%);
  --win: #4ade80;
  --win-bg: #122a1b;
  --cargo-win: #93c5fd;
  --cargo-win-bg: #172554;
  --neutral: #94a3b8;
  --neutral-bg: #21262d;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #0d1117;
    --panel: #161b22;
    --panel-soft: #1c222b;
    --ink: #e6edf3;
    --muted: #8b949e;
    --line: #30363d;
    --shadow: none;
    --cargo: #60a5fa;
    --cargo-soft: rgb(96 165 250 / 16%);
    --forge: #fb923c;
    --forge-soft: rgb(251 146 60 / 16%);
    --win: #4ade80;
    --win-bg: #122a1b;
    --cargo-win: #93c5fd;
    --cargo-win-bg: #172554;
    --neutral: #94a3b8;
    --neutral-bg: #21262d;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font: 14.5px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
.wrap { max-width: 1260px; margin: 0 auto; padding: 24px clamp(16px, 3vw, 36px) 56px; }
header.hero {
  display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between; align-items: flex-start;
  padding-bottom: 18px; border-bottom: 1px solid var(--line); margin-bottom: 22px;
}
.hero h1 { margin: 0; font-size: clamp(24px, 3.2vw, 34px); letter-spacing: -0.025em; }
.hero .lead { margin: 6px 0 0; color: var(--muted); max-width: 72ch; }
.meta-strip { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
.chip {
  font-size: 12px; padding: 3px 9px; border-radius: 999px;
  border: 1px solid var(--line); background: var(--panel); color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.chip b { color: var(--ink); }
.btn {
  padding: 7px 12px; border-radius: 8px; border: 1px solid var(--line);
  background: var(--panel); color: var(--ink); font: inherit; font-size: 13px; cursor: pointer;
}
.btn:hover { border-color: var(--muted); }
.kpi-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 14px; margin-bottom: 24px;
}
.kpi {
  background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
  box-shadow: var(--shadow); padding: 15px 16px; display: flex; flex-direction: column; gap: 8px;
}
.kpi-title { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 650; }
.kpi-vals { display: flex; justify-content: space-between; gap: 10px; align-items: baseline; font-variant-numeric: tabular-nums; }
.kpi-col { display: flex; flex-direction: column; }
.kpi-col .lbl { font-size: 11px; color: var(--muted); }
.kpi-col .num { font-size: 19px; font-weight: 720; letter-spacing: -0.02em; }
.kpi-col.cargo .num { color: var(--cargo); }
.kpi-col.forge .num { color: var(--forge); }
.kpi-foot { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); }
.badge {
  display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px;
  font-size: 11.5px; font-weight: 650; font-variant-numeric: tabular-nums; white-space: nowrap;
}
.badge.forge-win { background: var(--win-bg); color: var(--win); }
.badge.cargo-win { background: var(--cargo-win-bg); color: var(--cargo-win); }
.badge.neutral { background: var(--neutral-bg); color: var(--neutral); }
section.group { margin-top: 28px; }
section.group > h2 {
  margin: 0 0 12px; font-size: 19px; letter-spacing: -0.015em;
  display: flex; align-items: center; gap: 10px;
}
.cards-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 16px; }
@media (max-width: 540px) { .cards-2 { grid-template-columns: 1fr; } }
.card {
  background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
  box-shadow: var(--shadow); padding: 18px 18px 16px; display: flex; flex-direction: column; gap: 12px;
  min-width: 0;
}
.card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
.card-head h3 { margin: 0; font-size: 15.5px; font-weight: 680; }
.desc {
  margin: 0; padding: 10px 12px; border-radius: 8px; background: var(--panel-soft);
  border-left: 3px solid var(--line); color: var(--muted); font-size: 13px; line-height: 1.5;
}
.desc b { color: var(--ink); }
.chart-svg { width: 100%; height: auto; display: block; overflow: visible; }
.grid-line { stroke: var(--line); stroke-width: 1; }
.grid-v { stroke-dasharray: 2 3; opacity: 0.7; }
.row-sep { stroke: var(--line); stroke-width: 1; stroke-dasharray: 2 3; opacity: 0.65; }
.axis-tick { fill: var(--muted); font-size: 11px; font-variant-numeric: tabular-nums; }
.axis-hint { fill: var(--muted); font-size: 11px; font-style: italic; }
.legend-text { fill: var(--ink); font-size: 11.5px; font-weight: 550; }
.cat-label { fill: var(--ink); font-size: 12.5px; font-weight: 600; }
.cat-sub { fill: var(--muted); font-size: 10.5px; }
.val-label { fill: var(--ink); font-size: 11.5px; font-variant-numeric: tabular-nums; font-weight: 550; }
.val-forge { fill: var(--forge); }
.seg-in-label { fill: #ffffff; font-size: 10.5px; font-weight: 700; pointer-events: none; }
.bar-cargo { fill: var(--cargo); }
.bar-forge { fill: var(--forge); }
.line-cargo { fill: none; stroke: var(--cargo); stroke-width: 2.2; stroke-linejoin: round; }
.line-forge { fill: none; stroke: var(--forge); stroke-width: 2.2; stroke-linejoin: round; }
.area-cargo { fill: var(--cargo-soft); }
.area-forge { fill: var(--forge-soft); }
.dot-line-cargo { fill: var(--cargo); stroke: var(--panel); stroke-width: 1.4; }
.dot-line-forge { fill: var(--forge); stroke: var(--panel); stroke-width: 1.4; }
.whisker-cargo { stroke: var(--cargo); stroke-width: 2; }
.whisker-forge { stroke: var(--forge); stroke-width: 2; }
.tip-target { cursor: pointer; }
.tip-target:hover { filter: brightness(1.08); }
table.data-table { width: 100%; border-collapse: collapse; font-size: 13px; font-variant-numeric: tabular-nums; }
table.data-table th, table.data-table td {
  padding: 8px 10px; border-bottom: 1px solid var(--line); text-align: left;
}
table.data-table th { color: var(--muted); font-weight: 620; font-size: 12px; }
table.data-table td.num, table.data-table th.num { text-align: right; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
details.raw-json { margin-top: 20px; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 12px 16px; }
details.raw-json summary { cursor: pointer; font-weight: 620; }
details.raw-json pre { max-height: 420px; overflow: auto; font-size: 12px; line-height: 1.4; background: var(--panel-soft); padding: 12px; border-radius: 8px; }
details.diag-drawer { margin-top: 14px; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 10px 14px; }
details.diag-drawer summary { cursor: pointer; font-weight: 620; font-size: 13.5px; color: var(--fg); }
details.diag-drawer .drawer-body { margin-top: 12px; }
.table-wrap { overflow-x: auto; }
.delta-good { color: var(--good); font-weight: 620; }
.delta-bad { color: var(--bad); font-weight: 620; }
.delta-tie { color: var(--muted); }
.diag-subhead { margin: 14px 0 6px; font-size: 13px; color: var(--muted); font-weight: 640; }
#tooltip {
  position: fixed; pointer-events: none; z-index: 999; display: none;
  background: #0f172a; color: #f8fafc; font-size: 12px; padding: 6px 10px;
  border-radius: 6px; box-shadow: 0 6px 18px rgb(0 0 0 / 28%); max-width: 340px;
}
footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12.5px; }
"""

JS = """
(() => {
  const tip = document.getElementById('tooltip');
  document.addEventListener('pointermove', (e) => {
    const el = e.target.closest && e.target.closest('.tip-target');
    if (!el) { tip.style.display = 'none'; return; }
    const msg = el.getAttribute('data-tip');
    if (!msg) { tip.style.display = 'none'; return; }
    tip.textContent = msg;
    tip.style.display = 'block';
    const x = Math.min(window.innerWidth - tip.offsetWidth - 12, e.clientX + 14);
    const y = Math.max(12, e.clientY - tip.offsetHeight - 12);
    tip.style.left = x + 'px';
    tip.style.top = y + 'px';
  });
  const btn = document.getElementById('theme-toggle');
  if (btn) {
    btn.addEventListener('click', () => {
      const root = document.documentElement;
      const cur = root.getAttribute('data-theme');
      const next = cur === 'dark' ? 'light' : cur === 'light' ? 'dark'
        : (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'light' : 'dark');
      root.setAttribute('data-theme', next);
    });
  }
  document.querySelectorAll('[data-copy-target]').forEach((copyBtn) => {
    const origLabel = copyBtn.textContent;
    copyBtn.addEventListener('click', async (e) => {
      e.preventDefault();
      e.stopPropagation();
      const targetId = copyBtn.getAttribute('data-copy-target');
      const pre = targetId ? document.getElementById(targetId) : null;
      if (!pre) return;
      try {
        await navigator.clipboard.writeText(pre.textContent);
        copyBtn.textContent = 'Copied!';
        setTimeout(() => { copyBtn.textContent = origLabel; }, 1500);
      } catch (_) {}
    });
  });
})();
"""


def _elf_section_bytes_map(bin_info: dict[str, Any]) -> dict[str, int]:
    exact = bin_info.get("sections_exact_bytes")
    if isinstance(exact, dict) and exact:
        return {str(k): int(v) for k, v in exact.items()}
    sec_b = bin_info.get("sections_bytes")
    if isinstance(sec_b, dict) and sec_b:
        return {str(k): int(v) for k, v in sec_b.items() if int(v) > 0}
    sec_m = bin_info.get("sections_mib")
    if isinstance(sec_m, dict) and sec_m:
        return {str(k): int(round(float(v) * 1024 * 1024)) for k, v in sec_m.items() if float(v) > 0}
    return {}


def _elf_diff_rows(cargo_bin: dict[str, Any], forge_bin: dict[str, Any], *, limit: int = 24) -> list[dict[str, Any]]:
    cm = _elf_section_bytes_map(cargo_bin)
    fm = _elf_section_bytes_map(forge_bin)
    names = set(cm.keys()) | set(fm.keys())
    rows: list[dict[str, Any]] = []
    for name in names:
        cb = cm.get(name, 0)
        fb = fm.get(name, 0)
        if cb == 0 and fb == 0:
            continue
        diff_b = fb - cb
        pct = ((diff_b / cb) * 100.0) if cb > 0 else (100.0 if fb > 0 else 0.0)
        rows.append({
            "name": name,
            "cargo_b": cb,
            "forge_b": fb,
            "diff_b": diff_b,
            "cargo_mib": cb / (1024 * 1024),
            "forge_mib": fb / (1024 * 1024),
            "diff_mib": diff_b / (1024 * 1024),
            "pct": pct,
            "cargo_zero": cb == 0,
        })
    rows.sort(key=lambda r: (-abs(r["diff_b"]), -max(r["cargo_b"], r["forge_b"]), r["name"]))
    return rows[:limit]


def _render_elf_diff_table(cargo_bin: dict[str, Any], forge_bin: dict[str, Any], *, title: str) -> str:
    rows = _elf_diff_rows(cargo_bin, forge_bin)
    if not rows:
        return ""
    trs: list[str] = []
    for r in rows:
        diff_mib = r["diff_mib"]
        sign = "+" if diff_mib > 0 else ""
        pct_s = "new" if r["cargo_zero"] else f'{sign}{r["pct"]:.1f}%'
        if abs(r["pct"]) < 1.0 and abs(diff_mib) < 0.02:
            cls = "delta-tie"
        elif diff_mib < 0:
            cls = "delta-good"
        else:
            cls = "delta-bad"
        trs.append(
            f'<tr><td class="mono">{esc(r["name"])}</td>'
            f'<td class="num">{r["cargo_mib"]:.3f} MiB</td>'
            f'<td class="num">{r["forge_mib"]:.3f} MiB</td>'
            f'<td class="num {cls}">{sign}{diff_mib:.3f} MiB</td>'
            f'<td class="num {cls}">{esc(pct_s)}</td></tr>'
        )
    has_exact = bool(cargo_bin.get("sections_exact_bytes") or forge_bin.get("sections_exact_bytes"))
    source_note = "exact readelf -S sections" if has_exact else "aggregated section buckets"
    return (
        f'<div class="diag-subhead">{esc(title)} ({source_note}, sorted by |Δ|)</div>'
        '<div class="table-wrap"><table class="data-table">'
        '<thead><tr><th>ELF Section</th><th class="num">Cargo</th><th class="num">Forge</th>'
        '<th class="num">Delta (MiB)</th><th class="num">Delta (%)</th></tr></thead>'
        f'<tbody>{"".join(trs)}</tbody></table></div>'
    )


def _fmt_store_stats(entry: dict[str, Any]) -> str:
    st = entry.get("forge_store")
    if not isinstance(st, dict):
        return "—"
    return f'{st.get("hits", 0)} hits · {st.get("compiled", 0)} compiled · {st.get("added", 0)} stored'


def _render_build_overhead_table(builds: dict[str, Any]) -> str:
    step_defs = [
        ("release", "Release (full)"),
        ("debug_cold", "Debug (cold)"),
        ("incremental_bin", "Incremental bin (edit #1)"),
        ("incremental_bin_warm", "Incremental bin (edit #2 warm)"),
        ("incremental_hot_lib", "Incremental hot lib (edit #1)"),
        ("incremental_hot_lib_warm", "Incremental hot lib (edit #2 warm)"),
    ]
    trs: list[str] = []
    for key, label in step_defs:
        if key not in builds:
            continue
        c = builds[key]["cargo"]
        f = builds[key]["forge"]
        c_fin = f'{c["cargo_finished_s"]:.2f} s' if "cargo_finished_s" in c else "—"
        c_ov = f'{c["wrapper_overhead_s"]:.2f} s' if "wrapper_overhead_s" in c else "—"
        f_fin = f'{f["cargo_finished_s"]:.2f} s' if "cargo_finished_s" in f else "—"
        f_ov = f'{f["wrapper_overhead_s"]:.2f} s' if "wrapper_overhead_s" in f else "—"
        trs.append(
            f'<tr><td>{esc(label)}</td>'
            f'<td class="num">{c["wall_s"]:.2f} s</td>'
            f'<td class="num">{c_fin}</td>'
            f'<td class="num">{c_ov}</td>'
            f'<td class="num">{f["wall_s"]:.2f} s</td>'
            f'<td class="num">{f_fin}</td>'
            f'<td class="num">{f_ov}</td>'
            f'<td class="mono">{esc(_fmt_store_stats(f))}</td></tr>'
        )
    if not trs:
        return ""
    return (
        '<div class="table-wrap"><table class="data-table">'
        '<thead><tr><th>Build Step</th><th class="num">Cargo Wall</th><th class="num">Cargo Compile/Link</th>'
        '<th class="num">Cargo Overhead</th><th class="num">Forge Wall</th><th class="num">Forge Compile/Link</th>'
        '<th class="num">Forge Wrapper/Store</th><th>Forge Store Activity</th></tr></thead>'
        f'<tbody>{"".join(trs)}</tbody></table></div>'
    )


def render_diagnostics_markdown(data: dict[str, Any]) -> str:
    env = data["environment"]
    cfg = data["config"]
    builds = data["builds"]
    sizes = data["binary_size"]

    lines = [
        "### Diagnostics Breakdown (Cargo/LLVM vs Forge)",
        "",
        f"- **Commit:** `{env.get('git_short_sha', 'unknown')}` (`{env.get('git_branch', '')}`) · "
        f"`{env.get('rustc_version', '')}` · Forge `{env.get('forge_version', '')}` (policy `{cfg['forge_policy']}`)",
        f"- **Host:** `{env.get('cpu_model', 'unknown')}` ({env.get('cpu_cores', '')} cores, {env.get('ram_gib', '')} GiB RAM, `-j{cfg['build_jobs']}`)",
        "",
        "#### Build Wall Time vs Compile/Link & Wrapper Overhead",
        "",
        "| Step | Cargo Wall | Cargo Compile/Link | Forge Wall | Forge Compile/Link | Forge Wrapper/Store | Forge Store |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    step_defs = [
        ("release", "Release (full)"),
        ("debug_cold", "Debug (cold)"),
        ("incremental_bin", "Incremental bin (edit #1)"),
        ("incremental_bin_warm", "Incremental bin (edit #2 warm)"),
        ("incremental_hot_lib", "Incremental hot lib (edit #1)"),
        ("incremental_hot_lib_warm", "Incremental hot lib (edit #2 warm)"),
    ]
    for key, label in step_defs:
        if key not in builds:
            continue
        c, f = builds[key]["cargo"], builds[key]["forge"]
        c_fin = f'{c["cargo_finished_s"]:.2f} s' if "cargo_finished_s" in c else "—"
        f_fin = f'{f["cargo_finished_s"]:.2f} s' if "cargo_finished_s" in f else "—"
        f_ov = f'{f["wrapper_overhead_s"]:.2f} s' if "wrapper_overhead_s" in f else "—"
        lines.append(
            f"| {label} | {c['wall_s']:.2f} s | {c_fin} | {f['wall_s']:.2f} s | {f_fin} | {f_ov} | {_fmt_store_stats(f)} |"
        )

    for kind, heading in (("release", "Release Binary ELF Section Deltas"), ("debug", "Debug Binary ELF & DWARF Section Deltas")):
        if kind not in sizes:
            continue
        cb, fb = sizes[kind]["cargo"], sizes[kind]["forge"]
        rows = _elf_diff_rows(cb, fb, limit=12)
        if not rows:
            continue
        lines.extend([
            "",
            f"#### {heading} (`{cb['mib']:.2f}` MiB vs `{fb['mib']:.2f}` MiB)",
            "",
            "| ELF Section | Cargo (MiB) | Forge (MiB) | Delta (MiB) | Delta (%) |",
            "| --- | ---: | ---: | ---: | ---: |",
        ])
        for r in rows:
            sign = "+" if r["diff_mib"] > 0 else ""
            pct_s = "new" if r["cargo_zero"] else f'{sign}{r["pct"]:.1f}%'
            lines.append(
                f"| `{r['name']}` | {r['cargo_mib']:.3f} | {r['forge_mib']:.3f} | {sign}{r['diff_mib']:.3f} | {pct_s} |"
            )

    rt = data.get("runtime", {})
    ic = rt.get("instruction_counts") or {}
    cg = ic.get("cachegrind") or {}
    if cg.get("available") and "snapshot_import" in cg:
        cgs = cg["snapshot_import"]
        cgs_c, cgs_f = cgs["cargo"], cgs["forge"]
        lines.extend([
            "",
            f"#### Deterministic Instruction & Cache Counts (Valgrind Cachegrind, {cgs['objects']} objects)",
            "",
            "| Metric | Cargo / LLVM | Forge | Forge vs Cargo |",
            "| --- | ---: | ---: | ---: |",
            f"| Snapshot Import Ir / object | {cgs_c['ir_per_object']:,.1f} | {cgs_f['ir_per_object']:,.1f} | {delta_info(cgs_c['ir_per_object'], cgs_f['ir_per_object'], higher_is_better=False)['text']} |",
            f"| Snapshot Import L1i misses / 1k obj | {cgs_c['i1mr_per_1k_objects']:,.1f} ({cgs_c['l1_i_miss_pct']:.3f}%) | {cgs_f['i1mr_per_1k_objects']:,.1f} ({cgs_f['l1_i_miss_pct']:.3f}%) | {delta_info(cgs_c['i1mr_per_1k_objects'], cgs_f['i1mr_per_1k_objects'], higher_is_better=False)['text']} |",
            f"| Snapshot Import data refs / object | {cgs_c['data_refs_per_object']:,.1f} | {cgs_f['data_refs_per_object']:,.1f} | {delta_info(cgs_c['data_refs_per_object'], cgs_f['data_refs_per_object'], higher_is_better=False)['text']} |",
            f"| Snapshot Import branch misses / obj | {cgs_c['branch_misses_per_object']:.2f} ({cgs_c['branch_miss_pct']:.2f}%) | {cgs_f['branch_misses_per_object']:.2f} ({cgs_f['branch_miss_pct']:.2f}%) | {delta_info(cgs_c['branch_misses_per_object'], cgs_f['branch_misses_per_object'], higher_is_better=False)['text']} |",
        ])
        if "ha_pki_3voter" in cg:
            cgp_c, cgp_f = cg["ha_pki_3voter"]["cargo"], cg["ha_pki_3voter"]["forge"]
            lines.append(
                f"| 3-voter ha-pki total Ir | {cgp_c['ir']:,} | {cgp_f['ir']:,} | {delta_info(cgp_c['ir'], cgp_f['ir'], higher_is_better=False)['text']} |"
            )

    api_c_os = (rt.get("api_load", {}).get("cargo") or {}).get("os_ops")
    api_f_os = (rt.get("api_load", {}).get("forge") or {}).get("os_ops")
    if isinstance(api_c_os, dict) and isinstance(api_f_os, dict):
        lines.extend([
            "",
            "#### Server Kernel Operations (API CRUD, per 1,000 ops)",
            "",
            "| Metric | Cargo / LLVM | Forge | Forge vs Cargo |",
            "| --- | ---: | ---: | ---: |",
            f"| Syscalls / 1k ops | {api_c_os['syscalls_per_1k_ops']:,.1f} | {api_f_os['syscalls_per_1k_ops']:,.1f} | {delta_info(api_c_os['syscalls_per_1k_ops'], api_f_os['syscalls_per_1k_ops'], higher_is_better=False)['text']} |",
            f"| Context switches / 1k ops | {api_c_os['ctxt_switches_per_1k_ops']:,.1f} | {api_f_os['ctxt_switches_per_1k_ops']:,.1f} | {delta_info(api_c_os['ctxt_switches_per_1k_ops'], api_f_os['ctxt_switches_per_1k_ops'], higher_is_better=False)['text']} |",
            f"| Minor page faults / 1k ops | {api_c_os['minflt_per_1k_ops']:,.2f} | {api_f_os['minflt_per_1k_ops']:,.2f} | {delta_info(api_c_os['minflt_per_1k_ops'], api_f_os['minflt_per_1k_ops'], higher_is_better=False)['text']} |",
            f"| I/O KiB / 1k ops | {api_c_os['io_kib_per_1k_ops']:,.1f} | {api_f_os['io_kib_per_1k_ops']:,.1f} | {delta_info(api_c_os['io_kib_per_1k_ops'], api_f_os['io_kib_per_1k_ops'], higher_is_better=False)['text']} |",
        ])

    lines.append("")
    return "\n".join(lines)


def _kpi_card(title: str, cargo_s: str, forge_s: str, cargo_v: float, forge_v: float, *, higher_is_better: bool, note: str) -> str:
    d = delta_info(cargo_v, forge_v, higher_is_better=higher_is_better)
    return (
        '<div class="kpi">'
        f'<div class="kpi-title">{esc(title)}</div>'
        '<div class="kpi-vals">'
        f'<div class="kpi-col cargo"><span class="lbl">Cargo</span><span class="num">{esc(cargo_s)}</span></div>'
        f'<div class="kpi-col forge"><span class="lbl">Forge</span><span class="num">{esc(forge_s)}</span></div>'
        "</div>"
        '<div class="kpi-foot">'
        f'<span>{esc(note)}</span>'
        f'<span class="badge {d["cls"]}">{esc(d["text"])}</span>'
        "</div>"
        "</div>"
    )


def render_html(data: dict[str, Any]) -> str:
    env = data["environment"]
    cfg = data["config"]
    builds = data["builds"]
    sizes = data["binary_size"]
    rt = data["runtime"]

    rel_c = builds["release"]["cargo"]
    rel_f = builds["release"]["forge"]
    sz_c = sizes["release"]["cargo"]
    sz_f = sizes["release"]["forge"]
    api_c = rt["api_load"]["cargo"]
    api_f = rt["api_load"]["forge"]
    unt_c = rt["api_untrained"]["cargo"]
    unt_f = rt["api_untrained"]["forge"]
    snap = rt["snapshot_import"]
    cli = rt["cli_ops"]

    # Executive KPI cards
    kpis = [
        _kpi_card(
            "Release Build Time",
            f'{rel_c["wall_s"]:.1f}s',
            f'{rel_f["wall_s"]:.1f}s',
            rel_c["wall_s"], rel_f["wall_s"],
            higher_is_better=False,
            note=f'Cargo {cfg["cargo_release_profile"]} vs Forge PGO ({cfg["forge_policy"]})',
        ),
        _kpi_card(
            "Release Binary Size",
            f'{sz_c["mib"]:.2f} MiB',
            f'{sz_f["mib"]:.2f} MiB',
            sz_c["mib"], sz_f["mib"],
            higher_is_better=False,
            note=f'xz: {sz_c["xz_mib"]:.2f} vs {sz_f["xz_mib"]:.2f} MiB',
        ),
        _kpi_card(
            "API Throughput (CRUD)",
            f'{api_c["throughput_ops_s"]:,.0f}/s',
            f'{api_f["throughput_ops_s"]:,.0f}/s',
            api_c["throughput_ops_s"], api_f["throughput_ops_s"],
            higher_is_better=True,
            note=f'Trained · {cfg["concurrency"]} workers × {cfg["rounds"]}r',
        ),
        _kpi_card(
            "API Throughput (Untrained)",
            f'{unt_c["throughput_ops_s"]:,.0f}/s',
            f'{unt_f["throughput_ops_s"]:,.0f}/s',
            unt_c["throughput_ops_s"], unt_f["throughput_ops_s"],
            higher_is_better=True,
            note="Secrets + PATCH + 4KiB LIST",
        ),
        _kpi_card(
            "Peak Server Memory",
            f'{api_c["peak_rss_mib"]:.1f} MiB',
            f'{api_f["peak_rss_mib"]:.1f} MiB',
            api_c["peak_rss_mib"], api_f["peak_rss_mib"],
            higher_is_better=False,
            note=f'Idle: {api_c["idle_rss_mib"]:.1f} vs {api_f["idle_rss_mib"]:.1f} MiB',
        ),
        _kpi_card(
            "CPU Efficiency (CRUD)",
            f'{api_c["ops_per_cpu_s"]:,.0f}',
            f'{api_f["ops_per_cpu_s"]:,.0f}',
            api_c["ops_per_cpu_s"], api_f["ops_per_cpu_s"],
            higher_is_better=True,
            note="ops per server CPU-sec",
        ),
    ]

    # --- Section 1: Build Speed & Resources ---
    build_rows = [
        {
            "label": "Release (full)",
            "sub": f'{cfg["cargo_release_profile"]} vs PGO {cfg["forge_policy"]}',
            "cargo": rel_c["wall_s"],
            "forge": rel_f["wall_s"],
        }
    ]
    if "debug_cold" in builds:
        build_rows.append({
            "label": "Debug (cold)",
            "sub": "fresh target dir",
            "cargo": builds["debug_cold"]["cargo"]["wall_s"],
            "forge": builds["debug_cold"]["forge"]["wall_s"],
        })
    has_warm_inc = "incremental_bin_warm" in builds or "incremental_hot_lib_warm" in builds
    if "incremental_bin" in builds:
        build_rows.append({
            "label": "Incremental bin (edit #1)" if has_warm_inc else "Incremental (binary)",
            "sub": "post-cold rustkube/main.rs" if has_warm_inc else "edit rustkube/main.rs",
            "cargo": builds["incremental_bin"]["cargo"]["wall_s"],
            "forge": builds["incremental_bin"]["forge"]["wall_s"],
        })
    if "incremental_bin_warm" in builds:
        build_rows.append({
            "label": "Incremental bin (edit #2)",
            "sub": "warm steady-state main.rs",
            "cargo": builds["incremental_bin_warm"]["cargo"]["wall_s"],
            "forge": builds["incremental_bin_warm"]["forge"]["wall_s"],
        })
    if "incremental_hot_lib" in builds:
        build_rows.append({
            "label": "Incremental lib (edit #1)" if has_warm_inc else "Incremental (hot lib)",
            "sub": "post-cold rk-wire/lib.rs" if has_warm_inc else "edit rk-wire/lib.rs",
            "cargo": builds["incremental_hot_lib"]["cargo"]["wall_s"],
            "forge": builds["incremental_hot_lib"]["forge"]["wall_s"],
        })
    if "incremental_hot_lib_warm" in builds:
        build_rows.append({
            "label": "Incremental lib (edit #2)",
            "sub": "warm steady-state rk-wire",
            "cargo": builds["incremental_hot_lib_warm"]["cargo"]["wall_s"],
            "forge": builds["incremental_hot_lib_warm"]["forge"]["wall_s"],
        })
    chart_build_speed = svg_grouped_hbar(build_rows, unit="s", higher_is_better=False, decimals=1)

    inc_split_rows: list[dict[str, Any]] = []
    for inc_key, inc_label in (
        ("incremental_bin", "Bin edit #1"),
        ("incremental_bin_warm", "Bin edit #2"),
        ("incremental_hot_lib", "Lib edit #1"),
        ("incremental_hot_lib_warm", "Lib edit #2"),
    ):
        if inc_key not in builds:
            continue
        ic_c, ic_f = builds[inc_key]["cargo"], builds[inc_key]["forge"]
        if "cargo_finished_s" in ic_c or "cargo_finished_s" in ic_f:
            c_fin = ic_c.get("cargo_finished_s", ic_c["wall_s"])
            c_ov = max(0.0, ic_c["wall_s"] - c_fin)
            f_fin = ic_f.get("cargo_finished_s", ic_f["wall_s"])
            f_ov = max(0.0, ic_f["wall_s"] - f_fin)
            inc_split_rows.append({"label": f"Cargo · {inc_label}", "parts": {"compile_link": c_fin, "overhead": c_ov}})
            inc_split_rows.append({"label": f"Forge · {inc_label}", "parts": {"compile_link": f_fin, "overhead": f_ov}})
    inc_split_card = ""
    if inc_split_rows:
        chart_inc_split = svg_stacked_hbar(
            inc_split_rows,
            [
                ("compile_link", "Cargo compile + link", "#2563eb"),
                ("overhead", "Wrapper / store overhead", "#f97316"),
            ],
            unit="s",
            decimals=2,
        )
        inc_split_card = (
            '<article class="card" style="grid-column:1 / -1">'
            '<div class="card-head"><h3>Incremental Rebuild Split (Compile/Link vs Wrapper/Store Overhead)</h3></div>'
            f'{chart_inc_split}'
            '<p class="desc"><b>What this represents:</b> Splits each incremental rebuild wall time into Cargo\'s reported <code>Finished ... in X.XXs</code> compile/link duration versus process startup, wrapper, and Forge store bookkeeping overhead. Distinguishes actual compiler/linker speed from fixed wrapper latency.</p>'
            '</article>'
        )
    build_overhead_table = _render_build_overhead_table(builds)

    phases = rel_f.get("phases", {})
    phase_rows = [
        {"label": f'Cargo ({cfg["cargo_release_profile"]})', "parts": {"cargo_compile": rel_c["wall_s"]}},
        {
            "label": f'Forge PGO ({cfg["forge_policy"]})',
            "parts": {
                "gen": phases.get("gen_s", 0.0),
                "train": phases.get("train_import_s", 0.0) + phases.get("train_api_s", 0.0),
                "use": phases.get("use_s", 0.0),
                "verify": phases.get("verify_s", 0.0),
            },
        },
    ]
    phase_segments = [
        ("cargo_compile", "Cargo compile + LTO", "#2563eb"),
        ("gen", "Forge Pass 1 (gen)", "#fb923c"),
        ("train", "PGO training run", "#eab308"),
        ("use", "Forge Pass 2 (PGO relink)", "#ea580c"),
        ("verify", "Verify", "#9a3412"),
    ]
    chart_pgo_phases = svg_stacked_hbar(phase_rows, phase_segments, unit="s", decimals=1)

    build_res_rows = [
        {"label": "Release Peak RAM", "sub": "sum of parallel rustc", "cargo": rel_c["peak_rss_mib"], "forge": rel_f["peak_rss_mib"]},
    ]
    if "debug_cold" in builds:
        build_res_rows.append({
            "label": "Debug Cold Peak RAM",
            "sub": "sum of parallel rustc",
            "cargo": builds["debug_cold"]["cargo"]["peak_rss_mib"],
            "forge": builds["debug_cold"]["forge"]["peak_rss_mib"],
        })
    chart_build_ram = svg_grouped_hbar(build_res_rows, unit="MiB", higher_is_better=False, decimals=0)

    build_cpu_rows = [
        {"label": "Release CPU Time", "sub": "total user + sys", "cargo": rel_c["cpu_s"], "forge": rel_f["cpu_s"]},
    ]
    if "debug_cold" in builds:
        build_cpu_rows.append({
            "label": "Debug Cold CPU Time",
            "sub": "total user + sys",
            "cargo": builds["debug_cold"]["cargo"]["cpu_s"],
            "forge": builds["debug_cold"]["forge"]["cpu_s"],
        })
    chart_build_cpu = svg_grouped_hbar(build_cpu_rows, unit="CPU-s", higher_is_better=False, decimals=1)

    chart_build_rss_ts = svg_line_timeseries(
        rel_c.get("series", []), rel_f.get("series", []), y_key="rss_mib", y_label="Aggregate Build RSS (MiB)"
    )

    # --- Section 2: Binary Size & ELF Breakdown ---
    size_rows = [
        {"label": "Release (raw ELF)", "sub": "stripped executable", "cargo": sz_c["mib"], "forge": sz_f["mib"]},
        {"label": "Release (gzip -6)", "sub": "OCI layer transfer", "cargo": sz_c["gzip_mib"], "forge": sz_f["gzip_mib"]},
        {"label": "Release (xz -6)", "sub": "release tarball", "cargo": sz_c["xz_mib"], "forge": sz_f["xz_mib"]},
    ]
    if "debug" in sizes:
        size_rows.append({
            "label": "Debug (raw ELF)",
            "sub": "unstripped dev binary",
            "cargo": sizes["debug"]["cargo"]["mib"],
            "forge": sizes["debug"]["forge"]["mib"],
        })
        if "xz_mib" in sizes["debug"]["cargo"] and "xz_mib" in sizes["debug"]["forge"]:
            size_rows.append({
                "label": "Debug (xz -6)",
                "sub": "compressed dev binary",
                "cargo": sizes["debug"]["cargo"]["xz_mib"],
                "forge": sizes["debug"]["forge"]["xz_mib"],
            })
    chart_binary_size = svg_grouped_hbar(size_rows, unit="MiB", higher_is_better=False, decimals=2)

    elf_rows = [
        {"label": "Cargo Release", "parts": sz_c["sections_mib"]},
        {"label": "Forge Release", "parts": sz_f["sections_mib"]},
    ]
    elf_segments = [
        (".text", ".text (code)", "#2563eb"),
        (".rodata", ".rodata", "#0d9488"),
        (".data", ".data / GOT", "#d97706"),
        (".eh_frame", ".eh_frame", "#7c3aed"),
        (".bss", ".bss", "#64748b"),
        ("other", "other", "#94a3b8"),
    ]
    chart_elf_sections = svg_stacked_hbar(elf_rows, elf_segments, unit="MiB", decimals=2)

    debug_elf_card = ""
    if "debug" in sizes and "sections_mib" in sizes["debug"]["cargo"] and "sections_mib" in sizes["debug"]["forge"]:
        dbg_c_sec = sizes["debug"]["cargo"]["sections_mib"]
        dbg_f_sec = sizes["debug"]["forge"]["sections_mib"]
        dbg_elf_rows = [
            {"label": "Cargo Debug", "parts": dbg_c_sec},
            {"label": "Forge Debug", "parts": dbg_f_sec},
        ]
        dbg_elf_segments = [
            (".text", ".text (code)", "#2563eb"),
            (".rodata", ".rodata", "#0d9488"),
            (".data", ".data / GOT", "#d97706"),
            (".eh_frame", ".eh_frame", "#7c3aed"),
            (".debug_info", ".debug_info", "#ec4899"),
            (".debug_str", ".debug_str", "#f43f5e"),
            (".debug_line", ".debug_line", "#e11d48"),
            (".debug_other", ".debug_* other", "#fb7185"),
            (".symtab_strtab", ".symtab / .strtab", "#14b8a6"),
            ("other", "other", "#94a3b8"),
        ]
        chart_dbg_elf = svg_stacked_hbar(dbg_elf_rows, dbg_elf_segments, unit="MiB", decimals=2)
        debug_elf_card = (
            '<article class="card" style="grid-column:1 / -1">'
            '<div class="card-head"><h3>ELF &amp; DWARF Section Composition (Debug Binary)</h3></div>'
            f'{chart_dbg_elf}'
            '<p class="desc"><b>What this represents:</b> Breaks down the unstripped <code>dev</code> binary into code/data plus individual DWARF debug sections (<code>.debug_info</code>, <code>.debug_str</code>, <code>.debug_line</code>, other <code>.debug_*</code>) and symbol tables (<code>.symtab</code>/<code>.strtab</code>). Exposes whether debug size growth comes from executable code or redundant debug metadata.</p>'
            '</article>'
        )

    elf_diff_tables = _render_elf_diff_table(sz_c, sz_f, title="Release Binary")
    if "debug" in sizes:
        elf_diff_tables += _render_elf_diff_table(sizes["debug"]["cargo"], sizes["debug"]["forge"], title="Debug Binary")

    # --- Section 3: Throughput & CPU Efficiency ---
    tp_rows = [
        {"label": "API CRUD (Trained)", "sub": "ConfigMap CRUD + LIST", "cargo": api_c["throughput_ops_s"], "forge": api_f["throughput_ops_s"]},
        {"label": "API Untrained", "sub": "Secrets + PATCH + LIST", "cargo": unt_c["throughput_ops_s"], "forge": unt_f["throughput_ops_s"]},
        {"label": "CPU Eff. (Trained)", "sub": "ops per server CPU-s", "cargo": api_c["ops_per_cpu_s"], "forge": api_f["ops_per_cpu_s"]},
        {"label": "CPU Eff. (Untrained)", "sub": "ops per server CPU-s", "cargo": unt_c["ops_per_cpu_s"], "forge": unt_f["ops_per_cpu_s"]},
    ]
    chart_throughput = svg_grouped_hbar(tp_rows, unit="ops/s", higher_is_better=True, decimals=0)

    snap_rows = [
        {"label": "Snapshot Import", "sub": f'{snap["objects"]:,} objects', "cargo": snap["cargo"]["objects_per_s"], "forge": snap["forge"]["objects_per_s"]},
    ]
    chart_snapshot_tp = svg_grouped_hbar(snap_rows, unit="obj/s", higher_is_better=True, decimals=0)

    # --- Section 4: Per-Verb API Latency ---
    chart_lat_trained = svg_latency_whisker(
        api_c["per_verb"], api_f["per_verb"], list(api_c["per_verb"].keys())
    )
    chart_lat_untrained = svg_latency_whisker(
        unt_c["per_verb"], unt_f["per_verb"], list(unt_c["per_verb"].keys())
    )

    # --- Section 5: Runtime Memory & CPU ---
    mem_rows = [
        {"label": "Idle RSS (Booted)", "sub": "at /readyz 200", "cargo": api_c["idle_rss_mib"], "forge": api_f["idle_rss_mib"]},
        {"label": "Mean RSS (CRUD)", "sub": "under sustained load", "cargo": api_c["mean_rss_mib"], "forge": api_f["mean_rss_mib"]},
        {"label": "Peak RSS (CRUD)", "sub": "high-water mark", "cargo": api_c["peak_rss_mib"], "forge": api_f["peak_rss_mib"]},
        {"label": "Peak RSS (Untrained)", "sub": "Secrets + 4KiB CMs", "cargo": unt_c["peak_rss_mib"], "forge": unt_f["peak_rss_mib"]},
        {"label": "Peak RSS (Import)", "sub": "offline transcode", "cargo": snap["cargo"]["peak_rss_mib"], "forge": snap["forge"]["peak_rss_mib"]},
    ]
    chart_runtime_mem = svg_grouped_hbar(mem_rows, unit="MiB", higher_is_better=False, decimals=1)
    chart_api_rss_ts = svg_line_timeseries(
        api_c.get("series", []), api_f.get("series", []), y_key="rss_mib", y_label="Server RSS (MiB)"
    )

    cpu_cost_rows = [
        {"label": "CRUD CPU / 1k ops", "sub": "server CPU ms per 1k req", "cargo": api_c["cpu_ms_per_1k_ops"], "forge": api_f["cpu_ms_per_1k_ops"]},
        {"label": "Untrained CPU / 1k", "sub": "server CPU ms per 1k req", "cargo": unt_c["cpu_ms_per_1k_ops"], "forge": unt_f["cpu_ms_per_1k_ops"]},
    ]
    chart_cpu_cost = svg_grouped_hbar(cpu_cost_rows, unit="ms", higher_is_better=False, decimals=1)
    chart_api_cpu_ts = svg_line_timeseries(
        api_c.get("series", []), api_f.get("series", []), y_key="cpu_pct", y_label="Server CPU Utilization (%)"
    )

    # --- Section 6: Startup & CLI Ops ---
    cli_rows = [
        {"label": "Server Boot (/readyz)", "sub": "spawn → HTTP 200", "cargo": api_c["startup_ready_ms"], "forge": api_f["startup_ready_ms"]},
        {"label": "3-Voter PKI (ha-pki)", "sub": "X.509 cert + keygen", "cargo": cli["ha_pki_3voter"]["cargo"]["wall_ms"]["median"], "forge": cli["ha_pki_3voter"]["forge"]["wall_ms"]["median"]},
        {"label": "CLI Cold Start", "sub": "features -o json", "cargo": cli["features_cold_start"]["cargo"]["wall_ms"]["median"], "forge": cli["features_cold_start"]["forge"]["wall_ms"]["median"]},
    ]
    chart_cli = svg_grouped_hbar(cli_rows, unit="ms", higher_is_better=False, decimals=1)

    # --- Section 7: Instruction Counts, Cache/Branch Behavior & Kernel Operations ---
    ic = rt.get("instruction_counts") or {}
    cg = ic.get("cachegrind") or {}
    pf = ic.get("perf_stat") or {}
    sec7_cards: list[str] = []

    if cg.get("available") and "snapshot_import" in cg:
        cgs = cg["snapshot_import"]
        cgs_c, cgs_f = cgs["cargo"], cgs["forge"]
        cg_rows = [
            {
                "label": "Import Inst / Obj",
                "sub": f'{cgs["objects"]} obj (k inst)',
                "cargo": round(cgs_c["ir_per_object"] / 1000.0, 2),
                "forge": round(cgs_f["ir_per_object"] / 1000.0, 2),
            },
            {
                "label": "Import Data Refs",
                "sub": "Dr+Dw per obj (k)",
                "cargo": round(cgs_c["data_refs_per_object"] / 1000.0, 2),
                "forge": round(cgs_f["data_refs_per_object"] / 1000.0, 2),
            },
        ]
        if "ha_pki_3voter" in cg:
            cgp_c, cgp_f = cg["ha_pki_3voter"]["cargo"], cg["ha_pki_3voter"]["forge"]
            cg_rows.append({
                "label": "3-Voter PKI Inst",
                "sub": "total M instructions",
                "cargo": round(cgp_c["ir"] / 1_000_000.0, 2),
                "forge": round(cgp_f["ir"] / 1_000_000.0, 2),
            })
        chart_cg_inst = svg_grouped_hbar(cg_rows, unit="", higher_is_better=False, decimals=2)

        def _cg_tr(label: str, cs: str, fs: str, cv: float, fv: float) -> str:
            d = delta_info(cv, fv, higher_is_better=False)
            cls = "delta-good" if d["winner"] == "forge" else ("delta-bad" if d["winner"] == "cargo" else "delta-tie")
            return f'<tr><td>{esc(label)}</td><td class="num">{esc(cs)}</td><td class="num">{esc(fs)}</td><td class="num {cls}">{esc(d["text"])}</td></tr>'

        cg_trs = [
            _cg_tr("Snapshot Import Ir / obj", f'{cgs_c["ir_per_object"]:,.1f}', f'{cgs_f["ir_per_object"]:,.1f}', cgs_c["ir_per_object"], cgs_f["ir_per_object"]),
            _cg_tr("Import L1i misses / 1k obj", f'{cgs_c["i1mr_per_1k_objects"]:,.1f} ({cgs_c["l1_i_miss_pct"]:.3f}%)', f'{cgs_f["i1mr_per_1k_objects"]:,.1f} ({cgs_f["l1_i_miss_pct"]:.3f}%)', cgs_c["i1mr_per_1k_objects"], cgs_f["i1mr_per_1k_objects"]),
            _cg_tr("Import L1d miss rate", f'{cgs_c["l1_d_miss_pct"]:.3f}%', f'{cgs_f["l1_d_miss_pct"]:.3f}%', cgs_c["l1_d_miss_pct"], cgs_f["l1_d_miss_pct"]),
            _cg_tr("Import branch misses / obj", f'{cgs_c["branch_misses_per_object"]:.2f} ({cgs_c["branch_miss_pct"]:.2f}%)', f'{cgs_f["branch_misses_per_object"]:.2f} ({cgs_f["branch_miss_pct"]:.2f}%)', cgs_c["branch_misses_per_object"], cgs_f["branch_misses_per_object"]),
        ]
        if "ha_pki_3voter" in cg:
            cgp_c, cgp_f = cg["ha_pki_3voter"]["cargo"], cg["ha_pki_3voter"]["forge"]
            cg_trs.append(_cg_tr("ha-pki total Ir", f'{cgp_c["ir"]:,}', f'{cgp_f["ir"]:,}', cgp_c["ir"], cgp_f["ir"]))
            cg_trs.append(_cg_tr("ha-pki L1i misses", f'{cgp_c["i1mr"]:,} ({cgp_c["l1_i_miss_pct"]:.3f}%)', f'{cgp_f["i1mr"]:,} ({cgp_f["l1_i_miss_pct"]:.3f}%)', cgp_c["i1mr"], cgp_f["i1mr"]))
        cg_badge = '<span class="badge forge-win">Deterministic · 0% VM Noise</span>'
        sec7_cards.append(
            '<article class="card">'
            f'<div class="card-head"><h3>Deterministic Instructions, Cache &amp; Branches (Cachegrind)</h3>{cg_badge}</div>'
            f'{chart_cg_inst}'
            '<div class="table-wrap"><table class="data-table">'
            '<thead><tr><th>Counter</th><th class="num">Cargo</th><th class="num">Forge</th><th class="num">Delta</th></tr></thead>'
            f'<tbody>{"".join(cg_trs)}</tbody></table></div>'
            f'<p class="desc"><b>What this represents:</b> Exact simulated instruction fetches (<code>Ir</code>), L1 instruction-cache misses (<code>I1mr</code>), L1 data-cache misses, and branch mispredictions from <code>valgrind --tool=cachegrind</code> ({esc(cg.get("version", ""))}). Unlike wall-clock timings on shared cloud VMs, these counts are 100% deterministic and directly measure codegen instruction efficiency and i-cache locality.</p>'
            '</article>'
        )

    api_os_c, api_os_f = api_c.get("os_ops"), api_f.get("os_ops")
    unt_os_c, unt_os_f = unt_c.get("os_ops"), unt_f.get("os_ops")
    if isinstance(api_os_c, dict) and isinstance(api_os_f, dict):
        os_rows = [
            {"label": "Syscalls (CRUD)", "sub": "read+write / 1k ops", "cargo": api_os_c["syscalls_per_1k_ops"], "forge": api_os_f["syscalls_per_1k_ops"]},
            {"label": "Ctxt Switch (CRUD)", "sub": "vol+nonvol / 1k ops", "cargo": api_os_c["ctxt_switches_per_1k_ops"], "forge": api_os_f["ctxt_switches_per_1k_ops"]},
            {"label": "Minor Faults (CRUD)", "sub": "minflt / 1k ops", "cargo": api_os_c["minflt_per_1k_ops"], "forge": api_os_f["minflt_per_1k_ops"]},
        ]
        if isinstance(unt_os_c, dict) and isinstance(unt_os_f, dict):
            os_rows.append({"label": "Syscalls (Untrained)", "sub": "read+write / 1k ops", "cargo": unt_os_c["syscalls_per_1k_ops"], "forge": unt_os_f["syscalls_per_1k_ops"]})
            os_rows.append({"label": "Ctxt Switch (Untr.)", "sub": "vol+nonvol / 1k ops", "cargo": unt_os_c["ctxt_switches_per_1k_ops"], "forge": unt_os_f["ctxt_switches_per_1k_ops"]})
        chart_os_ops = svg_grouped_hbar(os_rows, unit="/1k", higher_is_better=False, decimals=1)
        os_trs = [
            f'<tr><td>CRUD I/O KiB / 1k ops</td><td class="num">{api_os_c["io_kib_per_1k_ops"]:,.1f} KiB</td><td class="num">{api_os_f["io_kib_per_1k_ops"]:,.1f} KiB</td><td class="num">{esc(delta_info(api_os_c["io_kib_per_1k_ops"], api_os_f["io_kib_per_1k_ops"], higher_is_better=False)["text"])}</td></tr>',
        ]
        if "minflt_per_1k_objects" in snap["cargo"] and "minflt_per_1k_objects" in snap["forge"]:
            os_trs.append(
                f'<tr><td>Snapshot Import minflt / 1k obj</td><td class="num">{snap["cargo"]["minflt_per_1k_objects"]:.2f}</td><td class="num">{snap["forge"]["minflt_per_1k_objects"]:.2f}</td><td class="num">{esc(delta_info(snap["cargo"]["minflt_per_1k_objects"], snap["forge"]["minflt_per_1k_objects"], higher_is_better=False)["text"])}</td></tr>'
            )
        sec7_cards.append(
            '<article class="card">'
            '<div class="card-head"><h3>Kernel &amp; OS Operations per 1,000 Requests</h3></div>'
            f'{chart_os_ops}'
            '<div class="table-wrap"><table class="data-table">'
            '<thead><tr><th>Kernel Counter</th><th class="num">Cargo</th><th class="num">Forge</th><th class="num">Delta</th></tr></thead>'
            f'<tbody>{"".join(os_trs)}</tbody></table></div>'
            '<p class="desc"><b>What this represents:</b> Linux kernel counters from <code>/proc/&lt;pid&gt;/{stat,status,io}</code> normalized per 1,000 completed operations (lower is better): read/write syscalls, voluntary + involuntary context switches, minor page faults (allocator churn), and I/O byte volume.</p>'
            '</article>'
        )

    if pf.get("available") and ("snapshot_import" in pf or isinstance(api_c.get("pmu"), dict)):
        pmu_rows: list[dict[str, Any]] = []
        pmu_trs: list[str] = []

        def _add_pmu_row(title: str, pc: dict[str, Any], pf_m: dict[str, Any], per_key: str, per_label: str) -> None:
            pmu_rows.append({"label": f"{title} IPC", "sub": "instructions / cycle", "cargo": pc["ipc"], "forge": pf_m["ipc"]})
            d_i = delta_info(pc[per_key], pf_m[per_key], higher_is_better=False)
            d_ipc = delta_info(pc["ipc"], pf_m["ipc"], higher_is_better=True)
            pmu_trs.append(
                f'<tr><td>{esc(title)} ({esc(per_label)})</td>'
                f'<td class="num">{pc[per_key]:,.1f} · IPC {pc["ipc"]:.2f}</td>'
                f'<td class="num">{pf_m[per_key]:,.1f} · IPC {pf_m["ipc"]:.2f}</td>'
                f'<td class="num">{esc(d_i["text"])} / IPC {esc(d_ipc["text"])}</td></tr>'
            )

        if isinstance(api_c.get("pmu"), dict) and isinstance(api_f.get("pmu"), dict):
            _add_pmu_row("API CRUD", api_c["pmu"], api_f["pmu"], "instructions_per_op", "inst/op")
        if isinstance(unt_c.get("pmu"), dict) and isinstance(unt_f.get("pmu"), dict):
            _add_pmu_row("API Untrained", unt_c["pmu"], unt_f["pmu"], "instructions_per_op", "inst/op")
        if "snapshot_import" in pf:
            _add_pmu_row("Snapshot Import", pf["snapshot_import"]["cargo"], pf["snapshot_import"]["forge"], "instructions_per_object", "inst/obj")

        if pmu_rows:
            chart_pmu = svg_grouped_hbar(pmu_rows, unit="IPC", higher_is_better=True, decimals=2)
            sec7_cards.append(
                '<article class="card" style="grid-column:1 / -1">'
                '<div class="card-head"><h3>Hardware PMU Counters (<code>perf stat</code>)</h3><span class="badge forge-win">Hardware PMU Active</span></div>'
                f'{chart_pmu}'
                '<div class="table-wrap"><table class="data-table">'
                '<thead><tr><th>Workload</th><th class="num">Cargo</th><th class="num">Forge</th><th class="num">Delta</th></tr></thead>'
                f'<tbody>{"".join(pmu_trs)}</tbody></table></div>'
                '<p class="desc"><b>What this represents:</b> Live hardware Performance Monitoring Unit (PMU) counters collected via <code>perf stat</code>: retired instructions per operation (lower is better) and Instructions Per Cycle (IPC, higher is better — reflects pipelining, branch prediction, and cache efficiency on real silicon).</p>'
                '</article>'
            )
    elif ic and not pf.get("available"):
        sec7_cards.append(
            '<article class="card" style="grid-column:1 / -1">'
            '<div class="card-head"><h3>Hardware PMU Counters (<code>perf stat</code>)</h3><span class="badge tie">Unavailable on Host</span></div>'
            f'<p class="desc"><b>Status:</b> Hardware PMU counters were skipped on this runner (<code>{esc(pf.get("reason", "unavailable"))}</code>). Virtualized cloud runners typically mask hardware PMUs; deterministic instruction, cache, and branch counts are reported via Valgrind Cachegrind above, and <code>perf stat</code> automatically activates on bare-metal or self-hosted Linux hosts.</p>'
            '</article>'
        )

    section_7_html = ""
    if sec7_cards:
        section_7_html = (
            '\n  <section class="group">\n'
            '    <h2>7. Instruction Counts, Cache/Branch Behavior &amp; Kernel Operations</h2>\n'
            '    <div class="cards-2">\n'
            f'      {"".join(sec7_cards)}\n'
            '    </div>\n'
            '  </section>\n'
        )

    parity_badge = (
        '<span class="badge forge-win">PASS · Identical checkpoint_sha256</span>'
        if snap.get("checkpoint_parity_ok")
        else '<span class="badge cargo-win">MISMATCH</span>'
    )
    run_link = ""
    if env.get("github_repository") and env.get("github_run_id"):
        run_url = f'https://github.com/{env["github_repository"]}/actions/runs/{env["github_run_id"]}'
        run_link = f'<a class="btn" href="{esc(run_url)}" target="_blank" rel="noreferrer">View GitHub Run #{esc(env.get("github_run_number", ""))}</a>'

    pretty_json = esc(json.dumps(data, indent=2))
    diag_md = esc(render_diagnostics_markdown(data))
    pgo_detail = (
        f'Forge matched <b>{phases.get("pgo_functions", 0):,}</b> whole-program functions '
        f'(<b>{phases.get("pgo_hot", 0):,}</b> hot, <b>{phases.get("pgo_cold", 0):,}</b> cold) '
        f'across <b>{phases.get("whole_program_crates", 0)}</b> crates.'
        if phases
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>RustKube Benchmark — Cargo/LLVM vs Forge ({esc(env.get("git_short_sha", "local"))})</title>
  <style>{CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <div>
      <h1>RustKube Benchmark: Cargo/LLVM vs Forge</h1>
      <p class="lead">Head-to-head build speed, binary footprint, throughput, tail latency, memory, and CPU comparison on the same commit, Rust toolchain, and runner hardware.</p>
      <div class="meta-strip">
        <span class="chip">Commit <b>{esc(env.get("git_short_sha", "unknown"))}</b> ({esc(env.get("git_branch", ""))})</span>
        <span class="chip"><b>{esc(env.get("rustc_version", ""))}</b></span>
        <span class="chip">Forge <b>{esc(env.get("forge_version", ""))}</b> (policy: {esc(cfg["forge_policy"])})</span>
        <span class="chip">Host <b>{esc(env.get("cpu_cores", ""))} vCPU · {esc(env.get("ram_gib", ""))} GiB RAM</b></span>
        <span class="chip">Jobs <b>-j{esc(cfg["build_jobs"])}</b></span>
        <span class="chip">UTC <b>{esc(env.get("timestamp_utc", ""))}</b></span>
      </div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
      {run_link}
      <button id="theme-toggle" class="btn" type="button">Toggle Light/Dark</button>
    </div>
  </header>

  <section class="kpi-grid" aria-label="Headline metrics">
    {"".join(kpis)}
  </section>

  <section class="group">
    <h2>1. Build Speed &amp; Compiler Resources</h2>
    <div class="cards-2">
      <article class="card">
        <div class="card-head"><h3>Compile &amp; Rebuild Wall-Clock Time</h3></div>
        {chart_build_speed}
        <p class="desc"><b>What this represents:</b> Wall-clock compilation latency (seconds, lower is better) using identical <code>-j{esc(cfg["build_jobs"])}</code> parallelism and isolated target directories with pre-fetched crates. Covers the full release binary build plus optional cold debug and single-file incremental edit-compile loops.</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>Release Build Phase Breakdown (Cargo vs Forge Native PGO)</h3></div>
        {chart_pgo_phases}
        <p class="desc"><b>What this represents:</b> End-to-end release pipeline breakdown. Forge runs Pass 1 (whole-program instrumented build), short training workloads, and Pass 2 (relinking only the final binary with collected <code>.fprof</code> profiles). {pgo_detail}</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>Compiler Peak Memory &amp; Total CPU Work</h3></div>
        {chart_build_ram}
        {chart_build_cpu}
        <p class="desc"><b>What this represents:</b> Peak aggregate resident memory (summed across all concurrent compiler processes in the process group) and total CPU-seconds (user + sys) consumed during compilation. Lower peak RAM reduces OOM risk on CI runners and developer laptops.</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>Release Build Memory Timeline</h3></div>
        {chart_build_rss_ts}
        <p class="desc"><b>What this represents:</b> Aggregate resident memory (MiB) sampled across the entire build process tree from start to finish during the release build. Highlights fat-LTO / whole-program link spikes versus parallel crate compilation.</p>
      </article>
      {inc_split_card}
    </div>
    <details class="diag-drawer">
      <summary>Deep-Dive: Build Compile/Link Time vs Wrapper &amp; Store Overhead</summary>
      <div class="drawer-body">{build_overhead_table}</div>
    </details>
  </section>

  <section class="group">
    <h2>2. Binary Size &amp; ELF Section Breakdown</h2>
    <div class="cards-2">
      <article class="card">
        <div class="card-head"><h3>Executable &amp; Compressed Artifact Size</h3></div>
        {chart_binary_size}
        <p class="desc"><b>What this represents:</b> Final stripped <code>rustkube</code> multicall binary size on disk alongside <code>gzip -6</code> (container image layer transfer), <code>xz -6</code> (release archive), and unstripped <code>dev</code> binary sizes. Comparing raw vs <code>xz -6</code> immediately shows whether growth is incompressible code or redundant metadata.</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>ELF Section Composition (Release Binary)</h3></div>
        {chart_elf_sections}
        <p class="desc"><b>What this represents:</b> Internal ELF section sizes from <code>readelf -S</code>. <code>.text</code> is executable machine code (directly affects instruction-cache pressure and <code>RssFile</code>), <code>.rodata</code> holds constants/schemas, and <code>.eh_frame</code> holds unwind metadata.</p>
      </article>
      {debug_elf_card}
    </div>
    <details class="diag-drawer">
      <summary>Deep-Dive: Exact ELF Section Diff (readelf -S, sorted by |Δ|)</summary>
      <div class="drawer-body">{elf_diff_tables}</div>
    </details>
  </section>

  <section class="group">
    <h2>3. Runtime Throughput &amp; CPU Efficiency</h2>
    <div class="cards-2">
      <article class="card">
        <div class="card-head"><h3>API Server Throughput &amp; Efficiency</h3></div>
        {chart_throughput}
        <p class="desc"><b>What this represents:</b> Sustained HTTP/TLS requests per second (higher is better) across {esc(cfg["rounds"])} interleaved ABBA rounds ({cfg["duration_s"]:.0f}s each, {esc(cfg["concurrency"])} worker threads) against a real single-voter Raft + WAL + mTLS control plane. Includes both the PGO-trained ConfigMap CRUD workload and an <b>untrained</b> workload (encrypted Secrets via <code>rk-crypto-kms</code>, merge-patch via <code>rk-ssa</code>, and filtered 4 KiB LISTs), plus server ops per CPU-second.</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>Offline Snapshot Import / Transcode Throughput</h3>{parity_badge}</div>
        {chart_snapshot_tp}
        <table class="data-table">
          <thead><tr><th>Metric</th><th class="num">Cargo</th><th class="num">Forge</th><th class="num">Delta</th></tr></thead>
          <tbody>
            <tr><td>Throughput (objects/s)</td><td class="num">{fmt_num(snap["cargo"]["objects_per_s"], 0)}</td><td class="num">{fmt_num(snap["forge"]["objects_per_s"], 0)}</td><td class="num">{esc(delta_info(snap["cargo"]["objects_per_s"], snap["forge"]["objects_per_s"], higher_is_better=True)["text"])}</td></tr>
            <tr><td>Input JSON rate (MiB/s)</td><td class="num">{fmt_num(snap["cargo"]["mib_per_s"], 2)}</td><td class="num">{fmt_num(snap["forge"]["mib_per_s"], 2)}</td><td class="num">{esc(delta_info(snap["cargo"]["mib_per_s"], snap["forge"]["mib_per_s"], higher_is_better=True)["text"])}</td></tr>
            <tr><td>Median wall time (ms)</td><td class="num">{fmt_num(snap["cargo"]["wall_ms"]["median"], 1)}</td><td class="num">{fmt_num(snap["forge"]["wall_ms"]["median"], 1)}</td><td class="num">{esc(delta_info(snap["cargo"]["wall_ms"]["median"], snap["forge"]["wall_ms"]["median"], higher_is_better=False)["text"])}</td></tr>
            <tr><td>Peak RSS (MiB)</td><td class="num">{fmt_num(snap["cargo"]["peak_rss_mib"], 1)}</td><td class="num">{fmt_num(snap["forge"]["peak_rss_mib"], 1)}</td><td class="num">{esc(delta_info(snap["cargo"]["peak_rss_mib"], snap["forge"]["peak_rss_mib"], higher_is_better=False)["text"])}</td></tr>
          </tbody>
        </table>
        <p class="desc"><b>What this represents:</b> Pure CPU-bound JSON decoding, schema validation, transcoding, and cryptographic checkpoint hashing of {snap["objects"]:,} ConfigMaps ({snap["fixture_mib"]:.2f} MiB JSON) with zero network overhead. Both binaries must emit the identical <code>checkpoint_sha256</code>.</p>
      </article>
    </div>
  </section>

  <section class="group">
    <h2>4. API Tail Latency by Verb (p50 / p95 / p99)</h2>
    <div class="cards-2">
      <article class="card">
        <div class="card-head"><h3>Trained Workload: ConfigMap CRUD + List</h3></div>
        {chart_lat_trained}
        <p class="desc"><b>What this represents:</b> Per-verb end-to-end client latency in milliseconds (lower is better). Each whisker shows median (<code>● p50</code>), shaded <code>p50–p95</code> band, and <code>│ p99</code> tail across create, get, optimistic-concurrency update, label-selector list, and delete.</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>Untrained Workload: Encrypted Secrets + Merge-Patch + 4 KiB Lists</h3></div>
        {chart_lat_untrained}
        <p class="desc"><b>What this represents:</b> Generalization check on API paths <b>not</b> exercised during Forge PGO training: AEAD-encrypted Secret create/get/list/delete, RFC 7386 merge-patch updates, and label-filtered 4 KiB ConfigMap lists.</p>
      </article>
    </div>
  </section>

  <section class="group">
    <h2>5. Runtime Memory &amp; CPU Profile</h2>
    <div class="cards-2">
      <article class="card">
        <div class="card-head"><h3>Memory Footprint Across Workloads</h3></div>
        {chart_runtime_mem}
        <p class="desc"><b>What this represents:</b> Server resident set size (MiB, lower is better) at idle right after <code>/readyz</code>, mean under load, and peak high-water mark (<code>VmHWM</code>). Idle anon/file split (CRUD): Cargo {api_c["mean_rss_anon_mib"]:.1f} anon / {api_c["mean_rss_file_mib"]:.1f} file MiB vs Forge {api_f["mean_rss_anon_mib"]:.1f} anon / {api_f["mean_rss_file_mib"]:.1f} file MiB.</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>Server RSS Over Time (API CRUD Load)</h3></div>
        {chart_api_rss_ts}
        <p class="desc"><b>What this represents:</b> Live resident memory sampled every 250 ms during the representative API CRUD round. A flat curve indicates steady-state buffer reuse without unbounded cache growth.</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>Server CPU Cost per 1,000 Requests</h3></div>
        {chart_cpu_cost}
        <p class="desc"><b>What this represents:</b> Server CPU-milliseconds consumed per 1,000 completed API operations (lower is better), derived from <code>process_cpu_seconds_total</code> delta. Isolates codegen efficiency independent of client threading bottlenecks.</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>Server CPU Utilization Over Time (API CRUD Load)</h3></div>
        {chart_api_cpu_ts}
        <p class="desc"><b>What this represents:</b> Instantaneous server CPU utilization (% of a single core; e.g., 200% = 2 full cores) sampled across the API CRUD workload window.</p>
      </article>
    </div>
  </section>

  <section class="group">
    <h2>6. Startup, CLI Cold-Start &amp; Crypto PKI</h2>
    <div class="cards-2">
      <article class="card">
        <div class="card-head"><h3>Boot, Crypto Keygen &amp; CLI Invocation Latency</h3></div>
        {chart_cli}
        <p class="desc"><b>What this represents:</b> Cold operational latencies (milliseconds, lower is better): spawning the full HA control plane until <code>/readyz</code> returns HTTP 200, minting a complete 3-voter mTLS PKI bundle via <code>ha-pki</code>, and cold CLI execution of <code>rustkube features -o json</code>.</p>
      </article>
      <article class="card">
        <div class="card-head"><h3>Provenance &amp; Test Environment</h3></div>
        <table class="data-table">
          <tbody>
            <tr><th>CPU</th><td>{esc(env.get("cpu_model", "unknown"))} ({esc(env.get("cpu_cores", ""))} logical cores)</td></tr>
            <tr><th>OS / Kernel</th><td>{esc(env.get("os", ""))}</td></tr>
            <tr><th>Rustc</th><td class="mono">{esc(env.get("rustc_version", ""))}</td></tr>
            <tr><th>Cargo / Profile</th><td class="mono">{esc(env.get("cargo_version", ""))} ({esc(cfg["cargo_release_profile"])}{esc(f', cpu={cfg["cargo_target_cpu"]}' if cfg.get("cargo_target_cpu") else '')})</td></tr>
            <tr><th>Forge / Policy</th><td class="mono">{esc(_single_line(env.get("forge_version", "")))} (native PGO, {esc(cfg["forge_policy"])})</td></tr>
            <tr><th>Isolation / Sampling</th><td class="mono">{esc(cfg["rounds"])}r × {esc(cfg["duration_s"])}s (warm {esc(cfg.get("warmup_s", 0))}s) · pin_cpus={esc((cfg.get("cpu_pinning") or {}).get("enabled", False))} · tmpfs={esc(cfg.get("use_tmpfs", False))}</td></tr>
            <tr><th>Cargo Binary SHA-256</th><td class="mono">{esc(sz_c["sha256"][:24])}&hellip;</td></tr>
            <tr><th>Forge Binary SHA-256</th><td class="mono">{esc(sz_f["sha256"][:24])}&hellip;</td></tr>
            <tr><th>Import Parity SHA-256</th><td class="mono">{esc(str(snap.get("checkpoint_sha256", ""))[:24])}&hellip;</td></tr>
            <tr><th>Dynamic Libs</th><td>Cargo: {sz_c["dynamic_lib_count"]} · Forge: {sz_f["dynamic_lib_count"]}</td></tr>
          </tbody>
        </table>
        <p class="desc"><b>Methodology:</b> All builds use <code>--locked</code> with pre-fetched crates and isolated target directories. Runtime workloads run in interleaved ABBA order (Cargo→Forge, Forge→Cargo) to cancel out shared-runner thermal and noisy-neighbor drift.</p>
      </article>
    </div>
  </section>
  {_render_three_way_html(data)}
  {section_7_html}
  <details class="raw-json">
    <summary>Copy-Ready Diagnostics Summary (Markdown) <button id="copy-diag-md" data-copy-target="diag-md-pre" class="btn" type="button" style="margin-left:10px;padding:3px 9px;font-size:12px">Copy Markdown</button></summary>
    <pre id="diag-md-pre" class="mono">{diag_md}</pre>
  </details>

  <details class="raw-json">
    <summary>Raw Benchmark JSON Data <button id="copy-json" data-copy-target="raw-json-pre" class="btn" type="button" style="margin-left:10px;padding:3px 9px;font-size:12px">Copy JSON</button></summary>
    <pre id="raw-json-pre" class="mono">{pretty_json}</pre>
  </details>

  <footer>
    Generated by <code>tools/bench-cargo-vs-forge/report.py</code> · RustKube public Cargo vs Forge benchmark artifact.
  </footer>
</div>
<div id="tooltip" role="tooltip"></div>
<script>{JS}</script>
</body>
</html>
"""


def render_markdown_summary(data: dict[str, Any]) -> str:
    env = data["environment"]
    cfg = data["config"]
    builds = data["builds"]
    sizes = data["binary_size"]
    rt = data["runtime"]

    rel_c, rel_f = builds["release"]["cargo"], builds["release"]["forge"]
    sz_c, sz_f = sizes["release"]["cargo"], sizes["release"]["forge"]
    api_c, api_f = rt["api_load"]["cargo"], rt["api_load"]["forge"]
    unt_c, unt_f = rt["api_untrained"]["cargo"], rt["api_untrained"]["forge"]
    snap = rt["snapshot_import"]
    cli = rt["cli_ops"]

    def row(
        name: str,
        c_str: str,
        f_str: str,
        c_v: float,
        f_v: float,
        higher: bool,
        c_samples: list[float] | None = None,
        f_samples: list[float] | None = None,
    ) -> str:
        delta_txt = fmt_delta_with_ci(c_v, f_v, higher_is_better=higher, cargo_samples=c_samples, forge_samples=f_samples)
        return f"| {name} | {c_str} | {f_str} | {delta_txt} |"

    cpu_pin = cfg.get("cpu_pinning") or {}
    meth_parts = [
        f"{cfg.get('rounds', '?')} interleaved rounds × {cfg.get('duration_s', '?')}s",
    ]
    if cfg.get("warmup_s"):
        meth_parts[0] += f" (+{cfg['warmup_s']}s warmup)"
    if cfg.get("cargo_target_cpu"):
        meth_parts.append(f"Cargo `-Ctarget-cpu={cfg['cargo_target_cpu']}`")
    if cpu_pin.get("enabled"):
        meth_parts.append(f"CPU pin server={cpu_pin.get('server_cpus')} client={cpu_pin.get('client_cpus')}")
    if cfg.get("use_tmpfs"):
        meth_parts.append("`tmpfs` (`/dev/shm`)")

    lines = [
        "## Cargo/LLVM vs Forge Benchmark Report",
        "",
        f"- **Commit:** `{env.get('git_short_sha', 'unknown')}` (`{env.get('git_branch', '')}`)",
        f"- **Toolchain:** `{env.get('rustc_version', '')}` · Forge `{_single_line(env.get('forge_version', ''))}` (policy `{cfg['forge_policy']}`) · Cargo profile `{cfg['cargo_release_profile']}` · `-j{cfg['build_jobs']}`",
        f"- **Host:** `{env.get('cpu_model', 'unknown')}` ({env.get('cpu_cores', '')} cores, {env.get('ram_gib', '')} GiB RAM)",
        f"- **Methodology:** {' · '.join(meth_parts)}",
        "",
        "| Metric | Cargo / LLVM | Forge | Forge vs Cargo |",
        "| --- | ---: | ---: | ---: |",
        row("Release build wall time", f"{rel_c['wall_s']:.1f} s", f"{rel_f['wall_s']:.1f} s", rel_c["wall_s"], rel_f["wall_s"], False),
        row("Release build peak RAM", f"{rel_c['peak_rss_mib']:.0f} MiB", f"{rel_f['peak_rss_mib']:.0f} MiB", rel_c["peak_rss_mib"], rel_f["peak_rss_mib"], False),
        row("Release build CPU time", f"{rel_c['cpu_s']:.1f} s", f"{rel_f['cpu_s']:.1f} s", rel_c["cpu_s"], rel_f["cpu_s"], False),
    ]
    if "debug_cold" in builds:
        dc, df = builds["debug_cold"]["cargo"], builds["debug_cold"]["forge"]
        lines.append(row("Debug cold build wall time", f"{dc['wall_s']:.1f} s", f"{df['wall_s']:.1f} s", dc["wall_s"], df["wall_s"], False))
    if "incremental_bin" in builds:
        ic, inf = builds["incremental_bin"]["cargo"], builds["incremental_bin"]["forge"]
        lbl = "Incremental binary rebuild (edit #1)" if "incremental_bin_warm" in builds else "Incremental binary rebuild"
        lines.append(row(lbl, f"{ic['wall_s']:.2f} s", f"{inf['wall_s']:.2f} s", ic["wall_s"], inf["wall_s"], False))
    if "incremental_bin_warm" in builds:
        ic2, inf2 = builds["incremental_bin_warm"]["cargo"], builds["incremental_bin_warm"]["forge"]
        n_inc = ic2.get("iterations")
        lbl = f"Incremental binary rebuild (warm, {n_inc}x)" if n_inc and n_inc > 1 else "Incremental binary rebuild (edit #2 warm)"
        lines.append(row(lbl, f"{ic2['wall_s']:.2f} s", f"{inf2['wall_s']:.2f} s", ic2["wall_s"], inf2["wall_s"], False, ic2.get("wall_s_samples"), inf2.get("wall_s_samples")))
    if "incremental_hot_lib" in builds:
        hc, hf = builds["incremental_hot_lib"]["cargo"], builds["incremental_hot_lib"]["forge"]
        lbl = "Incremental hot lib rebuild (edit #1)" if "incremental_hot_lib_warm" in builds else "Incremental hot lib rebuild"
        lines.append(row(lbl, f"{hc['wall_s']:.2f} s", f"{hf['wall_s']:.2f} s", hc["wall_s"], hf["wall_s"], False))
    if "incremental_hot_lib_warm" in builds:
        hc2, hf2 = builds["incremental_hot_lib_warm"]["cargo"], builds["incremental_hot_lib_warm"]["forge"]
        n_inc = hc2.get("iterations")
        lbl = f"Incremental hot lib rebuild (warm, {n_inc}x)" if n_inc and n_inc > 1 else "Incremental hot lib rebuild (edit #2 warm)"
        lines.append(row(lbl, f"{hc2['wall_s']:.2f} s", f"{hf2['wall_s']:.2f} s", hc2["wall_s"], hf2["wall_s"], False, hc2.get("wall_s_samples"), hf2.get("wall_s_samples")))

    lines.extend([
        row("Release binary size (raw)", f"{sz_c['mib']:.2f} MiB", f"{sz_f['mib']:.2f} MiB", sz_c["mib"], sz_f["mib"], False),
        row("Release binary size (xz -6)", f"{sz_c['xz_mib']:.2f} MiB", f"{sz_f['xz_mib']:.2f} MiB", sz_c["xz_mib"], sz_f["xz_mib"], False),
    ])
    if "debug" in sizes:
        dsc, dsf = sizes["debug"]["cargo"], sizes["debug"]["forge"]
        lines.append(row("Debug binary size (raw)", f"{dsc['mib']:.2f} MiB", f"{dsf['mib']:.2f} MiB", dsc["mib"], dsf["mib"], False))
        if "xz_mib" in dsc and "xz_mib" in dsf:
            lines.append(row("Debug binary size (xz -6)", f"{dsc['xz_mib']:.2f} MiB", f"{dsf['xz_mib']:.2f} MiB", dsc["xz_mib"], dsf["xz_mib"], False))
    lines.extend([
        row("API throughput (CRUD, trained)", f"{api_c['throughput_ops_s']:,.1f} ops/s", f"{api_f['throughput_ops_s']:,.1f} ops/s", api_c["throughput_ops_s"], api_f["throughput_ops_s"], True, api_c.get("throughput_rounds"), api_f.get("throughput_rounds")),
        row("API worst p99 (CRUD, trained)", f"{api_c['worst_p99_ms']:.2f} ms", f"{api_f['worst_p99_ms']:.2f} ms", api_c["worst_p99_ms"], api_f["worst_p99_ms"], False, api_c.get("worst_p99_rounds"), api_f.get("worst_p99_rounds")),
        row("API throughput (untrained)", f"{unt_c['throughput_ops_s']:,.1f} ops/s", f"{unt_f['throughput_ops_s']:,.1f} ops/s", unt_c["throughput_ops_s"], unt_f["throughput_ops_s"], True, unt_c.get("throughput_rounds"), unt_f.get("throughput_rounds")),
        row("API worst p99 (untrained)", f"{unt_c['worst_p99_ms']:.2f} ms", f"{unt_f['worst_p99_ms']:.2f} ms", unt_c["worst_p99_ms"], unt_f["worst_p99_ms"], False, unt_c.get("worst_p99_rounds"), unt_f.get("worst_p99_rounds")),
        row("Server peak RSS (CRUD)", f"{api_c['peak_rss_mib']:.1f} MiB", f"{api_f['peak_rss_mib']:.1f} MiB", api_c["peak_rss_mib"], api_f["peak_rss_mib"], False, api_c.get("peak_rss_rounds"), api_f.get("peak_rss_rounds")),
        row("Server CPU efficiency (CRUD)", f"{api_c['ops_per_cpu_s']:,.1f} ops/CPU-s", f"{api_f['ops_per_cpu_s']:,.1f} ops/CPU-s", api_c["ops_per_cpu_s"], api_f["ops_per_cpu_s"], True, api_c.get("ops_per_cpu_rounds"), api_f.get("ops_per_cpu_rounds")),
        row(f"Snapshot import ({snap['objects']:,} obj, {snap.get('iterations', 1)}x)", f"{snap['cargo']['objects_per_s']:,.0f} obj/s", f"{snap['forge']['objects_per_s']:,.0f} obj/s", snap["cargo"]["objects_per_s"], snap["forge"]["objects_per_s"], True, snap["cargo"].get("objects_per_s_samples"), snap["forge"].get("objects_per_s_samples")),
        row("Server boot to /readyz", f"{api_c['startup_ready_ms']:.1f} ms", f"{api_f['startup_ready_ms']:.1f} ms", api_c["startup_ready_ms"], api_f["startup_ready_ms"], False, api_c.get("startup_ready_rounds"), api_f.get("startup_ready_rounds")),
        row(f"3-voter PKI (ha-pki, {cli['ha_pki_3voter'].get('iterations', 1)}x)", f"{cli['ha_pki_3voter']['cargo']['wall_ms']['median']:.2f} ms", f"{cli['ha_pki_3voter']['forge']['wall_ms']['median']:.2f} ms", cli["ha_pki_3voter"]["cargo"]["wall_ms"]["median"], cli["ha_pki_3voter"]["forge"]["wall_ms"]["median"], False, cli["ha_pki_3voter"]["cargo"]["wall_ms"].get("samples"), cli["ha_pki_3voter"]["forge"]["wall_ms"].get("samples")),
    ])
    cg = (rt.get("instruction_counts") or {}).get("cachegrind") or {}
    if cg.get("available") and "snapshot_import" in cg:
        cgs = cg["snapshot_import"]
        cgs_c, cgs_f = cgs["cargo"], cgs["forge"]
        lines.append(row(f"Import instructions/obj ({cgs['objects']} obj)", f"{cgs_c['ir_per_object']:,.0f} Ir", f"{cgs_f['ir_per_object']:,.0f} Ir", cgs_c["ir_per_object"], cgs_f["ir_per_object"], False))
        lines.append(row("Import L1i misses / 1k obj", f"{cgs_c['i1mr_per_1k_objects']:,.0f}", f"{cgs_f['i1mr_per_1k_objects']:,.0f}", cgs_c["i1mr_per_1k_objects"], cgs_f["i1mr_per_1k_objects"], False))
    if isinstance(api_c.get("os_ops"), dict) and isinstance(api_f.get("os_ops"), dict):
        lines.append(row("Server syscalls / 1k ops (CRUD)", f"{api_c['os_ops']['syscalls_per_1k_ops']:,.1f}", f"{api_f['os_ops']['syscalls_per_1k_ops']:,.1f}", api_c["os_ops"]["syscalls_per_1k_ops"], api_f["os_ops"]["syscalls_per_1k_ops"], False))
    if "cargo_pgo" in builds["release"] and "cargo_pgo" in sizes["release"]:
        rp, sp = builds["release"]["cargo_pgo"], sizes["release"]["cargo_pgo"]
        ap, up = rt["api_load"].get("cargo_pgo"), rt["api_untrained"].get("cargo_pgo")
        sp_snap = snap.get("cargo_pgo")

        def row3(name: str, cs: str, ps: str, fs: str, pv: float, fv: float, higher: bool, psamp: list[float] | None = None, fsamp: list[float] | None = None) -> str:
            return f"| {name} | {cs} | {ps} | {fs} | {fmt_delta_with_ci(pv, fv, higher_is_better=higher, cargo_samples=psamp, forge_samples=fsamp)} |"

        lines.extend([
            "",
            "### 3-Way Comparison: Cargo (no PGO) vs Cargo (LLVM PGO) vs Forge (PGO)",
            "",
            "| Metric | Cargo (no PGO) | Cargo (LLVM PGO) | Forge (PGO) | Forge vs Cargo PGO |",
            "| --- | ---: | ---: | ---: | ---: |",
            row3("Release build wall time", f"{rel_c['wall_s']:.1f} s", f"{rp['wall_s']:.1f} s", f"{rel_f['wall_s']:.1f} s", rp["wall_s"], rel_f["wall_s"], False),
            row3("Release build peak RAM", f"{rel_c['peak_rss_mib']:.0f} MiB", f"{rp['peak_rss_mib']:.0f} MiB", f"{rel_f['peak_rss_mib']:.0f} MiB", rp["peak_rss_mib"], rel_f["peak_rss_mib"], False),
            row3("Release binary size (raw)", f"{sz_c['mib']:.2f} MiB", f"{sp['mib']:.2f} MiB", f"{sz_f['mib']:.2f} MiB", sp["mib"], sz_f["mib"], False),
            row3("Release binary size (xz -6)", f"{sz_c['xz_mib']:.2f} MiB", f"{sp['xz_mib']:.2f} MiB", f"{sz_f['xz_mib']:.2f} MiB", sp["xz_mib"], sz_f["xz_mib"], False),
        ])
        if ap:
            lines.append(row3("API throughput (CRUD, trained)", f"{api_c['throughput_ops_s']:,.1f}/s", f"{ap['throughput_ops_s']:,.1f}/s", f"{api_f['throughput_ops_s']:,.1f}/s", ap["throughput_ops_s"], api_f["throughput_ops_s"], True, ap.get("throughput_rounds"), api_f.get("throughput_rounds")))
            lines.append(row3("API worst p99 (CRUD, trained)", f"{api_c['worst_p99_ms']:.2f} ms", f"{ap['worst_p99_ms']:.2f} ms", f"{api_f['worst_p99_ms']:.2f} ms", ap["worst_p99_ms"], api_f["worst_p99_ms"], False, ap.get("worst_p99_rounds"), api_f.get("worst_p99_rounds")))
            lines.append(row3("Server CPU efficiency (CRUD)", f"{api_c['ops_per_cpu_s']:,.1f}", f"{ap['ops_per_cpu_s']:,.1f}", f"{api_f['ops_per_cpu_s']:,.1f}", ap["ops_per_cpu_s"], api_f["ops_per_cpu_s"], True, ap.get("ops_per_cpu_rounds"), api_f.get("ops_per_cpu_rounds")))
        if up:
            lines.append(row3("API throughput (untrained)", f"{unt_c['throughput_ops_s']:,.1f}/s", f"{up['throughput_ops_s']:,.1f}/s", f"{unt_f['throughput_ops_s']:,.1f}/s", up["throughput_ops_s"], unt_f["throughput_ops_s"], True, up.get("throughput_rounds"), unt_f.get("throughput_rounds")))
            lines.append(row3("API worst p99 (untrained)", f"{unt_c['worst_p99_ms']:.2f} ms", f"{up['worst_p99_ms']:.2f} ms", f"{unt_f['worst_p99_ms']:.2f} ms", up["worst_p99_ms"], unt_f["worst_p99_ms"], False, up.get("worst_p99_rounds"), unt_f.get("worst_p99_rounds")))
        if sp_snap:
            lines.append(row3(f"Snapshot import ({snap['objects']:,} obj)", f"{snap['cargo']['objects_per_s']:,.0f}/s", f"{sp_snap['objects_per_s']:,.0f}/s", f"{snap['forge']['objects_per_s']:,.0f}/s", sp_snap["objects_per_s"], snap["forge"]["objects_per_s"], True, sp_snap.get("objects_per_s_samples"), snap["forge"].get("objects_per_s_samples")))
    lines.extend([
        "",
        f"Checkpoint parity: `{'PASS' if snap.get('checkpoint_parity_ok') else 'MISMATCH'}` (`{str(snap.get('checkpoint_sha256', ''))[:16]}...`).",
        "Download the **`cargo-vs-forge-report`** workflow artifact to open the interactive HTML report (`cargo-vs-forge-report.html`) with full graphs and descriptions.",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render HTML & Markdown benchmark reports from JSON.")
    parser.add_argument("--input", type=Path, required=True, help="Input benchmark-results.json")
    parser.add_argument("--html-out", type=Path, required=True, help="Output standalone HTML file")
    parser.add_argument("--md-out", type=Path, help="Optional Markdown summary file")
    args = parser.parse_args(argv)

    data = json.loads(args.input.read_text(encoding="utf-8"))
    args.html_out.parent.mkdir(parents=True, exist_ok=True)
    args.html_out.write_text(render_html(data), encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(render_markdown_summary(data), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
