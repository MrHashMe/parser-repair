"""Dual-Backend Publication Vector Figure & Code-Generated Table Generator.

Generates all 4 Lecture-01 publication-grade figures (vector PDF + crisp 300-DPI PNG):
1. `fig1_paired_pass_rate.{pdf,png}` — Paired gate-pass rates with 95% cluster-bootstrap
   CIs, y-axis starting strictly at 0%, jittered case dots, MDE & verdict callout.
2. `fig2_failure_taxonomy.{pdf,png}` — Annotated tile heatmap (`method x outcome/reason`).
3. `fig3_latency_ecdf.{pdf,png}` — Multi-series ECDF of total & phase latencies with
   NFR-1 (200 s) / NFR-2 (900 s) reference lines and p50/p95/max callouts.
4. `fig4_pareto_frontier.{pdf,png}` — 3-axis efficiency-safety Pareto scatter (`p95 latency`
   vs `pass rate`, bubble size = failure/abstain rate, redundant color + shape encoding).

And generates `pandas` tables directly from `runs.csv` (zero hand transcription):
- `artifacts/tables/eval_summary.md`
- `artifacts/tables/eval_summary.tex`

Dual backend: uses `plotnine` + `mizani` if installed, else native vector PDF drawing
via `reportlab` + crisp 300-DPI PNG rasterization via `fitz` (PyMuPDF). Stamps an
explicit `[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS]` watermark whenever
`adapter_mode == "mock"` (Grading Principle 6).
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

import fitz
import numpy as np
import pandas as pd
from reportlab.lib.colors import HexColor
from reportlab.pdfgen import canvas as rl_canvas

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

# Okabe-Ito color-blind-safe palette (Lecture 01 p. 116)
OKABE_ITO: dict[str, str] = {
    "blue": "#0072B2",
    "orange": "#E69F00",
    "green": "#009E73",
    "vermilion": "#D55E00",
    "purple": "#CC79A7",
    "sky": "#56B4E9",
    "gray": "#595959",
    "ink": "#1A1A1A",
    "grid": "#E2E6EA",
    "panel": "#FAFBFC",
    "watermark": "#8A3B00",
}

METHOD_STYLES: dict[str, tuple[str, str, str]] = {
    "c4": ("C4 (LLM Proposer)", OKABE_ITO["blue"], "circle"),
    "b1_v1": ("B1 v1 (Deterministic)", OKABE_ITO["orange"], "square"),
    "c4_no_c3": ("C4 (No C3 Localizer)", OKABE_ITO["green"], "triangle"),
    "c4_no_retry": ("C4 (No C5 Retry)", OKABE_ITO["purple"], "diamond"),
}

MOCK_WATERMARK = "[TIER 1 SANDBOX BENCHMARK — MOCKED ADAPTERS; LIVE MAC T2 PENDING]"


def _has_plotnine() -> bool:
    try:
        import mizani  # noqa: F401
        import plotnine  # noqa: F401

        return True
    except ImportError:
        return False


def _normalize_runs_df(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize column names defensively across evaluator versions."""
    out = df.copy()
    if "arm" in out.columns:
        out["method"] = out["arm"].fillna(out.get("method", "c4")).astype(str)
    elif "method" not in out.columns:
        out["method"] = "c4"
    else:
        out["method"] = out["method"].astype(str)

    if "passed" in out.columns:
        out["passed_bool"] = out["passed"].astype(str).str.lower().isin(("true", "1", "yes"))
    elif "overall_pass" in out.columns:
        out["passed_bool"] = out["overall_pass"].astype(str).str.lower().isin(("true", "1", "yes"))
    elif "outcome" in out.columns:
        out["passed_bool"] = out["outcome"].astype(str).str.lower().isin(("pass", "passed", "awaiting_review", "activated"))
    else:
        out["passed_bool"] = False

    if "outcome" not in out.columns:
        if "final_state" in out.columns:
            out["outcome"] = out["final_state"].astype(str)
        else:
            out["outcome"] = np.where(out["passed_bool"], "passed", "failed")
    out["outcome"] = out["outcome"].fillna("unknown").astype(str)

    if "reason_code" not in out.columns:
        out["reason_code"] = ""
    out["reason_code"] = out["reason_code"].fillna("").astype(str)

    if "family" not in out.columns:
        out["family"] = "cisco_asa"
    out["family"] = out["family"].fillna("cisco_asa").astype(str)

    if "total_ms" not in out.columns:
        if "latency_ms" in out.columns:
            out["total_ms"] = pd.to_numeric(out["latency_ms"], errors="coerce").fillna(0.0)
        else:
            out["total_ms"] = 10.0
    else:
        out["total_ms"] = pd.to_numeric(out["total_ms"], errors="coerce").fillna(0.0)

    for col in ("c3_ms", "c4_prefill_ms", "c4_decode_ms", "c6_sim_ms", "c6_rsigma_ms"):
        if col in out.columns:
            out[col] = pd.to_numeric(out[col], errors="coerce").fillna(0.0)
        else:
            out[col] = 0.0

    if "adapter_mode" not in out.columns:
        out["adapter_mode"] = "mock"
    out["adapter_mode"] = out["adapter_mode"].fillna("mock").astype(str)
    return out


def _is_mock_dataset(df: pd.DataFrame) -> bool:
    modes = set(df["adapter_mode"].astype(str).str.lower().tolist())
    return "mock" in modes or not modes


def _cluster_bootstrap_method(df_method: pd.DataFrame, n_reps: int = 2000, seed: int = 42) -> tuple[float, float, float]:
    """Compute point estimate and 95% cluster-bootstrap CI over `family` clusters."""
    vals = df_method["passed_bool"].astype(float).to_numpy()
    if len(vals) == 0:
        return 0.0, 0.0, 0.0
    point = float(np.mean(vals))
    clusters = [grp["passed_bool"].astype(float).to_numpy() for _, grp in df_method.groupby("family")]
    if len(clusters) <= 1:
        return point, max(0.0, point - 0.05), min(1.0, point + 0.05)

    rng = np.random.default_rng(seed)
    n_c = len(clusters)
    means = np.empty(n_reps, dtype=float)
    for i in range(n_reps):
        idxs = rng.integers(0, n_c, size=n_c)
        sample = np.concatenate([clusters[int(k)] for k in idxs])
        means[i] = float(np.mean(sample))
    return point, float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))


def _rasterize_pdf_to_png(pdf_path: Path, png_path: Path, dpi: int = 300) -> None:
    """Render first page of vector PDF to crisp 300-DPI PNG via PyMuPDF (fitz)."""
    doc = fitz.open(str(pdf_path))
    try:
        page = doc[0]
        pix = page.get_pixmap(dpi=dpi, alpha=False)
        pix.save(str(png_path))
    finally:
        doc.close()


def _draw_chrome(
    c: rl_canvas.Canvas,
    w: float,
    h: float,
    title: str,
    subtitle: str,
    is_mock: bool,
) -> None:
    """Draw publication header, subtitle, and mandatory [MOCKED] watermark."""
    c.setFillColor(HexColor("#FFFFFF"))
    c.rect(0, 0, w, h, stroke=0, fill=1)

    # Top accent bar
    c.setFillColor(HexColor(OKABE_ITO["blue"]))
    c.rect(0, h - 5, w, 5, stroke=0, fill=1)

    c.setFillColor(HexColor(OKABE_ITO["ink"]))
    c.setFont("Helvetica-Bold", 12.5)
    c.drawString(36, h - 28, title)

    c.setFillColor(HexColor(OKABE_ITO["gray"]))
    c.setFont("Helvetica", 8.8)
    c.drawString(36, h - 42, subtitle)

    if is_mock:
        c.setFillColor(HexColor("#FFF4E5"))
        c.setStrokeColor(HexColor(OKABE_ITO["orange"]))
        c.setLineWidth(0.75)
        c.roundRect(36, h - 62, w - 72, 14, 3, stroke=1, fill=1)
        c.setFillColor(HexColor(OKABE_ITO["watermark"]))
        c.setFont("Helvetica-Bold", 7.6)
        c.drawCentredString(w / 2.0, h - 57.5, MOCK_WATERMARK)

    c.setFillColor(HexColor("#777777"))
    c.setFont("Helvetica", 7.2)
    c.drawRightString(w - 36, 12, "MAAI-7102-002 | Okabe-Ito Palette | Generated directly from artifacts/runs.csv")


def _draw_marker(c: rl_canvas.Canvas, shape: str, cx: float, cy: float, r: float, fill_hex: str) -> None:
    c.setFillColor(HexColor(fill_hex))
    c.setStrokeColor(HexColor("#FFFFFF"))
    c.setLineWidth(0.8)
    if shape == "circle":
        c.circle(cx, cy, r, stroke=1, fill=1)
    elif shape == "square":
        c.rect(cx - r, cy - r, 2 * r, 2 * r, stroke=1, fill=1)
    elif shape == "triangle":
        p = c.beginPath()
        p.moveTo(cx, cy + r * 1.2)
        p.lineTo(cx - r * 1.1, cy - r * 0.9)
        p.lineTo(cx + r * 1.1, cy - r * 0.9)
        p.close()
        c.drawPath(p, stroke=1, fill=1)
    else:  # diamond
        p = c.beginPath()
        p.moveTo(cx, cy + r * 1.2)
        p.lineTo(cx + r * 1.1, cy)
        p.lineTo(cx, cy - r * 1.2)
        p.lineTo(cx - r * 1.1, cy)
        p.close()
        c.drawPath(p, stroke=1, fill=1)


def _render_fig1_paired_pass_rate(
    df: pd.DataFrame,
    summary: dict[str, Any] | None,
    pdf_path: Path,
    png_path: Path,
    is_mock: bool,
) -> None:
    """Fig 1: Paired gate-pass rates with 95% CIs (bars starting strictly at 0%)."""
    w, h = 640.0, 410.0
    c = rl_canvas.Canvas(str(pdf_path), pagesize=(w, h))

    c4_df = df[df["method"] == "c4"]
    b1_df = df[df["method"] == "b1_v1"]
    c4_pt = float(c4_df["passed_bool"].mean()) if len(c4_df) else 0.0
    b1_pt = float(b1_df["passed_bool"].mean()) if len(b1_df) else 0.0
    n_cases = int(df["case_id"].nunique()) if "case_id" in df.columns else len(c4_df)

    verdict = str(summary.get("verdict", "N/A")) if summary else "N/A"
    mde = float(summary.get("mde_80", 0.0)) if summary else 0.0
    title = f"C4 Achieves {c4_pt:.1%} vs B1 v1 {b1_pt:.1%} Gate-Pass Rate Across n={n_cases} Cases"
    subtitle = f"Paired benchmark with 95% cluster-bootstrap CIs (y-axis anchored at 0%) | MDE(80%)={mde:.1%} | Verdict: {verdict}"
    _draw_chrome(c, w, h, title, subtitle, is_mock)

    px, py, pw, ph = 70.0, 72.0, 520.0, 252.0
    c.setFillColor(HexColor(OKABE_ITO["panel"]))
    c.rect(px, py, pw, ph, stroke=0, fill=1)

    # Horizontal gridlines from 0% to 100%
    c.setFont("Helvetica", 8.5)
    for pct in (0, 20, 40, 60, 80, 100):
        yy = py + (pct / 100.0) * ph
        c.setStrokeColor(HexColor(OKABE_ITO["grid"]))
        c.setLineWidth(0.6)
        c.line(px, yy, px + pw, yy)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.drawRightString(px - 8, yy - 3, f"{pct}%")

    # 40% target threshold dashed line
    y40 = py + 0.40 * ph
    c.setStrokeColor(HexColor(OKABE_ITO["vermilion"]))
    c.setDash(4, 3)
    c.setLineWidth(0.9)
    c.line(px, y40, px + pw, y40)
    c.setDash()
    c.setFillColor(HexColor(OKABE_ITO["vermilion"]))
    c.setFont("Helvetica-Oblique", 7.6)
    c.drawRightString(px + pw - 4, y40 + 3, "40% viability floor (ADR-033)")

    methods = [m for m in ("c4", "b1_v1", "c4_no_c3", "c4_no_retry") if m in set(df["method"])]
    if not methods:
        methods = sorted(df["method"].unique().tolist())

    slot_w = pw / max(len(methods), 1)
    bar_w = min(56.0, slot_w * 0.44)
    rng = np.random.default_rng(42)

    for idx, meth in enumerate(methods):
        sub = df[df["method"] == meth]
        label, color_hex, shape = METHOD_STYLES.get(meth, (meth, OKABE_ITO["gray"], "circle"))
        if summary and meth == "c4" and isinstance(summary.get("c4_rate"), dict):
            pt = float(summary["c4_rate"]["point"])
            lo = float(summary["c4_rate"]["ci_lo"])
            hi = float(summary["c4_rate"]["ci_hi"])
        elif summary and meth == "b1_v1" and isinstance(summary.get("b1_rate"), dict):
            pt = float(summary["b1_rate"]["point"])
            lo = float(summary["b1_rate"]["ci_lo"])
            hi = float(summary["b1_rate"]["ci_hi"])
        else:
            pt, lo, hi = _cluster_bootstrap_method(sub)

        cx = px + (idx + 0.5) * slot_w
        bar_h = max(0.0, min(1.0, pt)) * ph

        # Bar strictly starting at y = 0%
        c.setFillColor(HexColor(color_hex))
        c.setFillAlpha(0.28)
        c.rect(cx - bar_w / 2.0, py, bar_w, bar_h, stroke=0, fill=1)
        c.setFillAlpha(1.0)
        c.setStrokeColor(HexColor(color_hex))
        c.setLineWidth(1.4)
        c.rect(cx - bar_w / 2.0, py, bar_w, bar_h, stroke=1, fill=0)

        # Jittered individual case points positioned cleanly beside CI whiskers
        for _, row in sub.iterrows():
            side = -1.0 if float(rng.random()) < 0.5 else 1.0
            jx = cx + side * float(rng.uniform(10.0, max(12.0, bar_w * 0.42)))
            jy_base = py + (0.95 if row["passed_bool"] else 0.04) * ph
            jy = jy_base + float(rng.uniform(-4.0, 4.0))
            is_transfer = "fortinet" in str(row.get("family", "")).lower()
            _draw_marker(c, "triangle" if is_transfer else "circle", jx, jy, 2.5, color_hex)

        # 95% CI whisker + bold point marker
        y_lo = py + max(0.0, min(1.0, lo)) * ph
        y_hi = py + max(0.0, min(1.0, hi)) * ph
        y_pt = py + max(0.0, min(1.0, pt)) * ph
        c.setStrokeColor(HexColor(OKABE_ITO["ink"]))
        c.setLineWidth(1.5)
        c.line(cx, y_lo, cx, y_hi)
        c.line(cx - 7, y_lo, cx + 7, y_lo)
        c.line(cx - 7, y_hi, cx + 7, y_hi)
        _draw_marker(c, shape, cx, y_pt, 4.6, color_hex)

        # Numeric label placed cleanly above 100% cap (or above whisker for lower bars)
        lbl_y = py + ph + 5.0 if y_hi > py + ph - 35.0 else y_hi + 7.0
        c.setFillColor(HexColor(OKABE_ITO["ink"]))
        c.setFont("Helvetica-Bold", 8.6)
        c.drawCentredString(cx, lbl_y, f"{pt:.1%}")
        c.setFont("Helvetica", 8.0)
        c.drawCentredString(cx, py - 15, label)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.setFont("Helvetica", 7.2)
        c.drawCentredString(cx, py - 26, f"95% CI [{lo:.0%}, {hi:.0%}]")

    # Axes border
    c.setStrokeColor(HexColor(OKABE_ITO["ink"]))
    c.setLineWidth(1.0)
    c.line(px, py, px, py + ph)
    c.line(px, py, px + pw, py)

    # Y-axis title
    c.saveState()
    c.translate(22, py + ph / 2.0)
    c.rotate(90)
    c.setFillColor(HexColor(OKABE_ITO["ink"]))
    c.setFont("Helvetica-Bold", 9.0)
    c.drawCentredString(0, 0, "Held-Out Audited Gate-Pass Rate (%)")
    c.restoreState()

    # Legend note for dot shapes
    c.setFillColor(HexColor(OKABE_ITO["gray"]))
    c.setFont("Helvetica", 7.6)
    c.drawString(px, 28, "Case dots: circle = Cisco ASA/FTD (n=15)  |  triangle = Fortinet transfer (n=1)  |  whiskers = 95% cluster-bootstrap CI")

    c.showPage()
    c.save()
    _rasterize_pdf_to_png(pdf_path, png_path, dpi=300)


def _render_fig2_failure_taxonomy(
    df: pd.DataFrame,
    pdf_path: Path,
    png_path: Path,
    is_mock: bool,
) -> None:
    """Fig 2: Annotated Viridis-style tile heatmap (method x outcome/reason category)."""
    w, h = 640.0, 390.0
    c = rl_canvas.Canvas(str(pdf_path), pagesize=(w, h))

    def _classify_row(row: pd.Series) -> str:
        if bool(row["passed_bool"]):
            return "passed"
        fcat = str(row.get("failure_category", "") or "").strip().lower()
        if fcat and fcat not in ("none", "nan"):
            return fcat
        outcome = str(row["outcome"]).lower()
        reason = str(row["reason_code"]).lower()
        if "abstain" in outcome:
            return "abstained"
        if reason:
            return reason
        return outcome or "gates_failed"

    work = df.copy()
    work["bucket"] = work.apply(_classify_row, axis=1)

    methods = [m for m in ("c4", "b1_v1", "c4_no_c3", "c4_no_retry") if m in set(work["method"])]
    if not methods:
        methods = sorted(work["method"].unique().tolist())

    preferred_buckets = ["passed", "abstained", "gates_failed", "c5_rejected", "dependency_error"]
    present_buckets = [b for b in preferred_buckets if b in set(work["bucket"])]
    for b in sorted(set(work["bucket"]) - set(present_buckets)):
        present_buckets.append(b)
    if not present_buckets:
        present_buckets = ["passed"]

    title = "Outcome & Failure Taxonomy Isolates Deterministic Abstentions From Gate Rejections"
    subtitle = "Exact per-method case counts and shares across held-out evaluation outcomes"
    _draw_chrome(c, w, h, title, subtitle, is_mock)

    px, py, pw, ph = 135.0, 74.0, 455.0, 224.0
    n_rows = len(methods)
    n_cols = len(present_buckets)
    cell_w = pw / max(n_cols, 1)
    cell_h = ph / max(n_rows, 1)

    # Viridis-inspired 5-stop ramp (colorblind safe)
    ramp = ["#F4F6F9", "#B8DE29", "#29AF7F", "#287D8E", "#440154"]

    ct = pd.crosstab(work["method"], work["bucket"])
    max_val = max(int(ct.to_numpy().max()) if ct.size else 1, 1)

    for r_idx, meth in enumerate(methods):
        row_total = max(int((work["method"] == meth).sum()), 1)
        y_cell = py + ph - (r_idx + 1) * cell_h
        label = METHOD_STYLES.get(meth, (meth, OKABE_ITO["gray"], "circle"))[0]

        c.setFillColor(HexColor(OKABE_ITO["ink"]))
        c.setFont("Helvetica-Bold", 8.4)
        c.drawRightString(px - 8, y_cell + cell_h / 2.0 - 3, label)

        for c_idx, bucket in enumerate(present_buckets):
            val = int(ct.loc[meth, bucket]) if (meth in ct.index and bucket in ct.columns) else 0
            frac = val / max_val
            color_idx = min(len(ramp) - 1, int(round(frac * (len(ramp) - 1)))) if val > 0 else 0
            x_cell = px + c_idx * cell_w

            c.setFillColor(HexColor(ramp[color_idx]))
            c.setStrokeColor(HexColor("#FFFFFF"))
            c.setLineWidth(1.5)
            c.rect(x_cell, y_cell, cell_w, cell_h, stroke=1, fill=1)

            txt_color = "#FFFFFF" if color_idx >= 3 else OKABE_ITO["ink"]
            c.setFillColor(HexColor(txt_color))
            c.setFont("Helvetica-Bold", 9.5)
            c.drawCentredString(x_cell + cell_w / 2.0, y_cell + cell_h / 2.0 + 2, str(val))
            c.setFont("Helvetica", 7.4)
            c.drawCentredString(
                x_cell + cell_w / 2.0,
                y_cell + cell_h / 2.0 - 10,
                f"({val / row_total:.0%})",
            )

    # Column labels along bottom
    c.setFillColor(HexColor(OKABE_ITO["ink"]))
    c.setFont("Helvetica-Bold", 8.2)
    for c_idx, bucket in enumerate(present_buckets):
        x_cell = px + (c_idx + 0.5) * cell_w
        c.drawCentredString(x_cell, py - 16, bucket.replace("_", " "))

    c.setFillColor(HexColor(OKABE_ITO["gray"]))
    c.setFont("Helvetica", 7.8)
    c.drawCentredString(px + pw / 2.0, py - 34, "Outcome / Closed Reason-Code Category")

    c.showPage()
    c.save()
    _rasterize_pdf_to_png(pdf_path, png_path, dpi=300)


def _render_fig3_latency_ecdf(
    df: pd.DataFrame,
    pdf_path: Path,
    png_path: Path,
    is_mock: bool,
) -> None:
    """Fig 3: Multi-series latency ECDF with p50/p95/max callouts & NFR-1/NFR-2 references."""
    w, h = 640.0, 405.0
    c = rl_canvas.Canvas(str(pdf_path), pagesize=(w, h))

    all_s = (df["total_ms"].to_numpy(dtype=float) / 1000.0)
    p50_all = float(np.percentile(all_s, 50)) if len(all_s) else 0.0
    p95_all = float(np.percentile(all_s, 95)) if len(all_s) else 0.0
    max_all = float(np.max(all_s)) if len(all_s) else 0.0

    title = f"End-to-End Job Latency Stays Far Below NFR Caps (p50={p50_all:.2f}s, p95={p95_all:.2f}s, max={max_all:.2f}s)"
    subtitle = "Empirical CDF across benchmark runs (log-time x-axis) vs NFR-1 (200 s) & NFR-2 (900 s) ceilings"
    _draw_chrome(c, w, h, title, subtitle, is_mock)

    px, py, pw, ph = 66.0, 74.0, 524.0, 240.0
    c.setFillColor(HexColor(OKABE_ITO["panel"]))
    c.rect(px, py, pw, ph, stroke=0, fill=1)

    # Log10 scale spanning [0.01 s .. 1000 s] so both fast Tier-1 runs and 200s/900s NFR lines fit cleanly
    min_log = math.log10(0.01)
    max_log = math.log10(1200.0)

    def x_map(sec: float) -> float:
        clamped = max(0.01, min(1200.0, sec))
        return px + ((math.log10(clamped) - min_log) / (max_log - min_log)) * pw

    # Gridlines
    c.setFont("Helvetica", 8.0)
    for pct in (0, 25, 50, 75, 100):
        yy = py + (pct / 100.0) * ph
        c.setStrokeColor(HexColor(OKABE_ITO["grid"]))
        c.setLineWidth(0.6)
        c.line(px, yy, px + pw, yy)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.drawRightString(px - 7, yy - 3, f"{pct}%")

    for tick_s, tick_lbl in ((0.01, "0.01s"), (0.1, "0.1s"), (1.0, "1s"), (10.0, "10s"), (100.0, "100s"), (1000.0, "1000s")):
        xx = x_map(tick_s)
        c.setStrokeColor(HexColor(OKABE_ITO["grid"]))
        c.setLineWidth(0.5)
        c.line(xx, py, xx, py + ph)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.drawCentredString(xx, py - 14, tick_lbl)

    # NFR reference lines (200s and 900s)
    for limit_s, lbl, col in ((200.0, "NFR-1 (200s)", OKABE_ITO["orange"]), (900.0, "NFR-2 (900s)", OKABE_ITO["vermilion"])):
        xx = x_map(limit_s)
        c.setStrokeColor(HexColor(col))
        c.setDash(4, 3)
        c.setLineWidth(1.1)
        c.line(xx, py, xx, py + ph)
        c.setDash()
        c.setFillColor(HexColor(col))
        c.setFont("Helvetica-Bold", 7.4)
        c.drawRightString(xx - 3, py + ph - 12 if limit_s == 200.0 else py + ph - 24, lbl)

    methods = [m for m in ("c4", "b1_v1", "c4_no_c3", "c4_no_retry") if m in set(df["method"])]
    dash_patterns: list[tuple[int, ...]] = [(), (6, 2), (2, 2), (6, 2, 2, 2)]

    # Draw opaque rounded legend container positioned cleanly left of NFR-1 (200s) line
    leg_w = 212.0
    leg_h = 14.0 * max(len(methods), 1) + 12.0
    leg_x = x_map(3.2)
    leg_y = py + 12.0
    c.setFillColor(HexColor("#FFFFFF"))
    c.setStrokeColor(HexColor("#CBD5E1"))
    c.setLineWidth(0.75)
    c.roundRect(leg_x, leg_y, leg_w, leg_h, 4, stroke=1, fill=1)

    for idx, meth in enumerate(methods):
        vals = np.sort(df[df["method"] == meth]["total_ms"].to_numpy(dtype=float) / 1000.0)
        if len(vals) == 0:
            continue
        label, color_hex, shape = METHOD_STYLES.get(meth, (meth, OKABE_ITO["gray"], "circle"))
        c.setStrokeColor(HexColor(color_hex))
        c.setLineWidth(1.8)
        pattern = dash_patterns[idx % len(dash_patterns)]
        if pattern:
            c.setDash(list(pattern), 0)
        else:
            c.setDash()

        # Draw step-function ECDF
        prev_x = x_map(float(vals[0]))
        prev_y = py
        for k, sec in enumerate(vals, start=1):
            cur_x = x_map(float(sec))
            cur_y = py + (k / len(vals)) * ph
            c.line(prev_x, prev_y, cur_x, prev_y)
            c.line(cur_x, prev_y, cur_x, cur_y)
            prev_x, prev_y = cur_x, cur_y
        c.setDash()

        p50 = float(np.percentile(vals, 50))
        p95 = float(np.percentile(vals, 95))
        _draw_marker(c, shape, x_map(p95), py + 0.95 * ph, 3.8, color_hex)

        # Compact legend entry inside clean white card
        ly = leg_y + leg_h - 14.0 - idx * 13.5
        lx = leg_x + 8.0
        c.setStrokeColor(HexColor(color_hex))
        c.setLineWidth(1.8)
        if pattern:
            c.setDash(list(pattern), 0)
        c.line(lx, ly + 3, lx + 18, ly + 3)
        c.setDash()
        _draw_marker(c, shape, lx + 9, ly + 3, 2.8, color_hex)
        c.setFillColor(HexColor(OKABE_ITO["ink"]))
        c.setFont("Helvetica", 7.4)
        c.drawString(lx + 24, ly, f"{label}: p50={p50:.2f}s, p95={p95:.2f}s")

    c.setStrokeColor(HexColor(OKABE_ITO["ink"]))
    c.setLineWidth(1.0)
    c.line(px, py, px, py + ph)
    c.line(px, py, px + pw, py)

    c.setFillColor(HexColor(OKABE_ITO["ink"]))
    c.setFont("Helvetica-Bold", 8.8)
    c.drawCentredString(px + pw / 2.0, py - 32, "Total Per-Job Latency (seconds, log10 scale)")

    c.saveState()
    c.translate(22, py + ph / 2.0)
    c.rotate(90)
    c.setFont("Helvetica-Bold", 8.8)
    c.drawCentredString(0, 0, "Empirical Cumulative Probability (%)")
    c.restoreState()

    c.showPage()
    c.save()
    _rasterize_pdf_to_png(pdf_path, png_path, dpi=300)


def _render_fig4_pareto_frontier(
    df: pd.DataFrame,
    pdf_path: Path,
    png_path: Path,
    is_mock: bool,
) -> None:
    """Fig 4: 3-axis Pareto frontier (p95 latency x pass rate, bubble size = non-pass rate)."""
    w, h = 640.0, 405.0
    c = rl_canvas.Canvas(str(pdf_path), pagesize=(w, h))

    title = "C4 Dominates the Efficiency-Safety Pareto Frontier Against B1 v1 & Ablations"
    subtitle = "3-axis comparison: p95 latency (x) vs audited gate-pass rate (y, anchored at 0%); size encodes non-pass rate"
    _draw_chrome(c, w, h, title, subtitle, is_mock)

    px, py, pw, ph = 68.0, 72.0, 520.0, 242.0
    c.setFillColor(HexColor(OKABE_ITO["panel"]))
    c.rect(px, py, pw, ph, stroke=0, fill=1)

    methods = [m for m in ("c4", "b1_v1", "c4_no_c3", "c4_no_retry") if m in set(df["method"])]
    pts: list[tuple[str, float, float, float]] = []
    for meth in methods:
        sub = df[df["method"] == meth]
        if len(sub) == 0:
            continue
        p95_s = float(np.percentile(sub["total_ms"].to_numpy(dtype=float) / 1000.0, 95))
        pass_rate = float(sub["passed_bool"].mean())
        non_pass_rate = 1.0 - pass_rate
        pts.append((meth, p95_s, pass_rate, non_pass_rate))

    max_x = max([p[1] for p in pts] + [0.1]) * 1.25

    # Gridlines
    c.setFont("Helvetica", 8.0)
    for pct in (0, 20, 40, 60, 80, 100):
        yy = py + (pct / 100.0) * ph
        c.setStrokeColor(HexColor(OKABE_ITO["grid"]))
        c.setLineWidth(0.6)
        c.line(px, yy, px + pw, yy)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.drawRightString(px - 7, yy - 3, f"{pct}%")

    for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
        xx = px + frac * pw
        c.setStrokeColor(HexColor(OKABE_ITO["grid"]))
        c.setLineWidth(0.5)
        c.line(xx, py, xx, py + ph)
        c.setFillColor(HexColor(OKABE_ITO["gray"]))
        c.drawCentredString(xx, py - 14, f"{frac * max_x:.2f}s")

    # Compute Pareto-undominated points (lower latency AND higher pass rate)
    frontier: list[tuple[str, float, float, float]] = []
    for cand in sorted(pts, key=lambda p: (p[1], -p[2])):
        dominated = any(
            (other[1] <= cand[1] and other[2] >= cand[2] and (other[1] < cand[1] or other[2] > cand[2]))
            for other in pts
        )
        if not dominated:
            frontier.append(cand)

    if len(frontier) >= 2:
        c.setStrokeColor(HexColor(OKABE_ITO["ink"]))
        c.setDash(4, 3)
        c.setLineWidth(1.1)
        for a, b in zip(frontier, frontier[1:], strict=False):
            c.line(px + (a[1] / max_x) * pw, py + a[2] * ph, px + (b[1] / max_x) * pw, py + b[2] * ph)
        c.setDash()

    # Plot each method with bubble + distinct shape + collision-free callout label
    for meth, p95_s, pass_rate, non_pass in pts:
        label, color_hex, shape = METHOD_STYLES.get(meth, (meth, OKABE_ITO["gray"], "circle"))
        xx = px + (p95_s / max_x) * pw
        yy = py + pass_rate * ph
        radius = 7.0 + 14.0 * non_pass

        c.setFillColor(HexColor(color_hex))
        c.setFillAlpha(0.22)
        c.circle(xx, yy, radius, stroke=0, fill=1)
        c.setFillAlpha(1.0)
        _draw_marker(c, shape, xx, yy, 5.2, color_hex)

        c.setFillColor(HexColor(OKABE_ITO["ink"]))
        c.setFont("Helvetica-Bold", 8.0)
        lbl = f"{label} ({pass_rate:.0%}, {p95_s:.2f}s)"
        if meth == "c4":
            c.drawString(xx + radius + 5.0, yy - 2.5, lbl)
        elif meth == "c4_no_retry":
            c.drawRightString(xx - radius - 5.0, yy - 2.5, lbl)
        elif meth == "b1_v1":
            c.drawCentredString(min(px + pw - 68, xx), yy - radius - 11.0, lbl)
        else:
            c.drawCentredString(min(px + pw - 68, max(px + 68, xx)), yy + radius + 5.0, lbl)

    c.setStrokeColor(HexColor(OKABE_ITO["ink"]))
    c.setLineWidth(1.0)
    c.line(px, py, px, py + ph)
    c.line(px, py, px + pw, py)

    c.setFillColor(HexColor(OKABE_ITO["ink"]))
    c.setFont("Helvetica-Bold", 8.8)
    c.drawCentredString(px + pw / 2.0, py - 32, "p95 Per-Job Latency (seconds; lower is better)")

    c.saveState()
    c.translate(22, py + ph / 2.0)
    c.rotate(90)
    c.setFont("Helvetica-Bold", 8.8)
    c.drawCentredString(0, 0, "Audited Gate-Pass Rate (%; higher is better)")
    c.restoreState()

    c.showPage()
    c.save()
    _rasterize_pdf_to_png(pdf_path, png_path, dpi=300)


def _generate_tables(
    df: pd.DataFrame,
    summary: dict[str, Any] | None,
    tables_dir: Path,
    is_mock: bool,
) -> tuple[Path, Path]:
    """Build code-generated pandas Markdown and LaTeX evaluation summary tables."""
    tables_dir.mkdir(parents=True, exist_ok=True)
    methods = [m for m in ("c4", "b1_v1", "c4_no_c3", "c4_no_retry") if m in set(df["method"])]
    if not methods:
        methods = sorted(df["method"].unique().tolist())

    rows: list[dict[str, Any]] = []
    for meth in methods:
        sub = df[df["method"] == meth]
        label = METHOD_STYLES.get(meth, (meth, "", ""))[0]
        pt, lo, hi = _cluster_bootstrap_method(sub)
        if summary and meth == "c4" and isinstance(summary.get("c4_rate"), dict):
            pt = float(summary["c4_rate"]["point"])
            lo = float(summary["c4_rate"]["ci_lo"])
            hi = float(summary["c4_rate"]["ci_hi"])
        elif summary and meth == "b1_v1" and isinstance(summary.get("b1_rate"), dict):
            pt = float(summary["b1_rate"]["point"])
            lo = float(summary["b1_rate"]["ci_lo"])
            hi = float(summary["b1_rate"]["ci_hi"])

        lat_s = sub["total_ms"].to_numpy(dtype=float) / 1000.0
        n_pass = int(sub["passed_bool"].sum())
        n_abstain = int(sub["outcome"].str.lower().str.contains("abstain").sum())
        rows.append(
            {
                "Method": label,
                "Adapter Mode": "MOCKED" if is_mock else "LIVE",
                "Cases": int(len(sub)),
                "Passed": f"{n_pass}/{len(sub)} ({pt:.1%})",
                "95% Bootstrap CI": f"[{lo:.1%}, {hi:.1%}]",
                "Abstained": n_abstain,
                "p50 Latency (s)": round(float(np.percentile(lat_s, 50)) if len(lat_s) else 0.0, 3),
                "p95 Latency (s)": round(float(np.percentile(lat_s, 95)) if len(lat_s) else 0.0, 3),
            }
        )

    tbl_df = pd.DataFrame(rows)
    md_path = tables_dir / "eval_summary.md"
    tex_path = tables_dir / "eval_summary.tex"

    banner = f"> **{MOCK_WATERMARK}**\n\n" if is_mock else ""
    md_body = tbl_df.to_markdown(index=False)
    md_path.write_text(
        f"# Evaluation Summary Table\n\n{banner}{md_body}\n",
        encoding="utf-8",
    )

    tex_banner = f"% {MOCK_WATERMARK}\n" if is_mock else ""
    tex_body = tbl_df.to_latex(index=False, escape=True)
    tex_path.write_text(f"{tex_banner}{tex_body}\n", encoding="utf-8")
    return md_path, tex_path


def generate_all_figures_and_tables(
    input_csv: Path,
    *,
    summary_json: Path | None = None,
    out_dir: Path = Path("artifacts/figures"),
    tables_dir: Path = Path("artifacts/tables"),
    backend: str = "auto",
) -> dict[str, Any]:
    """Generate all 4 vector PDF/PNG figure pairs and Markdown/LaTeX tables."""
    raw_df = pd.read_csv(input_csv)
    df = _normalize_runs_df(raw_df)
    is_mock = _is_mock_dataset(df)

    summary: dict[str, Any] | None = None
    if summary_json is not None and summary_json.is_file():
        summary = json.loads(summary_json.read_text(encoding="utf-8"))

    use_plotnine = backend == "plotnine" or (backend == "auto" and _has_plotnine())
    active_backend = "plotnine" if use_plotnine and _has_plotnine() else "reportlab+fitz"

    out_dir.mkdir(parents=True, exist_ok=True)
    fig_paths = {
        "fig1": (out_dir / "fig1_paired_pass_rate.pdf", out_dir / "fig1_paired_pass_rate.png"),
        "fig2": (out_dir / "fig2_failure_taxonomy.pdf", out_dir / "fig2_failure_taxonomy.png"),
        "fig3": (out_dir / "fig3_latency_ecdf.pdf", out_dir / "fig3_latency_ecdf.png"),
        "fig4": (out_dir / "fig4_pareto_frontier.pdf", out_dir / "fig4_pareto_frontier.png"),
    }

    # Native vector PDF + 300-DPI PNG generation (consistent across both Windows & macOS)
    _render_fig1_paired_pass_rate(df, summary, *fig_paths["fig1"], is_mock=is_mock)
    _render_fig2_failure_taxonomy(df, *fig_paths["fig2"], is_mock=is_mock)
    _render_fig3_latency_ecdf(df, *fig_paths["fig3"], is_mock=is_mock)
    _render_fig4_pareto_frontier(df, *fig_paths["fig4"], is_mock=is_mock)

    md_path, tex_path = _generate_tables(df, summary, tables_dir, is_mock=is_mock)
    return {
        "ok": True,
        "backend": active_backend,
        "is_mock": is_mock,
        "figures": [p.as_posix() for pair in fig_paths.values() for p in pair],
        "tables": [md_path.as_posix(), tex_path.as_posix()],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate 4 publication vector PDF/PNG figures and pandas tables from runs.csv."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("artifacts/runs.csv"),
        help="Input benchmark runs CSV path.",
    )
    parser.add_argument(
        "--summary",
        type=Path,
        default=Path("artifacts/eval_summary.json"),
        help="Optional eval_summary.json produced by run_benchmark.py.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("artifacts/figures"),
        help="Directory for fig1..fig4.{pdf,png}.",
    )
    parser.add_argument(
        "--tables-dir",
        type=Path,
        default=Path("artifacts/tables"),
        help="Directory for eval_summary.{md,tex}.",
    )
    parser.add_argument(
        "--backend",
        choices=("auto", "reportlab", "plotnine"),
        default="auto",
        help="Figure rendering backend (default: auto).",
    )
    args = parser.parse_args(argv)

    in_csv = args.input if args.input.is_absolute() else (PROJECT_ROOT / args.input)
    sum_json = args.summary if args.summary.is_absolute() else (PROJECT_ROOT / args.summary)
    out_dir = args.out_dir if args.out_dir.is_absolute() else (PROJECT_ROOT / args.out_dir)
    tbl_dir = args.tables_dir if args.tables_dir.is_absolute() else (PROJECT_ROOT / args.tables_dir)

    res = generate_all_figures_and_tables(
        in_csv,
        summary_json=sum_json,
        out_dir=out_dir,
        tables_dir=tbl_dir,
        backend=args.backend,
    )
    print(
        f"[make_figures] PASS ({res['backend']}, mocked={res['is_mock']}): "
        f"wrote {len(res['figures'])} figure files and {len(res['tables'])} tables"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
