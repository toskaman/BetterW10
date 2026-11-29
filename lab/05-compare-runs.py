#!/usr/bin/env python3
"""
Statistical benchmark comparator and strict non-regression gate for win-turbo.

Compares a candidate benchmark JSON (produced by lab/03-run-cycle.ps1) against
the best historical baseline in benchmarks/results/ (or an explicit --baseline).

Non-regression rule:
  1. all_quality_gates == True
  2. For every module:
       - No neighboring module regresses p95 beyond +1% (p95_new <= p95_best * 1.01)
       - Overall: at least one target improves p95 by >= 2% (p95_new <= p95_best * 0.98)
         OR achieves >= 5% RAM/CPU reduction without >1% p95 regression.
"""
from __future__ import annotations

import argparse
import glob
import json
import math
import os
import sys
from pathlib import Path
from typing import Any


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(sorted_vals[lo])
    frac = idx - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def summarize_samples(samples: list[float]) -> dict[str, float]:
    if not samples:
        return {"min": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "mean": 0.0}
    s = sorted(float(x) for x in samples)
    return {
        "min": s[0],
        "p50": percentile(s, 50.0),
        "p95": percentile(s, 95.0),
        "p99": percentile(s, 99.0),
        "mean": sum(s) / len(s),
    }


def extract_metrics(data: dict[str, Any]) -> dict[str, dict[str, float]]:
    """Normalizes module metrics from benchmark JSON into {module: {p50, p95, p99, ram_mb, cpu_pct, before_p95}}."""
    out: dict[str, dict[str, float]] = {}
    modules = data.get("modules", {})
    for mod_name, mod_data in modules.items():
        after = mod_data.get("after", {})
        before = mod_data.get("before", {})

        def pick_stat(obj: dict[str, Any], key: str) -> float:
            if key in obj and isinstance(obj[key], (int, float)):
                return float(obj[key])
            lat = obj.get("latency_ms", {})
            if isinstance(lat, dict) and key in lat:
                return float(lat[key])
            samples = obj.get("samples_ms")
            if isinstance(samples, list) and samples:
                return summarize_samples(samples).get(key, 0.0)
            return 0.0

        p50 = pick_stat(after, "p50")
        p95 = pick_stat(after, "p95")
        p99 = pick_stat(after, "p99")
        before_p50 = pick_stat(before, "p50")
        before_p95 = pick_stat(before, "p95")

        out[mod_name] = {
            "p50_ms": p50,
            "p95_ms": p95,
            "p99_ms": p99,
            "before_p50_ms": before_p50,
            "before_p95_ms": before_p95,
            "ram_mb": float(after.get("private_ram_mb", after.get("ram_mb", 0.0))),
            "before_ram_mb": float(before.get("private_ram_mb", before.get("ram_mb", 0.0))),
            "cpu_pct": float(after.get("cpu_pct", 0.0)),
            "before_cpu_pct": float(before.get("cpu_pct", 0.0)),
            "throughput_mb_s": float(after.get("throughput_mb_s", 0.0)),
            "before_throughput_mb_s": float(before.get("throughput_mb_s", 0.0)),
        }
    return out


def load_json(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def find_best_baseline(results_dir: str, exclude_path: str) -> str | None:
    candidates = sorted(glob.glob(os.path.join(results_dir, "*.json")))
    excl_abs = os.path.abspath(exclude_path)
    passing: list[tuple[float, str]] = []
    for cand in candidates:
        if os.path.abspath(cand) == excl_abs:
            continue
        try:
            doc = load_json(cand)
        except Exception:
            continue
        if not doc.get("all_quality_gates", False):
            continue
        if doc.get("comparator_decision") == "REJECT":
            continue
        md_sibling = Path(cand).with_suffix(".md")
        if md_sibling.exists() and "**Decision: REJECT**" in md_sibling.read_text(encoding="utf-8", errors="ignore"):
            continue
        metrics = extract_metrics(doc)
        if not metrics:
            continue
        score = sum(m["p95_ms"] for m in metrics.values() if m["p95_ms"] > 0)
        passing.append((score, cand))
    if not passing:
        return None
    passing.sort(key=lambda t: t[0])
    return passing[0][1]


def compare(candidate_path: str, baseline_path: str | None, results_dir: str, require_improvement: bool) -> tuple[bool, str]:
    cand_doc = load_json(candidate_path)
    gates_ok = bool(cand_doc.get("all_quality_gates", False))
    cand_metrics = extract_metrics(cand_doc)

    if not baseline_path:
        baseline_path = find_best_baseline(results_dir, candidate_path)

    lines: list[str] = []
    lines.append("# WinTurbo Benchmark & Non-Regression Report")
    lines.append("")
    lines.append(f"- **Candidate:** `{candidate_path}` (git: `{cand_doc.get('git_sha', 'unknown')}`)")
    lines.append(f"- **Baseline:** `{baseline_path or 'NONE (initial baseline)'}`")
    lines.append(f"- **All Quality Gates:** `{'PASS' if gates_ok else 'FAIL'}`")
    lines.append("")
    lines.append("| Module | Win10 Before p95 (ms) | Rust After p50 (ms) | Rust After p95 (ms) | Speedup p95 | RAM Before -> After (MB) | Verdict |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | --- |")

    base_metrics: dict[str, dict[str, float]] = {}
    if baseline_path and os.path.exists(baseline_path):
        base_metrics = extract_metrics(load_json(baseline_path))

    any_regression = False
    any_significant_gain = False

    for mod, cm in sorted(cand_metrics.items()):
        speedup_vs_win10 = (cm["before_p95_ms"] / cm["p95_ms"]) if cm["p95_ms"] > 0 and cm["before_p95_ms"] > 0 else 0.0
        bm = base_metrics.get(mod)
        verdict = "NEW"
        if bm and bm["p95_ms"] > 0 and cm["p95_ms"] > 0:
            ratio = cm["p95_ms"] / bm["p95_ms"]
            abs_delta_ms = cm["p95_ms"] - bm["p95_ms"]
            ram_ratio = (cm["ram_mb"] / bm["ram_mb"]) if bm["ram_mb"] > 0 else 1.0
            if ratio > 1.01 and abs_delta_ms > 0.5:
                any_regression = True
                verdict = f"REGRESS (+{(ratio - 1.0) * 100:.2f}%)"
            elif ratio <= 0.98:
                any_significant_gain = True
                verdict = f"FASTER (-{(1.0 - ratio) * 100:.2f}%)"
            elif ram_ratio <= 0.95 and ratio <= 1.01:
                any_significant_gain = True
                verdict = f"LEANER_RAM (-{(1.0 - ram_ratio) * 100:.2f}%)"
            else:
                verdict = f"NEUTRAL ({(ratio - 1.0) * 100:+.2f}%)"
        elif cm["p95_ms"] > 0:
            any_significant_gain = True
            verdict = "BASELINE_SET"

        lines.append(
            f"| `{mod}` | {cm['before_p95_ms']:.2f} | {cm['p50_ms']:.2f} | {cm['p95_ms']:.2f} | "
            f"**{speedup_vs_win10:.2f}x** | {cm['before_ram_mb']:.1f} -> {cm['ram_mb']:.1f} | {verdict} |"
        )

    passed = gates_ok and not any_regression
    if require_improvement and base_metrics and not any_significant_gain:
        passed = False
        lines.append("")
        lines.append("> **Decision: REJECT** (no >= 2% p95 speedup or >= 5% RAM reduction achieved)")
    elif not passed:
        lines.append("")
        lines.append("> **Decision: REJECT** (quality gate failed or module p95 regressed > 1%)")
    else:
        lines.append("")
        lines.append("> **Decision: ACCEPT** (all quality gates green, zero regression)")

    return passed, "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare WinTurbo benchmark JSON runs.")
    parser.add_argument("candidate", help="Path to candidate benchmark JSON")
    parser.add_argument("--baseline", help="Optional explicit baseline JSON", default=None)
    parser.add_argument("--results-dir", default="benchmarks/results", help="Results directory")
    parser.add_argument("--report-out", default=None, help="Optional Markdown report path")
    parser.add_argument("--require-improvement", action="store_true", help="Require >=2%% p95 gain or >=5%% RAM gain vs baseline")
    args = parser.parse_args()

    passed, report = compare(args.candidate, args.baseline, args.results_dir, args.require_improvement)
    print(report)
    if args.report_out:
        Path(args.report_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report_out).write_text(report, encoding="utf-8")
    return 0 if passed else 2


if __name__ == "__main__":
    sys.exit(main())
