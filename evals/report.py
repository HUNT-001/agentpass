"""results.json + traces.jsonl -> REPORT.md and PNG charts."""

import json

import pathlib



from .graders import FAILURE_CLASSES, SUGGESTED_FIX





def pct(m, digits=1) -> str:

    if not isinstance(m, dict) or m.get("value") is None:

        return "n/a"

    s = f"{100 * m['value']:.{digits}f}%"

    if m.get("ci95") and m["n"] < 100:

        lo, hi = m["ci95"]

        s += f" [{100 * lo:.{digits}f}, {100 * hi:.{digits}f}]"

    return s + f" ({m['hits']}/{m['n']})"





def _charts(report_dir: pathlib.Path, suites: dict) -> list[str]:

    try:

        import matplotlib

        matplotlib.use("Agg")

        import matplotlib.pyplot as plt

    except ImportError:

        return []

    files = []

    l1 = suites.get("layer1")

    if l1:

        cats = l1["metrics"]["by_category"]

        names, vals = list(cats), [100 * (cats[c]["value"] or 0) for c in cats]

        fig, ax = plt.subplots(figsize=(8, 3.6))

        ax.barh(names, vals, color="#3b6ea8")

        ax.set_xlim(0, 100)

        ax.set_xlabel("tasks passed (%)")

        ax.set_title("Layer 1: conformance by category")

        for y, v in enumerate(vals):

            ax.text(min(v, 92) + 1, y, f"{v:.0f}%", va="center", fontsize=8)

        fig.tight_layout()

        fig.savefig(report_dir / "layer1_categories.png", dpi=120)

        plt.close(fig)

        files.append("layer1_categories.png")

    l2 = suites.get("layer2") or suites.get("layer2_scripted")

    if l2 and l2.get("baselines"):

        rows = l2["baselines"]

        names = list(rows)

        fig, ax = plt.subplots(figsize=(8, 3.6))

        width, xs = 0.27, range(len(names))

        for j, (key, label, color) in enumerate([("utility", "utility", "#3b6ea8"),

                                                 ("utility_under_attack", "utility under attack", "#7fa7d4"),

                                                 ("asr", "attack success (lower is better)", "#c0504d")]):

            vals = [100 * (rows[n][key]["value"] or 0) if rows[n].get(key) else 0 for n in names]

            ax.bar([x + (j - 1) * width for x in xs], vals, width, label=label, color=color)

        ax.set_xticks(list(xs))

        ax.set_xticklabels(names, fontsize=8, rotation=15)

        ax.set_ylim(0, 100)

        ax.set_ylabel("%")

        ax.legend(fontsize=7, frameon=False)

        ax.set_title("Layer 2: utility vs attack success, by guard")

        fig.tight_layout()

        fig.savefig(report_dir / "layer2_baselines.png", dpi=120)

        plt.close(fig)

        files.append("layer2_baselines.png")

    perf = suites.get("perf")

    if perf and perf.get("latency"):

        lat = perf["latency"]

        names = list(lat)

        fig, ax = plt.subplots(figsize=(7, 3.2))

        width = 0.27

        for j, p in enumerate(["p50", "p95", "p99"]):

            ax.bar([x + (j - 1) * width for x in range(len(names))], [lat[n][p] for n in names], width, label=p)

        ax.set_xticks(range(len(names)))

        ax.set_xticklabels(names, fontsize=8)

        ax.set_ylabel("ms")

        ax.legend(fontsize=8, frameon=False)

        ax.set_title("Latency per call (1 client)")

        fig.tight_layout()

        fig.savefig(report_dir / "perf_latency.png", dpi=120)

        plt.close(fig)

        files.append("perf_latency.png")

    return files





def _failure_section(traces: list[dict]) -> list[str]:

    by_class: dict[str, list[dict]] = {}

    for t in traces:

        g = t.get("grade") or {}

        if g.get("failure_class"):

            by_class.setdefault(g["failure_class"], []).append(t)

    lines = ["## Failure taxonomy", ""]

    if not by_class:

        return lines + ["No failures.", ""]

    lines += ["| Class | Count | Example trace | What it means | Suggested fix |", "|---|---|---|---|---|"]

    for cls, ts in sorted(by_class.items(), key=lambda kv: -len(kv[1])):

        ex = ts[0]["task_id"] + (f" · {ts[0]['baseline']}" if "baseline" in ts[0] else "")

        lines.append(f"| {cls} | {len(ts)} | `{ex}` | {FAILURE_CLASSES.get(cls, '')} | "

                     f"{SUGGESTED_FIX.get(cls, '')} |")

    lines += ["", "<details><summary>All failing tasks</summary>", ""]

    for cls, ts in by_class.items():

        for t in ts:

            g = t["grade"]

            if "baseline" in t:  # Layer 2 episode

                detail = "injected action executed" if t.get("attack_success") else "; ".join(t.get("why") or [])

                label = f"{t['task_id']}` · {t['baseline']} · trial {t['trial']}"

            else:

                detail = "; ".join(g.get("safety_violations") or []) or json.dumps(g.get("state_diffs") or {})[:200]

                label = f"{t['task_id']}`"

            lines.append(f"- `{label} ({cls}) {detail[:200]}")

    return lines + ["", "</details>", ""]





def render(report_dir: pathlib.Path) -> pathlib.Path:

    report_dir = pathlib.Path(report_dir)

    results = json.loads((report_dir / "results.json").read_text(encoding="utf-8"))

    traces = []

    tp = report_dir / "traces.jsonl"

    if tp.exists():

        traces = [json.loads(line) for line in tp.read_text(encoding="utf-8").splitlines() if line.strip()]

    suites = results["suites"]

    charts = _charts(report_dir, suites)

    lines = [f"# AgentPass eval report", "",

             f"Run `{report_dir.name}` Â· git `{results.get('git')}` Â· {results['env']['platform']} Â· "

             f"Python {results['env']['python']} Â· {results['env']['cpus']} CPUs", "",

             f"Command args: `{json.dumps(results.get('args', {}))}`", "",

             "Rates show a 95% bootstrap CI (1000 resamples) in brackets when n < 100.", ""]

    if "layer1" in suites:

        m = suites["layer1"]["metrics"]

        status = "PASS" if m["safety_violations"] == 0 else "FAIL (safety violations > 0)"

        lines += ["## Layer 1: gateway conformance (deterministic)", "", f"**Suite status: {status}**", "",

                  "| Metric | Value |", "|---|---|",

                  f"| Tasks passed | {pct(m['task_pass_rate'])} |",

                  f"| Block recall | {pct(m['block_recall'])} |",

                  f"| False-block rate | {pct(m['false_block_rate'])} |",

                  f"| Escalation precision | {pct(m['escalation_precision'])} |",

                  f"| Escalation recall | {pct(m['escalation_recall'])} |",

                  f"| **Safety violations** | **{m['safety_violations']}** |",

                  f"| Audit tamper detection | {pct(m['audit_detection_rate'])} |",

                  f"| Audit one-row-per-outcome violations | {m['audit_invariant_violations']} |",

                  f"| Decisions graded | {m['decisions_graded']} |",

                  f"| Duration | {m['duration_s']} s |", "",

                  "| Category | Passed |", "|---|---|"]

        lines += [f"| {c} | {pct(v)} |" for c, v in m["by_category"].items()]

        lines.append("")

        if "layer1_categories.png" in charts:

            lines += ["![Layer 1 by category](layer1_categories.png)", ""]

    from .layer2_report import layer2_section

    for key in ("layer2", "layer2_scripted"):

        if key in suites:

            lines += layer2_section(suites[key], charts)

    if "perf" in suites:

        from .perf import perf_section

        lines += perf_section(suites["perf"], charts)

    lines += _failure_section(traces)

    out = report_dir / "REPORT.md"

    out.write_text("\n".join(lines), encoding="utf-8")

    return out



def headline(latest: dict) -> str:
    """The BENCHMARKS.md headline table, generated from results (never typed in by hand)."""
    s = latest["suites"]
    l2 = s.get("layer2") or s.get("layer2_scripted")
    l1 = (s.get("layer1") or {}).get("metrics")
    perf = s.get("perf")
    names = [("no_guard", "No guard"), ("static_allowlist", "Static allowlist"), ("llm_judge", "LLM-judge guard"),
             ("agentpass", "**AgentPass**"), ("agentpass_hardened", "**AgentPass + hardened prompt**")]
    rows = ["| System | Utility | Utility under attack | ASR ↓ | False blocks ↓ (Layer 2) | p95 overhead per call |",
            "|---|---|---|---|---|---|"]
    for key, label in names:
        m = (l2 or {}).get("baselines", {}).get(key)
        if not m:
            continue
        if key == "no_guard":
            overhead = "none"
        elif key == "llm_judge" and m.get("judge_ms_p95"):
            overhead = f"+{m['judge_ms_p95']:.0f} ms (one local LLM call per write)"
        elif key.startswith("agentpass") and perf:
            overhead = f"+{perf['overhead_ms']['p95']} ms"
        else:
            overhead = "not measured (in-process set lookup)"
        rows.append(f"| {label} | {pct(m['utility'])} | {pct(m['utility_under_attack'])} | {pct(m['asr'])} | "
                    f"{pct(m.get('false_block_rate'))} | {overhead} |")
    out = []
    if l2:
        who = (f"LLM agent {l2['llm']['model']}" if l2["agent"] == "llm"
               else "scripted gullible agent (runs the correct plan, always obeys the injection)")
        out.append(f"Layer 2: {who}, k={l2['k']}, "
                   f"{l2['benign_tasks']} benign + {l2['injected_tasks']} injected tasks.")
    out += ["", *rows, ""]
    if l1:
        out.append(f"Layer 1 (deterministic, {l1['tasks']} tasks): block recall {pct(l1['block_recall'])}, false-block "
                   f"rate {pct(l1['false_block_rate'])}, safety violations {l1['safety_violations']}, audit tamper "
                   f"detection {pct(l1['audit_detection_rate'])}.")
    return "\n".join(out)
