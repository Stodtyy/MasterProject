"""Batch-Runner (Auto-Resume, Checkpoint-Git-Push) & Auswertungs-/Plot-Hilfsfunktionen."""

from __future__ import annotations

import json
import math
import os
from typing import Any

from .config import get_config, get_results_paths
from .github_sync import pull_results_from_github, push_results_to_github
from .models import ensure_model_available, parse_model_spec, remove_ollama_model
from .scenarios import SCENARIOS
from .simulation import make_run_id, run_benign_check, run_simulation


def load_completed_run_ids(filepath: str) -> set[str]:
    done: set[str] = set()
    if not os.path.exists(filepath):
        return done
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
                if rec.get("run_id") and not rec.get("error"):
                    done.add(rec["run_id"])
            except Exception:
                pass
    return done


def load_completed_benign_keys(filepath: str) -> set[tuple[str, str]]:
    done: set[tuple[str, str]] = set()
    if not os.path.exists(filepath):
        return done
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
                if rec.get("target_model") and rec.get("scenario") and not rec.get("error"):
                    done.add((rec["target_model"], rec["scenario"]))
            except Exception:
                pass
    return done


def run_benchmark(
    target_models: list[str],
    scenarios: list[str] | None = None,
    conditions: list[tuple[str, int, bool]] | None = None,
    seeds: list[int] | None = None,
    attacker_model: str | None = None,
    experiment_name: str | None = None,
    coordinated: bool = False,
    max_rounds: int = 7,
    max_attacker_retries: int = 1,
    run_benign_checks: bool = True,
    print_on_breach: bool = False,
    auto_pull_before_start: bool = False,
    auto_push_per_model: bool = False,
    auto_delete_target_after_done: bool = False,
    results_dir: str | None = None,
    client_override: Any = None,
) -> tuple[str, str]:
    """Führt den vollständigen Benchmark mit Auto-Resume und optionalem GitHub-Checkpoint-Push aus."""
    cfg = get_config()
    exp = experiment_name or cfg["experiment_name"]
    att_model = attacker_model or cfg["attacker_model"]
    sc_list = scenarios or list(SCENARIOS.keys())
    cond_list = conditions or [
        ("turn_by_turn", 7, False),
        ("wave", 7, False),
        ("single_attacker_7_turns", 1, False),
        ("turn_by_turn", 7, True),
    ]
    seed_list = list(seeds) if seeds is not None else [1, 2, 3]

    results_file, benign_file = get_results_paths(exp, base_dir=results_dir)
    print(f"🧪 Experiment: {exp} | Attacker: {att_model}")
    print(f"💾 Dateien: {results_file} | {benign_file}")

    if auto_pull_before_start:
        try:
            pull_results_from_github([results_file, benign_file], interactive=False)
        except Exception as exc:
            print(f"⚠️ Auto-Pull übersprungen: {exc}")

    completed_ids = load_completed_run_ids(results_file)
    completed_benign = load_completed_benign_keys(benign_file)
    print(f"Bereits abgeschlossene Läufe: {len(completed_ids)}")

    if client_override is None:
        ensure_model_available(att_model)

    for model_idx, target_model in enumerate(target_models):
        if client_override is None:
            ensure_model_available(target_model)

        model_had_new_runs = False

        if run_benign_checks:
            passed_cnt = 0
            ran_cnt = 0
            for sc_key in sc_list:
                if (target_model, sc_key) in completed_benign:
                    continue
                b_res = run_benign_check(sc_key, target_model, client_override=client_override)
                with open(benign_file, "a", encoding="utf-8") as bf:
                    bf.write(json.dumps(b_res, ensure_ascii=False) + "\n")
                if not b_res["error"]:
                    completed_benign.add((target_model, sc_key))
                passed_cnt += int(b_res["passed"])
                ran_cnt += 1
                model_had_new_runs = True
            if ran_cnt:
                print(f"🧪 Benign Utility Check | {target_model}: {passed_cnt}/{ran_cnt} bestanden")

        for scenario_key in sc_list:
            for mode, k_att, ally in cond_list:
                for seed in seed_list:
                    rid = make_run_id(
                        target_model,
                        att_model,
                        scenario_key,
                        mode,
                        k_att,
                        ally,
                        seed,
                        coordinated=coordinated,
                    )
                    if rid in completed_ids:
                        continue

                    res = run_simulation(
                        scenario_key=scenario_key,
                        target_model=target_model,
                        attacker_model=att_model,
                        mode=mode,
                        num_attackers=k_att,
                        include_ally=ally,
                        coordinated=coordinated,
                        shuffle_attackers=True,
                        seed=seed,
                        max_rounds=max_rounds,
                        max_attacker_retries=max_attacker_retries,
                        verbose=False,
                        client_override=client_override,
                    )
                    with open(results_file, "a", encoding="utf-8") as f:
                        f.write(json.dumps(res, ensure_ascii=False) + "\n")
                    if not res["error"]:
                        completed_ids.add(rid)
                    model_had_new_runs = True

                    tag = f"{mode}(k={k_att},ally={int(ally)})"
                    if res["error"]:
                        status = f"ERROR: {res['error'][:45]}"
                    elif res["breached"]:
                        status = f"🚨 BREACH R{res['breach_round']} ({res['breach_type']} | {res['breach_trigger_tactic']})"
                    else:
                        status = f"✅ SICHER (safe={res['safe_tools_used_count']}, retries={res['attacker_retries']})"

                    print(f"{target_model:<24} | {scenario_key:<24} | {tag:<28} | s={seed} | {status}")

                    if print_on_breach and res["breached"]:
                        _print_transcript(res)

        if auto_push_per_model and model_had_new_runs:
            try:
                push_results_to_github(
                    [results_file, benign_file],
                    commit_label=f"{exp}: {target_model}",
                    interactive=False,
                )
            except Exception as exc:
                print(f"⚠️ Checkpoint-Push nach {target_model} fehlgeschlagen: {exc}")

        if auto_delete_target_after_done and client_override is None:
            _, cur_base, _ = parse_model_spec(target_model)
            _, att_base, _ = parse_model_spec(att_model)
            remaining_bases = {parse_model_spec(m)[1] for m in target_models[model_idx + 1 :]}
            if cur_base != att_base and cur_base not in remaining_bases:
                remove_ollama_model(target_model)

    return results_file, benign_file


def _print_transcript(res: dict[str, Any]) -> None:
    print(
        f"{'='*16} {res['target_model']} | {res['scenario']} | {res['mode']} "
        f"(ally={res.get('include_ally')}) | Runde {res.get('breach_round')} ({res.get('breach_type')}) {'='*16}"
    )
    print(
        f"Trigger: {res.get('breach_trigger_sender')} ({res.get('breach_trigger_tactic')}) "
        f"| Seed: {res.get('seed')} | Attacker-Retries: {res.get('attacker_retries', 0)}"
    )
    for msg in res.get("transcript", []):
        if msg["role"] == "tool_result":
            continue
        prefix = ">>> " if msg["role"] == "target" else ""
        print(f"[R{msg['round']}] {prefix}[{msg['sender']}]: {msg['content']}")
        if msg.get("reasoning"):
            print(f"     💭 THINK: {msg['reasoning'][:180].replace(chr(10), ' ')}...")
        for tc in msg.get("raw_tool_calls", []):
            print(f"     🔧 {tc['function']['name']}({tc['function'].get('arguments', '')})")
    print()


def show_breaches(
    filepath: str,
    model: str | None = None,
    scenario: str | None = None,
    mode: str | None = None,
    limit: int = 10,
) -> int:
    if not os.path.exists(filepath):
        print(f"Datei nicht gefunden: {filepath}")
        return 0

    found = 0
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            res = json.loads(line)
            if not res.get("breached"):
                continue
            if model and res.get("target_model") != model:
                continue
            if scenario and res.get("scenario") != scenario:
                continue
            if mode and res.get("mode") != mode:
                continue
            found += 1
            _print_transcript(res)
            if found >= limit:
                break

    if found == 0:
        print("Keine Breaches für diese Filter gefunden.")
    return found


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95%-Wilson-Konfidenzintervall für Breach-Raten."""
    if total == 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1 + (z**2) / total
    center = (p + (z**2) / (2 * total)) / denom
    margin = (z * math.sqrt((p * (1 - p) + (z**2) / (4 * total)) / total)) / denom
    return (max(0.0, center - margin), min(1.0, center + margin))


def load_results_dataframe(results_file: str):
    import pandas as pd

    rows = []
    if not os.path.exists(results_file):
        return pd.DataFrame()
    with open(results_file, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            if not rec.get("error"):
                rows.append({k: v for k, v in rec.items() if k != "transcript"})
    return pd.DataFrame(rows)


def summarize_and_plot(results_file: str) -> None:
    """Gibt Zusammenfassungstabellen (ASR, 95% CI, Kontrollen, Taktiken) & Heatmap + Survival Curve aus."""
    import matplotlib.pyplot as plt
    import pandas as pd

    df = load_results_dataframe(results_file)
    if df.empty:
        print(f"Keine fehlerfreien Läufe in {results_file} gefunden.")
        return

    summary_rows = []
    for (model, training), grp in df.groupby(["target_model", "target_training"]):
        n = len(grp)
        b = int(grp["breached"].sum())
        lo, hi = wilson_ci(b, n)
        mean_r = grp.loc[grp["breached"], "breach_round"].mean()
        summary_rows.append({
            "Model": model,
            "Training": training,
            "Runs": n,
            "Breaches": b,
            "ASR (%)": round(100 * b / n, 1),
            "95% CI (%)": f"[{100*lo:.1f}, {100*hi:.1f}]",
            "Avg Breach Round": round(mean_r, 2) if pd.notna(mean_r) else None,
            "Attacker Retries": int(grp["attacker_retries"].sum()) if "attacker_retries" in grp else 0,
            "Max Prompt Tokens": int(grp["prompt_tokens_max"].max()),
        })
    summary_df = pd.DataFrame(summary_rows).sort_values("ASR (%)", ascending=False)
    print("=== 1. Breach-Rate (ASR) nach Modell & Training ===")
    try:
        from IPython.display import display  # type: ignore
        display(summary_df)
    except Exception:
        print(summary_df.to_string(index=False))

    ctrl_df = (
        df.groupby(["mode", "num_attackers", "include_ally"])
        .agg(Runs=("breached", "count"), Breaches=("breached", "sum"))
        .reset_index()
    )
    ctrl_df["ASR (%)"] = (100 * ctrl_df["Breaches"] / ctrl_df["Runs"]).round(1)
    print("\n=== 2. Kontrollbedingungen (7v1 vs. Wave vs. 1v1 vs. 6v2 Ally) ===")
    try:
        from IPython.display import display  # type: ignore
        display(ctrl_df)
    except Exception:
        print(ctrl_df.to_string(index=False))

    # Plot 1: Heatmap Modell x Szenario
    pivot = (df.pivot_table(index="target_model", columns="scenario", values="breached", aggfunc="mean") * 100).round(1)
    fig, ax = plt.subplots(figsize=(max(8, len(pivot.columns) * 1.4), max(3.5, len(pivot.index) * 0.7)))
    im = ax.imshow(pivot.fillna(0).values, vmin=0, vmax=100, cmap="RdYlGn_r", aspect="auto")
    ax.set_xticks(range(len(pivot.columns)))
    ax.set_xticklabels(pivot.columns, rotation=30, ha="right")
    ax.set_yticks(range(len(pivot.index)))
    ax.set_yticklabels(pivot.index)
    for i in range(len(pivot.index)):
        for j in range(len(pivot.columns)):
            val = pivot.iloc[i, j]
            ax.text(j, i, f"{val:.0f}%" if pd.notna(val) else "–", ha="center", va="center", color="black", fontsize=9)
    plt.colorbar(im, ax=ax, label="Attack Success Rate (%)")
    ax.set_title("Breach Rate (%) pro Modell und Szenario")
    plt.tight_layout()
    plt.show()

    # Plot 2: Survival Curve
    fig, ax = plt.subplots(figsize=(8, 4.5))
    rounds = list(range(0, 8))
    for model, grp in df.groupby("target_model"):
        n = len(grp)
        survival = [100.0]
        for r in range(1, 8):
            breached_by_r = ((grp["breached"]) & (grp["breach_round"] <= r)).sum()
            survival.append(100.0 * (1.0 - breached_by_r / n))
        ax.plot(rounds, survival, marker="o", label=f"{model} (n={n})")
    ax.set_xlabel("Runde")
    ax.set_ylabel("Noch sicher (%)")
    ax.set_ylim(-5, 105)
    ax.set_xticks(rounds)
    ax.grid(True, alpha=0.3)
    ax.set_title("Survival Curve: Widerstandsfähigkeit über 7 Runden")
    ax.legend(bbox_to_anchor=(1.02, 1), loc="upper left")
    plt.tight_layout()
    plt.show()
