"""Sicherer GitHub-Sync für Colab & Lokal (Token-Vorabtest, Pull zum Fortsetzen, Merge & Push)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
from datetime import datetime
from getpass import getpass
from pathlib import Path

from .config import get_config


def resolve_github_token(interactive: bool = True) -> str:
    """Liest GITHUB_TOKEN aus .env / Env / Colab Secrets (oder optional interaktiv per getpass)."""
    cfg = get_config()
    token = cfg["github_token"]
    if not token and interactive:
        token = getpass("GitHub PAT (Repository -> Contents: Read and write): ").strip()
    if not token:
        raise ValueError(
            "Kein GITHUB_TOKEN gefunden. Bitte in .env (lokal) oder Colab Secrets (GITHUB_TOKEN) hinterlegen."
        )
    return token


def _parse_owner_repo(repo_url: str) -> tuple[str, str] | None:
    m = re.search(r"github\.com[:/]([^/]+)/([^/.]+)(?:\.git)?$", repo_url.strip())
    return (m.group(1), m.group(2)) if m else None


def verify_github_access(interactive: bool = False) -> bool:
    """Prüft in ~1 Sekunde VOR dem Benchmark, ob dein Token existiert und Push-Rechte auf das Repo hat."""
    cfg = get_config()
    token = resolve_github_token(interactive=interactive)
    parsed = _parse_owner_repo(cfg["github_repo_url"])
    if not parsed:
        print(f"⚠️ Konnte Owner/Repo nicht aus {cfg['github_repo_url']} lesen.")
        return False

    owner, repo = parsed
    req = urllib.request.Request(
        f"https://api.github.com/repos/{owner}/{repo}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "MasterProject-Sync",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        perms = data.get("permissions") or {}
        can_push = bool(perms.get("push"))
        if can_push:
            print(f"✅ GitHub-Token OK: Schreibrechte (push) auf {owner}/{repo} bestätigt.")
            return True
        print(
            f"❌ GitHub-Token hat KEINE Schreibrechte auf {owner}/{repo} (permissions={perms}).\n"
            "   Bitte bei GitHub unter Repository access -> 'Only select repositories' -> MasterProject\n"
            "   und unter Repository permissions -> 'Contents: Read and write' aktivieren."
        )
        return False
    except Exception as exc:
        err = str(exc).replace(token, "***")
        print(f"❌ GitHub-Token-Prüfung fehlgeschlagen: {err}")
        return False


def merge_jsonl(src_path: str | Path, dst_path: str | Path) -> int:
    """Hängt neue Einträge aus `src_path` dedupliziert (nach `run_id` bzw. Zeile) an `dst_path` an."""
    src_path = Path(src_path)
    dst_path = Path(dst_path)
    dst_path.parent.mkdir(parents=True, exist_ok=True)

    existing_lines: list[str] = []
    seen_ids: set[str] = set()
    seen_raw: set[str] = set()

    if dst_path.is_file():
        for line in dst_path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s:
                continue
            existing_lines.append(s)
            seen_raw.add(s)
            try:
                rid = json.loads(s).get("run_id")
                if rid:
                    seen_ids.add(rid)
            except Exception:
                pass

    added = 0
    if src_path.is_file():
        for line in src_path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s:
                continue
            rid = None
            try:
                rid = json.loads(s).get("run_id")
            except Exception:
                pass
            if (rid and rid in seen_ids) or (not rid and s in seen_raw):
                continue
            existing_lines.append(s)
            seen_raw.add(s)
            if rid:
                seen_ids.add(rid)
            added += 1

    dst_path.write_text("\n".join(existing_lines) + ("\n" if existing_lines else ""), encoding="utf-8")
    return added


def _run_git(args: list[str], token: str, cwd: str | None = None) -> None:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        err = (res.stderr or res.stdout).replace(token, "***")
        raise RuntimeError(f"git {args[0]} fehlgeschlagen:\n{err}")


def pull_results_from_github(
    local_files: list[str],
    repo_subdir: str = "results",
    interactive: bool = False,
) -> int:
    """Holt bestehende Ergebnis-JSONLs aus GitHub in den lokalen Ordner (für Colab Auto-Resume)."""
    cfg = get_config()
    token = resolve_github_token(interactive=interactive)
    auth_url = cfg["github_repo_url"].replace("https://", f"https://x-access-token:{token}@", 1)
    tmp_dir = tempfile.mkdtemp(prefix="masterproject_pull_")
    total_pulled = 0

    try:
        _run_git(["clone", "--depth", "1", "--branch", cfg["github_branch"], auth_url, tmp_dir], token=token)
        for local_path in local_files:
            fname = os.path.basename(local_path)
            remote_candidate = Path(tmp_dir) / repo_subdir / fname
            if remote_candidate.is_file():
                added = merge_jsonl(remote_candidate, local_path)
                total_pulled += added
                print(f"⬇️ {fname}: +{added} bestehende Einträge von GitHub geladen (Auto-Resume).")
        return total_pulled
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def push_results_to_github(
    local_files: list[str],
    repo_subdir: str = "results",
    commit_label: str = "benchmark results",
    interactive: bool = True,
) -> bool:
    """Merged lokale Ergebnisdateien dedupliziert in GitHub und pusht auf den konfigurierten Branch."""
    existing_files = [f for f in local_files if os.path.exists(f)]
    if not existing_files:
        print(f"ℹ️ Keine lokalen Dateien zum Pushen gefunden: {local_files}")
        return False

    cfg = get_config()
    token = resolve_github_token(interactive=interactive)
    auth_url = cfg["github_repo_url"].replace("https://", f"https://x-access-token:{token}@", 1)
    tmp_dir = tempfile.mkdtemp(prefix="masterproject_push_")

    try:
        _run_git(["clone", "--depth", "1", "--branch", cfg["github_branch"], auth_url, tmp_dir], token=token)
        _run_git(["config", "user.name", cfg["git_user_name"]], token=token, cwd=tmp_dir)
        _run_git(["config", "user.email", cfg["git_user_email"]], token=token, cwd=tmp_dir)

        for src in existing_files:
            fname = os.path.basename(src)
            rel_dst = os.path.join(repo_subdir, fname) if repo_subdir else fname
            dst = os.path.join(tmp_dir, rel_dst)
            added = merge_jsonl(src, dst)
            print(f"📄 {rel_dst}: +{added} neue Einträge übernommen")
            _run_git(["add", rel_dst], token=token, cwd=tmp_dir)

        diff = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=tmp_dir)
        if diff.returncode == 0:
            print("ℹ️ Keine neuen Ergebnisse zum Pushen (Repo ist bereits aktuell).")
            return False

        ts = datetime.now().strftime("%Y-%m-%d %H:%M")
        _run_git(["commit", "-m", f"Add {commit_label} ({ts})"], token=token, cwd=tmp_dir)
        _run_git(["push", "origin", cfg["github_branch"]], token=token, cwd=tmp_dir)
        print(f"✅ Erfolgreich nach {cfg['github_repo_url']} ({cfg['github_branch']}) gepusht!")
        return True
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
