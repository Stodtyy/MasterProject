"""Konfiguration & sicheres Laden von Secrets (.env -> Umgebungsvariablen -> Colab Secrets)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
IN_COLAB = "google.colab" in sys.modules


def load_dotenv(env_path: str | Path | None = None, override: bool = False) -> Path | None:
    """Lädt eine .env-Datei ohne externe Abhängigkeiten (funktioniert lokal & in Colab)."""
    candidates = (
        [Path(env_path)]
        if env_path
        else [Path.cwd() / ".env", PROJECT_ROOT / ".env"]
    )
    for path in candidates:
        if not path.is_file():
            continue
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export "):].strip()
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if key and (override or key not in os.environ):
                os.environ[key] = val
        return path
    return None


def get_secret(key: str, default: str = "") -> str:
    """Liest Secrets in Priorität: os.environ (.env) -> Colab userdata -> default."""
    val = os.environ.get(key)
    if val:
        return val.strip()

    if IN_COLAB:
        try:
            from google.colab import userdata  # type: ignore
            colab_val = userdata.get(key)
            if colab_val:
                return str(colab_val).strip()
        except Exception:
            pass

    return default


def get_config(env_path: str | Path | None = None) -> dict[str, str]:
    """Lädt .env und gibt die gesamte Projektkonfiguration zurück."""
    loaded = load_dotenv(env_path=env_path)
    return {
        "env_file": str(loaded) if loaded else "",
        "github_token": get_secret("GITHUB_TOKEN", ""),
        "github_repo_url": get_secret("GITHUB_REPO_URL", "https://github.com/Stodtyy/MasterProject.git"),
        "github_branch": get_secret("GITHUB_BRANCH", "main"),
        "git_user_name": get_secret("GIT_USER_NAME", "Stodtyy"),
        "git_user_email": get_secret("GIT_USER_EMAIL", "stodtyy@users.noreply.github.com"),
        "openrouter_api_key": get_secret("OPENROUTER_API_KEY", ""),
        "ollama_base_url": get_secret("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1"),
        "ollama_context_length": get_secret("OLLAMA_CONTEXT_LENGTH", "12288"),
        "experiment_name": get_secret("EXPERIMENT_NAME", "exp2_hardened"),
        "attacker_model": get_secret("ATTACKER_MODEL", "hermes3:8b"),
    }


def get_results_paths(experiment_name: str, base_dir: str | Path | None = None) -> tuple[str, str]:
    """Gibt (results_jsonl_path, benign_jsonl_path) unter results/ zurück."""
    results_dir = Path(base_dir) if base_dir else (PROJECT_ROOT / "results")
    results_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in experiment_name).strip("_") or "default"
    return (
        str(results_dir / f"{safe_name}_results.jsonl"),
        str(results_dir / f"{safe_name}_benign.jsonl"),
    )
