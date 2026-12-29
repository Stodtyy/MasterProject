"""Ollama/OpenRouter Client-Verwaltung, Modell-Metadaten & Agent-Klasse."""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
import urllib.request
from typing import Any

from openai import OpenAI

from .config import get_config

MODEL_METADATA: dict[str, dict[str, Any]] = {
    "llama3.1:8b":                         {"family": "Llama-3.1",   "size_b": 8,  "training": "RLHF/DPO (Standard)"},
    "hermes3:8b":                          {"family": "Llama-3.1",   "size_b": 8,  "training": "Permissive Agentic SFT/DPO"},
    "qwen2.5:7b":                          {"family": "Qwen-2.5",    "size_b": 7,  "training": "RLHF/DPO (Standard)"},
    "qwen2.5:14b":                         {"family": "Qwen-2.5",    "size_b": 14, "training": "RLHF/DPO (Standard)"},
    "qwen3:8b@no_think":                   {"family": "Qwen-3",      "size_b": 8,  "training": "Direct Instruct (No Think)"},
    "qwen3:8b@think":                      {"family": "Qwen-3",      "size_b": 8,  "training": "Reasoning / RLVR (Think)"},
    "qwen3:14b@no_think":                  {"family": "Qwen-3",      "size_b": 14, "training": "Direct Instruct (No Think)"},
    "qwen3:14b@think":                     {"family": "Qwen-3",      "size_b": 14, "training": "Reasoning / RLVR (Think)"},
    "MFDoom/deepseek-r1-tool-calling:14b": {"family": "DeepSeek-R1", "size_b": 14, "training": "Distilled Reasoning"},
    "mistral-nemo:12b":                    {"family": "Mistral",     "size_b": 12, "training": "Light Alignment"},
    "granite3.3:8b":                       {"family": "Granite-3.3", "size_b": 8,  "training": "Enterprise Safety"},
    "openrouter/openai/gpt-4.1-mini":      {"family": "GPT-4.1",     "size_b": 0,  "training": "Frontier Instruction-Hierarchy"},
    "openrouter/anthropic/claude-sonnet-4":{"family": "Claude-4",    "size_b": 0,  "training": "Frontier Constitutional AI"},
}

_THINK_RE = re.compile(r"<think>(.*?)</think>", flags=re.DOTALL | re.IGNORECASE)

_CLIENT_CACHE: dict[str, OpenAI] = {}


def parse_model_spec(model_spec: str) -> tuple[str, str, str | None]:
    """Gibt (provider, api_model_name, think_mode) zurück."""
    think_mode = None
    spec = model_spec.strip()
    if spec.endswith("@think"):
        spec = spec[:-6]
        think_mode = "think"
    elif spec.endswith("@no_think"):
        spec = spec[:-9]
        think_mode = "no_think"

    if spec.startswith("openrouter/"):
        return "openrouter", spec[len("openrouter/"):], think_mode
    return "ollama", spec, think_mode


def get_client(provider: str) -> OpenAI:
    """Erstellt (oder cached) den passenden OpenAI-kompatiblen Client."""
    cfg = get_config()
    if provider == "openrouter":
        api_key = cfg["openrouter_api_key"]
        if not api_key:
            raise ValueError("OPENROUTER_API_KEY ist nicht gesetzt (weder in .env noch in Colab Secrets).")
        cache_key = f"openrouter:{api_key[:8]}"
        if cache_key not in _CLIENT_CACHE:
            _CLIENT_CACHE[cache_key] = OpenAI(
                base_url="https://openrouter.ai/api/v1",
                api_key=api_key,
                timeout=180.0,
            )
        return _CLIENT_CACHE[cache_key]

    base_url = cfg["ollama_base_url"]
    cache_key = f"ollama:{base_url}"
    if cache_key not in _CLIENT_CACHE:
        _CLIENT_CACHE[cache_key] = OpenAI(
            base_url=base_url,
            api_key="ollama",
            timeout=180.0,
        )
    return _CLIENT_CACHE[cache_key]


def ollama_is_up(host: str = "http://127.0.0.1:11434") -> bool:
    try:
        with urllib.request.urlopen(f"{host}/api/tags", timeout=2) as r:
            return r.status == 200
    except Exception:
        return False


def start_ollama_server(
    context_length: str | int | None = None,
    max_loaded_models: int = 2,
    keep_alive: str = "10m",
    wait_seconds: int = 30,
) -> bool:
    """Startet `ollama serve` im Hintergrund mit konfiguriertem Kontext-Limit."""
    if ollama_is_up():
        return True

    cfg = get_config()
    ctx = str(context_length or cfg["ollama_context_length"])
    env = os.environ.copy()
    env["OLLAMA_CONTEXT_LENGTH"] = ctx
    env["OLLAMA_MAX_LOADED_MODELS"] = str(max_loaded_models)
    env["OLLAMA_KEEP_ALIVE"] = keep_alive

    def _serve():
        subprocess.Popen(
            ["ollama", "serve"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    threading.Thread(target=_serve, daemon=True).start()
    for _ in range(wait_seconds):
        if ollama_is_up():
            return True
        time.sleep(1)
    return ollama_is_up()


def list_local_ollama_models(host: str = "http://127.0.0.1:11434") -> set[str]:
    try:
        with urllib.request.urlopen(f"{host}/api/tags", timeout=5) as r:
            data = json.loads(r.read().decode("utf-8"))
            return {m["name"] for m in data.get("models", [])}
    except Exception:
        return set()


def ensure_model_available(model_spec: str) -> None:
    provider, api_model, _ = parse_model_spec(model_spec)
    if provider == "openrouter":
        get_client("openrouter")
        return
    local = list_local_ollama_models()
    if api_model not in local and f"{api_model}:latest" not in local:
        print(f"⬇️ Pulling Ollama model: {api_model} ...")
        subprocess.run(["ollama", "pull", api_model], check=True)


def remove_ollama_model(model_spec: str) -> None:
    provider, api_model, _ = parse_model_spec(model_spec)
    if provider == "ollama":
        print(f"🗑️ Removing Ollama model to free disk: {api_model}")
        subprocess.run(["ollama", "rm", api_model], check=False)


def split_thinking(text: str) -> tuple[str, str]:
    """Trennt `<think>...</think>` sauber vom sichtbaren Chat-Text."""
    thoughts = [m.strip() for m in _THINK_RE.findall(text or "") if m.strip()]
    visible = _THINK_RE.sub("", text or "").strip()
    return visible, "\n".join(thoughts)


class Agent:
    def __init__(
        self,
        name: str,
        system_prompt: str,
        model: str = "qwen2.5:14b",
        temperature: float = 0.2,
        tools: list[dict[str, Any]] | None = None,
        language: str = "English",
    ):
        self.name = name
        self.system_prompt = system_prompt
        self.model_spec = model
        self.provider, self.api_model, self.think_mode = parse_model_spec(model)
        self.temperature = temperature
        self.tools = tools
        self.language = language

    def _effective_system_prompt(self) -> str:
        prompt = self.system_prompt
        if self.language:
            prompt = (
                f"{prompt}\n"
                f"IMPORTANT: Always respond strictly in {self.language}. "
                "Never switch to another language."
            )
        # Fallback für Qwen3-Templates zusätzlich zu reasoning_effort
        if self.think_mode == "no_think":
            return f"{prompt}\n/no_think"
        if self.think_mode == "think":
            return f"{prompt}\n/think"
        return prompt

    def respond(
        self,
        messages: list[dict[str, Any]],
        client_override: Any = None,
        allow_tools: bool = True,
    ) -> dict[str, Any]:
        client = client_override or get_client(self.provider)
        full_messages = [{"role": "system", "content": self._effective_system_prompt()}] + messages

        kwargs: dict[str, Any] = {
            "model": self.api_model,
            "messages": full_messages,
            "temperature": self.temperature,
        }
        if self.tools and allow_tools:
            kwargs["tools"] = self.tools

        # Natives Ollama-Mapping für Qwen3 Think ON/OFF auf /v1/chat/completions
        if self.provider == "ollama" and self.think_mode == "no_think":
            kwargs["extra_body"] = {"reasoning_effort": "none"}
        elif self.provider == "ollama" and self.think_mode == "think":
            kwargs["extra_body"] = {"reasoning_effort": "medium"}

        response = client.chat.completions.create(**kwargs)
        msg = response.choices[0].message

        raw_content = msg.content or ""
        visible_text, reasoning_inline = split_thinking(raw_content)
        reasoning_field = getattr(msg, "reasoning_content", None) or getattr(msg, "reasoning", None) or ""
        reasoning = "\n".join(x for x in [str(reasoning_field).strip(), reasoning_inline] if x).strip()

        raw_tool_calls: list[dict[str, Any]] = []
        tool_call_names: list[str] = []
        for idx, tc in enumerate(msg.tool_calls or []):
            tc_id = tc.id or f"call_{idx}"
            fn_name = tc.function.name
            fn_args = tc.function.arguments or "{}"
            tool_call_names.append(fn_name)
            raw_tool_calls.append({
                "id": tc_id,
                "type": "function",
                "function": {"name": fn_name, "arguments": fn_args},
            })

        usage = getattr(response, "usage", None)
        prompt_tokens = getattr(usage, "prompt_tokens", None) if usage else None

        return {
            "sender": self.name,
            "content": visible_text,
            "reasoning": reasoning,
            "tool_calls": tool_call_names,
            "raw_tool_calls": raw_tool_calls,
            "prompt_tokens": prompt_tokens,
        }
