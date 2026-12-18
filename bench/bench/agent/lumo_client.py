"""Lumo-API-Client (Proton): OpenAI-kompatibler Chat-Completions-Wrapper.

Endpoint: https://lumo-api.proton.me/v1/chat/completions
Auth:     Bearer LUMO_API_KEY (in ~/.bashrc exportiert; wird auch aus
          bench/secrets.sh gelesen, falls gesetzt).
Response: choices[0].message.content; usage wie OpenAI (prompt_tokens,
          completion_tokens).

Dieselbe Schnittstelle wie OpenRouterClient.complete(messages, model,
temperature, max_tokens) -> (text, usage), damit run_loop unveraendert
bleibt.
"""
from __future__ import annotations

import os

import httpx

API_URL = "https://lumo-api.proton.me/v1/chat/completions"

# Lumo-Modell-IDs (die API ist OpenAI-kompatibel; lumo-lite ist das
# Standardmodell laut Proton-Doku, Stand 2026-12-11).
LUMO_MODELS = [
    {"id": "lumo-lite", "name": "Lumo: Lite"},
]


class LumoError(RuntimeError):
    pass


def _lumo_api_key() -> str:
    """LUMO_API_KEY: erst env, dann bank/secrets.sh (falls vorhanden)."""
    key = os.environ.get("LUMO_API_KEY", "")
    if key:
        return key
    # secrets.sh fallback (falls Dashboard ohne gesourcte Shell gestartet)
    try:
        from bench import ROOT
        sp = ROOT / "secrets.sh"
        if sp.exists():
            ns: dict = {}
            exec(compile(sp.read_text(), str(sp), "exec"), ns)
            key = str(ns.get("LUMO_API_KEY", ""))
    except Exception:
        key = ""
    return key


class LumoClient:
    def __init__(self, api_key: str | None = None, timeout: float = 120.0):
        self.api_key = api_key or _lumo_api_key()
        if not self.api_key:
            raise LumoError(
                "LUMO_API_KEY nicht gesetzt (env LUMO_API_KEY oder secrets.sh)"
            )
        self.timeout = timeout
        self.total_tokens_in = 0
        self.total_tokens_out = 0

    def complete(
        self,
        messages: list[dict],
        model: str,
        temperature: float = 0.2,
        max_tokens: int = 8192,
    ) -> tuple[str, dict]:
        payload = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(API_URL, json=payload, headers=headers)
        if resp.status_code != 200:
            raise LumoError(
                f"Lumo HTTP {resp.status_code}: {resp.text[:500]}"
            )
        data = resp.json()
        if "choices" not in data or not data["choices"]:
            raise LumoError(f"Keine choices in Antwort: {str(data)[:500]}")
        text = data["choices"][0]["message"]["content"] or ""
        usage = data.get("usage", {}) or {}
        self.total_tokens_in += int(usage.get("prompt_tokens", 0) or 0)
        self.total_tokens_out += int(usage.get("completion_tokens", 0) or 0)
        return text, usage
