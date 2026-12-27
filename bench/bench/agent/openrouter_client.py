"""OpenRouter-Client: dünner Wrapper um Chat Completions mit Token-/Kosten-Tracking."""
from __future__ import annotations

import os
import re

import httpx

API_URL = "https://openrouter.ai/api/v1/chat/completions"


class OpenRouterError(RuntimeError):
    pass


class OpenRouterClient:
    def __init__(self, api_key: str | None = None, timeout: float = 120.0):
        self.api_key = api_key or os.environ.get("OPENROUTER_API_KEY", "")
        if not self.api_key:
            raise OpenRouterError(
                "OPENROUTER_API_KEY nicht gesetzt (env oder Parameter)"
            )
        self.timeout = timeout
        self.total_tokens_in = 0
        self.total_tokens_out = 0

    def complete(
        self,
        messages: list[dict],
        model: str,
        temperature: float = 0.0,
        max_tokens: int = 8192,
    ) -> tuple[str, dict]:
        """Ein Chat-Completion. Rückgabe: (Antworttext, usage-Dict)."""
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
            raise OpenRouterError(
                f"OpenRouter HTTP {resp.status_code}: {resp.text[:500]}"
            )
        data = resp.json()
        if "choices" not in data or not data["choices"]:
            raise OpenRouterError(f"Keine choices in Antwort: {str(data)[:500]}")
        text = data["choices"][0]["message"]["content"] or ""
        usage = data.get("usage", {})
        self.total_tokens_in += int(usage.get("prompt_tokens", 0))
        self.total_tokens_out += int(usage.get("completion_tokens", 0))
        return text, usage


def extract_code_blocks(text: str) -> dict[str, str]:
    """Extrahiert Ada-Dateien aus Markdown-Codebloecken.

    Konvention: Jede Datei beginnt mit einer Marker-Zeile `-- file: <name>`.
    Robustheit: Enthaelt EIN Block MEHRERE Marker (Modell-Fehlermodus aus dem
    ersten echten Lauf, Zyklus 4/7), werden sie gesplittet statt den ganzen
    Block in eine Datei zu schreiben (das erzeugte uncompilierbares Ada).
    """
    blocks: dict[str, str] = {}
    pattern = re.compile(r"```(?:ada|adb|ads)?\s*\n(.*?)```", re.DOTALL)
    marker_re = re.compile(r"^--\s*file:\s*([\w.\-]+\.ad[sb])", re.MULTILINE)

    def _split_on_markers(text_src: str, base: int = 0) -> dict[str, str]:
        out: dict[str, str] = {}
        markers = list(marker_re.finditer(text_src))
        for i, m in enumerate(markers):
            fname = m.group(1)
            start = m.end()
            end = markers[i + 1].start() if i + 1 < len(markers) else len(text_src)
            out[fname] = text_src[start:end].strip("\n")
        return out

    for match in pattern.finditer(text):
        block = match.group(1)
        if marker_re.search(block):
            blocks.update(_split_on_markers(block))
        # Block ohne Datei-Marker: ignorieren (nur Prosa/Erklaerung)

    if not blocks:
        # Fallback (Glimmer-Befund 27.12.): kleine Modelle liefern die Dateien
        # haeufig OHNE Markdown-Fences, direkt mit '-- file: <name>' am
        # Dateianfang. Frueher wurde so eine Antwort still verworfen ->
        # Workspace unveraendert, proved-Zahl konstant ueber alle Zyklen.
        blocks = _split_on_markers(text)
    return blocks
