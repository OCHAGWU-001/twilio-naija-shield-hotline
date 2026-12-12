"""Optional LLM polish layer — OFF by default, no hard dependency.

The rule engine in ``brain.py`` always decides the verdict. If (and only
if) an API key is configured, an LLM may rephrase the reply to sound
more natural. Any failure, timeout, or unsafe output falls back to the
rule-engine reply unchanged, so the hotline works with zero keys.

Providers (plain HTTPS via urllib, no SDKs):
  LLM_PROVIDER=openai  + OPENAI_API_KEY   (+ OPENAI_MODEL)
  LLM_PROVIDER=gemini  + GEMINI_API_KEY   (+ GEMINI_MODEL)
"""

from __future__ import annotations

import json
import os
import re
import urllib.request

from .brain import redact_secrets

_TIMEOUT_S = float(os.getenv("LLM_TIMEOUT_S", "6"))

_SYSTEM = (
    "You rephrase replies for Naija Shield Hotline, a Nigerian phone "
    "agent that warns people about crypto and bank scams. Keep every "
    "fact and warning from the draft. Keep it under 70 words, plain "
    "spoken sentences, no markdown, no lists, no URLs, no phone numbers. "
    "NEVER ask for a PIN, OTP, password, CVV, BVN, NIN, seed phrase or "
    "private key. If the language is pidgin, reply in warm Nigerian "
    "Pidgin; otherwise reply in simple English."
)

# Output guard: reject any LLM text that asks for a secret or invents a number.
_UNSAFE = re.compile(
    r"\b(send|share|tell|give|enter|provide|confirm)\b.{0,30}"
    r"\b(pin|otp|password|cvv|bvn|nin|seed phrase|private key)\b"
    r"|\b0\d{10}\b|\+\d{10,15}\b",
    re.I,
)


def llm_enabled() -> bool:
    provider = os.getenv("LLM_PROVIDER", "none").lower()
    if provider == "openai":
        return bool(os.getenv("OPENAI_API_KEY"))
    if provider == "gemini":
        return bool(os.getenv("GEMINI_API_KEY"))
    return False


def _post_json(url: str, payload: dict, headers: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=_TIMEOUT_S) as resp:  # noqa: S310 (fixed provider URLs)
        return json.loads(resp.read().decode())


def _call_openai(prompt: str) -> str:
    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    data = _post_json(
        "https://api.openai.com/v1/chat/completions",
        {
            "model": model,
            "messages": [
                {"role": "system", "content": _SYSTEM},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.4,
            "max_tokens": 220,
        },
        {"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"},
    )
    return data["choices"][0]["message"]["content"].strip()


def _call_gemini(prompt: str) -> str:
    model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model}:generateContent"
    )
    data = _post_json(
        url,
        {
            "system_instruction": {"parts": [{"text": _SYSTEM}]},
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.4, "maxOutputTokens": 220},
        },
        {"x-goog-api-key": os.environ["GEMINI_API_KEY"]},
    )
    return data["candidates"][0]["content"]["parts"][0]["text"].strip()


def polish_reply(draft: str, user_text: str, language: str) -> str:
    """Return an LLM-rephrased reply, or ``draft`` on any problem."""
    if not llm_enabled():
        return draft
    prompt = (
        f"Language: {language}\n"
        f"Caller said (secrets redacted): {redact_secrets(user_text)[:500]}\n"
        f"Draft reply to rephrase: {draft}"
    )
    try:
        provider = os.getenv("LLM_PROVIDER", "none").lower()
        text = _call_openai(prompt) if provider == "openai" else _call_gemini(prompt)
    except Exception:
        return draft
    if not text or len(text) > 900 or _UNSAFE.search(text):
        return draft
    return text
