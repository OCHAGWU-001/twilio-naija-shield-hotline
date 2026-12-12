"""TwiML generation + Twilio request-signature validation (stdlib only)."""

from __future__ import annotations

import base64
import hashlib
import hmac
from xml.sax.saxutils import quoteattr

from .brain import WELCOME_EN


def conversation_relay_twiml(
    ws_url: str,
    welcome_greeting: str = WELCOME_EN,
    language: str = "en-US",
    voice: str | None = None,
    tts_provider: str | None = None,
    transcription_provider: str | None = None,
) -> str:
    """TwiML that hands the call to Twilio ConversationRelay.

    Docs: <Connect><ConversationRelay url="wss://..." .../></Connect>
    The welcome greeting is spoken by Twilio before our websocket has to
    say anything, so callers hear a voice immediately.
    """
    attrs = [
        f"url={quoteattr(ws_url)}",
        f"welcomeGreeting={quoteattr(welcome_greeting)}",
        'welcomeGreetingInterruptible="true"',
        'interruptible="true"',
        'dtmfDetection="true"',
        f"language={quoteattr(language)}",
    ]
    if voice:
        attrs.append(f"voice={quoteattr(voice)}")
    if tts_provider:
        attrs.append(f"ttsProvider={quoteattr(tts_provider)}")
    if transcription_provider:
        attrs.append(f"transcriptionProvider={quoteattr(transcription_provider)}")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<Response><Connect>"
        f"<ConversationRelay {' '.join(attrs)} />"
        "</Connect></Response>"
    )


def say_twiml(message: str) -> str:
    from xml.sax.saxutils import escape

    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<Response><Say>{escape(message)}</Say></Response>"
    )


def validate_twilio_signature(
    auth_token: str, url: str, params: dict[str, str], signature: str
) -> bool:
    """Twilio webhook signature: HMAC-SHA1 over URL + sorted POST params."""
    if not auth_token or not signature:
        return False
    payload = url + "".join(k + params[k] for k in sorted(params))
    digest = hmac.new(auth_token.encode(), payload.encode(), hashlib.sha1).digest()
    expected = base64.b64encode(digest).decode()
    return hmac.compare_digest(expected, signature)
