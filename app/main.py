"""Naija Shield Hotline — FastAPI server.

Endpoints
  GET  /            landing page (what it is, how judges can try it)
  GET  /health      liveness + which integrations are configured (no secrets)
  POST /voice       Twilio voice webhook -> TwiML <Connect><ConversationRelay>
  WS   /ws          ConversationRelay websocket (setup/prompt/interrupt/dtmf)
  POST /simulate    same brain over plain HTTP JSON — demos without Twilio
  POST /outbound    optional: trigger an outbound call (admin-token guarded)

Run:  uvicorn app.main:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
import urllib.parse
import urllib.request
import uuid

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from . import brain
from .llm import llm_enabled, polish_reply
from .twiml import conversation_relay_twiml, validate_twilio_signature

app = FastAPI(title="Naija Shield Hotline", version="1.0.0")

# In-memory demo sessions for /simulate (voice calls keep state per-socket).
_sessions: dict[str, tuple[brain.ConversationState, float]] = {}
_SESSION_TTL_S = 30 * 60


def _public_ws_url(request: Request) -> str:
    """wss:// URL Twilio should connect back to.

    Prefer PUBLIC_BASE_URL (your https:// hosting/ngrok URL); otherwise
    derive from the Host header Twilio used to reach us.
    """
    base = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
    if base:
        host = urllib.parse.urlparse(base).netloc
    else:
        host = request.headers.get("x-forwarded-host") or request.headers.get("host", "localhost:8000")
    return f"wss://{host}/ws"


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "service": "naija-shield-hotline",
        "brain": "rule-engine",
        "llm_enabled": llm_enabled(),
        "twilio_configured": bool(
            os.getenv("TWILIO_ACCOUNT_SID") and os.getenv("TWILIO_PHONE_NUMBER")
        ),
        "public_base_url_set": bool(os.getenv("PUBLIC_BASE_URL")),
    }


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Naija Shield Hotline</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{font-family:system-ui,sans-serif;max-width:42rem;margin:3rem auto;
padding:0 1rem;line-height:1.55}code{background:#eee;padding:.1rem .3rem;
border-radius:.3rem}</style></head><body>
<h1>🛡️ Naija Shield Hotline</h1>
<p>An English / Nigerian Pidgin <strong>voice agent</strong> (Twilio
ConversationRelay) that checks suspicious crypto and bank messages,
explains the red flags, and gives safe next steps. It
<strong>never</strong> asks for a PIN, OTP, password or seed phrase.</p>
<h2>Try it without a phone call</h2>
<p><code>POST /simulate</code> with JSON
<code>{"message": "Your account will be blocked, send the OTP now"}</code>,
or run <code>python simulate.py --demo</code> from the repo.</p>
<h2>Try it by phone</h2>
<p>Point a Twilio number's voice webhook at <code>POST /voice</code> on
this deployment and call the number. Judges: see SUBMISSION.md in the
repo for the number / outbound-trigger details.</p>
<p><a href="/health">/health</a> · <a href="/docs">API docs</a></p>
</body></html>"""


@app.post("/voice")
async def voice(request: Request) -> Response:
    """Twilio voice webhook: hand the call to ConversationRelay."""
    # Twilio posts application/x-www-form-urlencoded. Parse it with the
    # stdlib so we don't need python-multipart just for the webhook.
    raw = (await request.body()).decode("utf-8", "replace")
    form = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
    if os.getenv("VALIDATE_TWILIO_SIGNATURE", "false").lower() == "true":
        signature = request.headers.get("x-twilio-signature", "")
        base = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
        url = f"{base}/voice" if base else str(request.url)
        if not validate_twilio_signature(
            os.getenv("TWILIO_AUTH_TOKEN", ""), url,
            {k: str(v) for k, v in form.items()}, signature,
        ):
            return Response("Invalid Twilio signature", status_code=403)
    twiml = conversation_relay_twiml(
        ws_url=_public_ws_url(request),
        language=os.getenv("CONVERSATION_LANGUAGE", "en-US"),
        voice=os.getenv("CONVERSATION_VOICE") or None,
        tts_provider=os.getenv("TTS_PROVIDER") or None,
        transcription_provider=os.getenv("TRANSCRIPTION_PROVIDER") or None,
    )
    return Response(content=twiml, media_type="application/xml")


class SimulateIn(BaseModel):
    message: str
    session_id: str | None = None
    language: str | None = None  # "english" | "pidgin"


@app.post("/simulate")
async def simulate(body: SimulateIn) -> JSONResponse:
    now = time.time()
    for sid in [s for s, (_, ts) in _sessions.items() if now - ts > _SESSION_TTL_S]:
        del _sessions[sid]
    session_id = body.session_id or uuid.uuid4().hex
    state, _ = _sessions.get(session_id, (brain.ConversationState(), now))
    if body.language in ("english", "pidgin"):
        state.language = body.language
    reply, verdict = brain.respond(state, body.message)
    if verdict is not None:  # only polish substantive verdict replies
        reply = await asyncio.to_thread(
            polish_reply, reply, body.message, state.language
        )
    _sessions[session_id] = (state, now)
    return JSONResponse({
        "session_id": session_id,
        "reply": reply,
        "state": state.to_dict(),
        "verdict": None if verdict is None else {
            "score": verdict.score,
            "level": verdict.level,
            "category": verdict.category,
            "red_flags": verdict.red_flags,
            "safe_steps": verdict.safe_steps,
            "matched_rules": verdict.matched_rules,
        },
    })


def _split_sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+", text.strip())
    return [p for p in parts if p] or [text]


@app.websocket("/ws")
async def conversation_relay_ws(websocket: WebSocket) -> None:
    """Twilio ConversationRelay protocol handler.

    Inbound JSON:  setup / prompt / interrupt / dtmf / error
    Outbound JSON: {"type": "text", "token": ..., "last": bool}
                   {"type": "end"} to hang up politely
    """
    await websocket.accept()
    state = brain.ConversationState()
    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            mtype = msg.get("type")

            if mtype == "setup":
                # Twilio already spoke the welcomeGreeting from the TwiML.
                params = msg.get("customParameters") or {}
                if params.get("language") in ("english", "pidgin"):
                    state.language = params["language"]
                continue

            if mtype == "interrupt":
                # Caller barged in; ConversationRelay stops TTS itself.
                # Nothing to send — just wait for the next prompt.
                continue

            if mtype == "dtmf":
                digit = str(msg.get("digit", ""))
                if digit == "1":
                    state.language = "pidgin"
                    reply = "No wahala, we go yarn for Pidgin. Yarn me the message wey you receive."
                elif digit == "2":
                    state.language = "english"
                    reply = "Alright, English it is. Tell me the message you received."
                else:
                    continue
                await websocket.send_json({"type": "text", "token": reply, "last": True})
                continue

            if mtype == "error":
                print(f"[conversation-relay] error: {msg.get('description')}")
                continue

            if mtype != "prompt":
                continue
            if msg.get("last") is False:
                continue  # partial transcript; wait for the final prompt
            user_text = (msg.get("voicePrompt") or "").strip()
            if not user_text:
                continue

            reply, verdict = brain.respond(state, user_text)
            if verdict is not None:
                reply = await asyncio.to_thread(
                    polish_reply, reply, user_text, state.language
                )
            # Stream sentence-by-sentence so TTS starts quickly and the
            # caller can interrupt between sentences.
            sentences = _split_sentences(reply)
            for i, sentence in enumerate(sentences):
                await websocket.send_json({
                    "type": "text",
                    "token": sentence + (" " if i < len(sentences) - 1 else ""),
                    "last": i == len(sentences) - 1,
                })
            if state.stage == "closing":
                await websocket.send_json({"type": "end"})
                break
    except WebSocketDisconnect:
        pass


class OutboundIn(BaseModel):
    to: str  # E.164, e.g. +2348012345678


@app.post("/outbound")
async def outbound(request: Request, body: OutboundIn) -> JSONResponse:
    """Trigger an outbound call to a judge's number (optional path).

    Guarded by OUTBOUND_ADMIN_TOKEN so the public deployment cannot be
    used to spam calls. Requires Twilio credentials + a Twilio number.
    """
    admin = os.getenv("OUTBOUND_ADMIN_TOKEN", "")
    if not admin or request.headers.get("x-admin-token") != admin:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    sid = os.getenv("TWILIO_ACCOUNT_SID", "")
    token = os.getenv("TWILIO_AUTH_TOKEN", "")
    from_number = os.getenv("TWILIO_PHONE_NUMBER", "")
    base = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
    if not (sid and token and from_number and base):
        return JSONResponse(
            {"error": "Twilio outbound not configured on this deployment"},
            status_code=503,
        )
    if not re.fullmatch(r"\+\d{7,15}", body.to):
        return JSONResponse({"error": "to must be E.164, e.g. +2348012345678"},
                            status_code=422)

    def _create_call() -> dict:
        import base64

        data = urllib.parse.urlencode({
            "To": body.to, "From": from_number, "Url": f"{base}/voice",
        }).encode()
        req = urllib.request.Request(
            f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Calls.json",
            data=data, method="POST",
            headers={
                "Authorization": "Basic " + base64.b64encode(
                    f"{sid}:{token}".encode()).decode(),
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())

    try:
        call = await asyncio.to_thread(_create_call)
    except Exception as exc:  # surface Twilio's error without leaking creds
        return JSONResponse({"error": f"Twilio call failed: {exc}"}, status_code=502)
    return JSONResponse({"call_sid": call.get("sid"), "status": call.get("status")})
