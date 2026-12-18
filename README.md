# 🛡️ Naija Shield Hotline

**An English / Nigerian Pidgin voice agent that checks suspicious crypto
and bank messages — before you fall for them.**

Built by **Isaac Ochagwu Ijachi** (Computer & Communications Engineering,
ATBU; cybersecurity + crypto creator, Nigeria) for the **Twilio Voice AI
Hackathon — Track 1: Voice AI Agent**.

> "Dear customer, your account will be blocked within 24 hours. Click
> this link and send the OTP now."
>
> Most Nigerians have received that message. Many have lost money to it.
> Naija Shield Hotline lets anyone **call a number, read the message out
> loud — in English or Pidgin — and hear, in plain language, whether it
> smells like a scam, exactly which red flags give it away, and what to
> do next.** It never asks for a PIN, OTP, password or seed phrase.

## Try it in 10 seconds (no Twilio, no keys, no server)

```bash
python3 simulate.py --demo
python3 simulate.py --message "Double your USDT, guaranteed profit, pay withdrawal fee first"
python3 simulate.py            # interactive; say "pidgin" to switch language
```

## Live demo

- **Call:** +1 686-210-9362 (Twilio Voice AI Hackathon number)
- **Live deployment:** https://twilio-naija-shield-hotline-production.up.railway.app — `GET /health`, `POST /simulate`
- **Demo script:** [DEMO.md](DEMO.md) (< 3 minutes, exact lines)

![Architecture](docs/assets/architecture.svg)

![Simulator demo](docs/assets/demo.svg)

## How it works

```
Caller ──► Twilio number ──► POST /voice ──► TwiML <Connect><ConversationRelay>
                                                      │  wss://…/ws
              speech-to-text (Twilio) ◄───────────────┤
              text-to-speech  (Twilio) ◄── text tokens┤
                                                      ▼
                                        FastAPI websocket handler
                                                      │
                              ┌───────────────────────┴───────────────────────┐
                              │  brain.py — deterministic rule engine        │
                              │  21 red-flag rules · risk score 0–100 ·      │
                              │  English/Pidgin · follow-up remediation      │
                              └───────────────────────┬───────────────────────┘
                                                      │ optional, off by default
                                        llm.py — OpenAI/Gemini rephrase only;
                                        verdict never changes; unsafe output
                                        is rejected; any failure falls back
```

```mermaid
flowchart LR
  Caller -->|calls| Twilio[Twilio number +1 686-210-9362]
  Twilio -->|POST /voice TwiML| Relay[ConversationRelay]
  Relay <-->|wss /ws JSON| FastAPI
  FastAPI --> Brain[brain.py: 21 rules, EN/Pidgin]
  Brain -.->|rephrase only| LLM[optional LLM + safety filter]
```

- **`POST /voice`** returns TwiML handing the call to Twilio
  **ConversationRelay** (`welcomeGreeting`, interruptible, DTMF on:
  press `1` for Pidgin, `2` for English).
- **`WS /ws`** speaks the ConversationRelay JSON protocol:
  `setup` / `prompt` / `interrupt` / `dtmf` in, streamed
  `{"type":"text","token":…,"last":…}` sentence tokens out, `{"type":"end"}`
  to hang up politely after goodbye.
- **`app/brain.py`** is pure stdlib Python: an 21-rule weighted
  red-flag engine (asks-for-secret, BVN/NIN harvesting, urgency/threats,
  too-good-to-be-true, pay-a-fee-first, suspicious links, impersonation,
  crypto airdrop/wallet-connect lures, secrecy, off-platform moves,
  job/loan lures, safe-account transfers, AnyDesk/screen-share,
  fake credit alerts, parcel/customs fees, grant/palliative lures,
  family-emergency impersonation, crypto-recovery scams, gift-card
  payment, romance-investment and SIM/NIN-linking threats), a 0–100
  risk score (spoken aloud, with combination bonuses for
  secret+pressure and lure+fee patterns), category-specific safe steps, and
  a follow-up flow — *"Did you already click, send money, or share a
  code?"* — with tailored remediation for each answer.
- **`POST /simulate`** runs the same brain over HTTP JSON, so judges (and
  anyone without a phone) can test it without Twilio.
- **`POST /outbound`** (admin-token guarded) can trigger an outbound call
  to a judge's number via the Twilio REST API.
- **`GET /health`** reports what's configured — never secret values.

## Safety by design

- The agent **never asks** for a PIN, OTP, password, CVV, BVN/NIN, seed
  phrase or private key — enforced in the rule engine, the LLM system
  prompt, an LLM output filter, and a unit test.
- If a caller volunteers a secret anyway, the agent warns them, does not
  echo it, does not store it, and redacts digit runs before anything
  could reach an LLM.
- **No invented phone numbers.** Callers are told to use the number on
  their bank card / inside their official banking app.
- The LLM (optional) may only *rephrase* a verdict the rule engine
  already made. No key, timeout, or unsafe output ⇒ the deterministic
  reply is used unchanged. The hotline works with zero API keys.
- Optional Twilio webhook signature validation
  (`VALIDATE_TWILIO_SIGNATURE=true`), implemented with stdlib HMAC-SHA1.

## Run the server

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
# or: docker build -t naija-shield . && docker run -p 8000:8000 naija-shield
curl localhost:8000/health
curl -X POST localhost:8000/simulate -H 'content-type: application/json' \
  -d '{"message":"Send the OTP now or your account will be blocked"}'
```

## Connect a real phone number (Twilio)

1. Create/upgrade a Twilio account — note ConversationRelay is **not
   available on trial accounts**; hackathon participants should request
   the promo credit first (see `SUBMISSION.md` for deadlines).
2. Deploy this app somewhere public with HTTPS/WSS (any container host),
   or expose it locally with ngrok: `ngrok http 8000`.
3. Set `PUBLIC_BASE_URL=https://your-deployment.example.com` (see
   `.env.example` for all variables).
4. Buy/choose a Twilio voice number and set its **voice webhook** to
   `POST https://your-deployment.example.com/voice`.
5. Call the number. Say *"pidgin"* anytime, or press `1`.

## Tests

```bash
python3 -m unittest discover -s tests -v   # 27 tests, fully offline
```

Core brain/TwiML/signature/LLM-fallback tests need **no FastAPI install**
— the brain is deliberately stdlib-only.

## Project layout

```
app/brain.py     rule engine + conversation state machine (stdlib only)
app/twiml.py     ConversationRelay TwiML + Twilio signature validation
app/llm.py       optional OpenAI/Gemini rephrase layer (urllib, no SDK)
app/main.py      FastAPI: /voice /ws /simulate /outbound /health /
simulate.py      CLI demo — no Twilio, no server, no keys
tests/           offline unittest suite
SUBMISSION.md    Devpost copy, judge instructions, <3-min demo script
```

## Limitations / honest notes

- Pidgin is handled in text/reasoning; Twilio TTS/STT language defaults
  to `en-US` (configurable via `CONVERSATION_LANGUAGE`) — test `en-NG`
  availability on your account before switching.
- The rule engine is tuned for Nigerian crypto/bank scam patterns; it
  is an educational shield, not a bank, the police, or a guarantee.
- `/simulate` sessions are in-memory (30-min TTL) — fine for a demo,
  swap for Redis in production.

## Licence

MIT — see [LICENSE](LICENSE).

## Portfolio / status (Dec 2026)
Twilio Voice AI Hackathon entry. Live USA number +1 686-210-9362; websocket host live on Railway (https://twilio-naija-shield-hotline-production.up.railway.app, /health verified); demo video in progress (see SUBMISSION.md / DEMO.md). Skills: FastAPI, Twilio ConversationRelay, rule-based NLP/scam detection, English/Pidgin UX, safety-by-design.
