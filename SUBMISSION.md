# Devpost submission pack — Naija Shield Hotline

Twilio Voice AI Hackathon · Track 1: Voice AI Agent
**Deadline: 25 Jan 2027, 17:00 PT** · Promo-code request deadline: **22 Jan 2027**
(verify both on the live Devpost page before relying on them)

Fill the `<…>` placeholders once accounts/hosting exist. Everything else
is copy-paste ready.

---

## Project name

Naija Shield Hotline

## Tagline (≤ ~140 chars)

Call, read the suspicious crypto/bank message out loud — in English or
Nigerian Pidgin — and hear the red flags and safe next steps. It never
asks for your PIN or OTP.

## Inspiration

Nigeria runs on mobile money, bank apps and crypto — and scammers know
it. "Your account will be blocked, send the OTP now." "Double your USDT,
pay the withdrawal fee first." As a cybersecurity student and crypto
creator in Nigeria, I see these messages daily, and I see people —
especially less technical family members — fall for them because the
warning signs are written in formal English and the pressure is
deliberate. Voice is the most accessible interface there is: no app, no
reading, no data plan. And Pidgin is how millions of Nigerians actually
talk. So I built a hotline you can simply call.

## What it does

Naija Shield Hotline is a Twilio ConversationRelay voice agent. You
call the number, describe or read out a suspicious crypto or bank
message — in English or Nigerian Pidgin — and it:

1. Scores the message 0–100 (LOW / MEDIUM / HIGH / CRITICAL) with an
   21-rule red-flag engine tuned to Nigerian scam patterns: OTP/PIN/seed-phrase requests, BVN/NIN harvesting, urgency and
   account-block threats, double-your-money promises,
   pay-a-fee-before-withdrawal, suspicious verify-links, bank/EFCC
   impersonation, airdrop/wallet-connect lures, secrecy demands,
   WhatsApp/Telegram moves, job/loan traps, safe-account transfers,
   AnyDesk/screen-share, fake credit alerts, parcel/customs fees,
   grant/palliative lures, family-emergency impersonation,
   crypto-recovery scams, gift-card payment, romance-investment and
   SIM/NIN-linking threats. Dangerous combinations (secret+pressure,
   lure+fee) score extra; genuine bank warnings ("never share your
   OTP") and legit OTP deliveries stay LOW — false positives destroy
   trust, so the corpus tests pin both directions.
2. Explains the top red flags in plain language, in the caller's
   language.
3. Asks the question that matters — "Did you already click, send money,
   or share a code?" — and gives tailored remediation for each answer
   (call the bank on the number on your card, request a reversal, move
   crypto to a fresh wallet, change passwords, enable 2FA, keep
   evidence, beware recovery-fee second scams).
4. Never asks for a PIN, OTP, password or seed phrase. If a caller
   volunteers one, it warns them, doesn't echo or store it.

Judges can call `+1 686-210-9362`, or trigger an outbound call, or use
the no-phone fallback: `POST /simulate` on `https://twilio-naija-shield-hotline-production.up.railway.app` / the CLI
simulator in the repo.

## How we built it

- **Twilio ConversationRelay** for real-time speech: `POST /voice`
  returns TwiML `<Connect><ConversationRelay url="wss://…/ws"
  welcomeGreeting=… interruptible dtmfDetection>`. The websocket handler
  speaks the ConversationRelay JSON protocol (`setup`/`prompt`/
  `interrupt`/`dtmf` in; streamed sentence `text` tokens out, so callers
  can barge in; DTMF 1 = Pidgin, 2 = English).
- **FastAPI** server with `/voice`, `/ws`, `/simulate`, `/outbound`
  (admin-guarded outbound-call trigger via the Twilio REST API) and
  `/health`.
- **Deterministic rule-engine brain** in pure stdlib Python — no SDKs,
  no keys needed — so the verdict is explainable, testable offline
  (27 unittest tests), and identical in the phone call, the HTTP
  simulator and the CLI demo.
- **Optional LLM polish** (OpenAI or Gemini over plain HTTPS, off by
  default): it may only rephrase the rule engine's verdict, its output
  is filtered (any request for a secret or any invented phone number is
  rejected), and every failure falls back to the deterministic reply.
- **Safety plumbing**: Twilio webhook signature validation (stdlib
  HMAC-SHA1), secret redaction before any LLM call, no invented phone
  numbers anywhere.

## Challenges we ran into

- Making safety structural, not a prompt suggestion: an LLM that
  "probably won't" ask for an OTP isn't good enough for a fraud hotline,
  hence the deterministic core + output filter + a unit test that scans
  every canned reply.
- Pidgin: no off-the-shelf locale, so language detection, red-flag
  explanations and remediation are hand-built for Nigerian Pidgin, with
  TTS/STT language configurable (`en-US` default, `en-NG` to test).
- Voice UX: replies must be short, list-free and interruptible — the
  brain caps itself at three red flags per turn and streams
  sentence-by-sentence.

## Accomplishments we're proud of

- A complete, callable ConversationRelay agent whose brain also runs
  offline in a terminal — judges can verify it with or without a phone.
- English ⇄ Pidgin switching mid-call, by voice or DTMF.
- The follow-up remediation flow: it doesn't just say "scam!", it helps
  you limit the damage if you already acted.

## What we learned

ConversationRelay's websocket protocol and barge-in handling; designing
for the least technical caller first; and that for trust-critical
agents, a boring deterministic core with an optional LLM gloss beats an
LLM with fingers crossed.

## What's next

- Hausa, Yoruba and Igbo language packs.
- WhatsApp/SMS front door sharing the same brain, for people who'd
  rather forward the message than read it out.
- A community-reported scam-pattern feed so new lures become new rules.
- Partnerships with banks/fintechs to put the number on card sleeves.

## Built with

twilio, conversationrelay, python, fastapi, uvicorn, websockets,
docker, openai (optional), gemini (optional)

## Try it out (Devpost links)

- Repo: `https://github.com/OCHAGWU-001/twilio-naija-shield-hotline` (MIT licensed)
- Live deployment: `https://twilio-naija-shield-hotline-production.up.railway.app` — `GET /health`, `POST /simulate`
- Call: `+1 686-210-9362` · Outbound trigger: `POST https://twilio-naija-shield-hotline-production.up.railway.app/outbound`
  with the judge admin token provided in the submission notes
- Video demo: `<YOUTUBE URL>` (< 3 minutes)

---

## Judge testing instructions

1. **Call** `+1 686-210-9362`. You'll hear the welcome greeting. Try:
   *"I got a message saying my account will be blocked within 24 hours
   and I should click a link and send the OTP."* Then answer the
   follow-up question (`none` / `I clicked` / `I sent money` /
   `I shared a code`).
2. Say **"pidgin"** (or press `1`) and try: *"Abeg, dem say make I
   invest USDT, e go double my money, but I must pay withdrawal fee
   first."*
3. **No phone?** `curl -X POST https://twilio-naija-shield-hotline-production.up.railway.app/simulate -H
   'content-type: application/json' -d '{"message":"Send your seed
   phrase to claim the airdrop"}'` — or clone the repo and run
   `python3 simulate.py --demo`.
4. Interrupt the agent mid-sentence — ConversationRelay barge-in is on.

## Demo video script (< 3:00)

| Time | Shot / line |
|---|---|
| 0:00–0:20 | Face cam: "I'm Isaac, a cybersecurity student and crypto creator in Nigeria. Every week somebody I know gets this message…" Show a fake OTP-phishing SMS on screen. |
| 0:20–0:35 | "So I built a hotline you can call before you fall for it. English — or Pidgin." Dial the Twilio number on speaker. |
| 0:35–1:20 | Live call, English: read the OTP message; agent gives CRITICAL verdict + red flags; answer "none"; agent: block and report. |
| 1:20–2:00 | Say "pidgin". Read the double-your-USDT + withdrawal-fee lure; agent replies in Pidgin; answer "I don send money"; agent gives reversal/evidence steps. |
| 2:00–2:35 | Screen: architecture (Twilio ConversationRelay → FastAPI websocket → rule-engine brain → optional LLM gloss). Flash `simulate.py --demo` and the 27 passing tests. "The verdict is deterministic and explainable — the LLM can only rephrase, and it can never ask for your PIN or OTP." |
| 2:35–2:55 | Close: "Naija Shield Hotline — stay sharp, stay safe. Repo and number are in the submission." |

Record the call audio cleanly (speakerphone in a quiet room or a
Twilio call recording you have rights to), keep captions on, and show
the phone number on screen at the end.

## Architecture (one paragraph for the form)

Twilio number → `POST /voice` (TwiML `<Connect><ConversationRelay>`) →
`wss://…/ws` websocket → FastAPI handler → stdlib rule-engine brain
(21 weighted red-flag rules, English/Pidgin, conversation state,
follow-up remediation) → streamed sentence tokens back to
ConversationRelay TTS. Optional OpenAI/Gemini rephrase layer with
output safety filter and deterministic fallback. Same brain exposed via
`POST /simulate` and a CLI simulator for no-phone judging.

---

## Pre-submission checklist (blockers — need Isaac)

- [x] Devpost account + join the Twilio Voice AI Hackathon
- [x] Twilio $25 promo redeemed 18 Dec 2026, account Active, auto-recharge off
- [x] Number +1 686-210-9362 bought $1.15/mo, webhook repoint to Railway /voice pending real-call test
- [x] Deployed on Railway (no card): https://twilio-naija-shield-hotline-production.up.railway.app
      `/health` verified ok, PUBLIC_BASE_URL set
- [ ] Repoint Twilio voice webhook to https://twilio-naija-shield-hotline-production.up.railway.app/voice
      and test a real call end-to-end (Pidgin TTS + DTMF)
- [x] Public GitHub repo https://github.com/OCHAGWU-001/twilio-naija-shield-hotline
- [ ] Optional: LLM API key (OpenAI/Gemini) if you want the polish layer
      on for judging — the agent is fully functional without one
- [ ] Record + upload the <3-minute YouTube demo (script above)
- [ ] Fill every `<…>` placeholder above; submit on Devpost before
      **25 Jan 2027, 17:00 PT**; keep the deployment + number live
      through judging
