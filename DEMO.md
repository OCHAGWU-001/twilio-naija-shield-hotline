# Demo video script — Naija Shield Hotline (< 3:00)

**Goal:** one English save, one Pidgin save, one "already sent money"
rescue, and the safety story — in under three minutes. Captions ON.
Show the number **+1 686-210-9362** on screen at start and end.

## Before recording

- [ ] Twilio webhook points to the Railway `/voice` (real call tested)
- [ ] Quiet room, phone on speaker close to mic, or screen-record the
      call + `simulate.py --demo` as B-roll fallback
- [ ] Fake scam SMS ready to show (write it yourself — no real victim data)
- [ ] Architecture image open: `docs/assets/architecture.svg`

## Shot list (exact lines)

| Time | Visual | Say / do |
|---|---|---|
| 0:00–0:15 | Face cam + fake SMS overlay | "I'm Isaac, cybersecurity student and crypto creator in Nigeria. Every week, somebody gets this message: *your account will be blocked, send the OTP now.* People lose real money to it." |
| 0:15–0:30 | Dial +1 686-210-9362 on speaker | "So I built Naija Shield Hotline. You call, read the message out loud — English or Pidgin — before you fall for it." |
| 0:30–1:10 | Live call, English | Read: *"Dear customer, your account will be blocked within 24 hours. Click this link and send the OTP code to verify your account now."* Agent: **CRITICAL, risk score 95/100**, red flags, safe step. Answer follow-up: **"none"**. Agent: block and report. |
| 1:10–1:25 | Same call | Say **"pidgin"** (or press 1). Agent switches: *"No wahala, we go yarn for Pidgin."* |
| 1:25–2:05 | Live call, Pidgin | Read: *"Abeg, one guy for Telegram say make I invest USDT, e go double my money with guaranteed profit, but I must pay withdrawal fee first."* Agent: **HIGH 65/100** in Pidgin. Answer: **"I don send money"**. Agent: call bank, reversal, screenshots, beware recovery-fee second scam. |
| 2:05–2:35 | Architecture image + terminal | "Twilio ConversationRelay streams speech to a FastAPI websocket. The brain is a deterministic 21-rule engine — explainable, offline-testable, 27 tests. An optional LLM may only rephrase; it can never change the verdict, and it can never ask for your PIN or OTP. Genuine bank warnings stay LOW — no false alarms." Flash `python3 -m unittest` (27 OK) and `simulate.py --demo`. |
| 2:35–2:55 | Face cam, number big on screen | "Naija Shield Hotline — call +1 686-210-9362, or try POST /simulate. Stay sharp, stay safe." |

## Judge-proof extras (if time / in description)

- Legit-message test: *"Never share your OTP, your bank will never ask"*
  → **LOW**. Shows precision, not just fear.
- Barge-in: interrupt the agent mid-sentence — ConversationRelay handles it.
- DTMF: press `1` Pidgin / `2` English without speaking.

## Fallback if the live call misbehaves on recording day

Record the same script against `python3 simulate.py --demo` and the
Railway `POST /simulate` endpoint, with the phone dial shown first.
Never fake a call — label simulator footage as simulator.
