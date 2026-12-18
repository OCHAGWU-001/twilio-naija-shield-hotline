# Websocket host deploy (blocker)
Vercel: /health ok, POST /voice returns ConversationRelay TwiML wss://naija-shield-hotline.vercel.app/ws, but /ws 404 (serverless, no websockets) — live call fails after greeting.
Fix: deploy repo OCHAGWU-001/twilio-naija-shield-hotline to Render Free (no card, Docker, render.yaml present, ws supported, sleeps 15min/wakes ~1min) or Railway Free ($5/mo usage, no card).
Env: PUBLIC_BASE_URL=https://<host>, CONVERSATION_LANGUAGE=en-US, LLM_PROVIDER=none, VALIDATE_TWILIO_SIGNATURE=false, TWILIO_PHONE_NUMBER=+16862109362
Then repoint Twilio number voice webhook POST https://<host>/voice, test call, record <3min demo, submit Devpost before 25 Jan 2027 17:00 PT.
