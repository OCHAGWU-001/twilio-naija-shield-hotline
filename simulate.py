#!/usr/bin/env python3
"""CLI simulator — demo Naija Shield Hotline with no Twilio, no server.

  python simulate.py --demo                 scripted scam scenarios
  python simulate.py --message "send OTP"   one-shot check
  python simulate.py                        interactive chat (type 'bye')
"""

from __future__ import annotations

import argparse
import sys

from app import brain

DEMO_TURNS = [
    "Hello",
    "I got a message: Dear customer, your account will be blocked within "
    "24 hours. Click this link and send the OTP code to verify your account now.",
    "none",
    "pidgin",
    "Abeg, one guy for Telegram say make I invest USDT, e go double my "
    "money with guaranteed profit, but I must pay withdrawal fee first. "
    "Wetin be that one?",
    "I don send money",
    "Another one: connect your wallet to claim free airdrop, send your seed phrase.",
    "none",
    "thank you, bye",
]


def run_turn(state: brain.ConversationState, text: str) -> str:
    reply, verdict = brain.respond(state, text)
    tag = f"  [{verdict.level} {verdict.score}/100 · {verdict.category}]" if verdict else ""
    print(f"\nCaller: {text}\nShield:{tag} {reply}")
    return reply


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="run scripted scenarios")
    parser.add_argument("--message", help="check a single message and exit")
    parser.add_argument("--pidgin", action="store_true", help="start in Pidgin")
    args = parser.parse_args()

    state = brain.ConversationState(language="pidgin" if args.pidgin else "english")
    print("🛡️  Naija Shield Hotline — simulator (no Twilio needed)")
    print(brain.WELCOME_PIDGIN if state.language == "pidgin" else brain.WELCOME_EN)

    if args.message:
        run_turn(state, args.message)
        return 0
    if args.demo:
        for turn in DEMO_TURNS:
            run_turn(state, turn)
        return 0
    print("\nType a suspicious message ('pidgin'/'english' to switch, 'bye' to quit).")
    while True:
        try:
            text = input("\nCaller: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not text:
            continue
        reply, verdict = brain.respond(state, text)
        tag = f"  [{verdict.level} {verdict.score}/100 · {verdict.category}]" if verdict else ""
        print(f"Shield:{tag} {reply}")
        if state.stage == "closing":
            return 0


if __name__ == "__main__":
    sys.exit(main())
