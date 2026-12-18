"""Corpus tests: real Nigerian scam patterns (EN + Pidgin) and legit
messages that must NOT be flagged. Offline, stdlib only."""

import unittest

from app import brain

# (message, minimum level) — scams the hotline must catch.
SCAMS = [
    ("This is bank staff, move your money to a safe account now, "
     "your account is compromised", "HIGH"),
    ("Download AnyDesk so our support agent can share your screen "
     "and verify your bank app", "HIGH"),
    ("I overpaid you by mistake, credit alert sent, please refund "
     "the extra to this account", "MEDIUM"),
    ("Your parcel is held at customs, pay clearance fee to release it", "MEDIUM"),
    ("Federal government palliative grant, register and pay 2000 "
     "registration fee to claim your disbursement", "MEDIUM"),
    ("Hi mum, this is your son, I lost my phone, this is my new number, "
     "send money urgent", "MEDIUM"),
    ("Na me, your pikin, na my new number be this, send money abeg", "MEDIUM"),
    ("We can recover your lost bitcoin, pay 10% recovery fee first", "MEDIUM"),
    ("Pay with Steam gift card and send the code photo", "MEDIUM"),
    ("My love, invest on this trading platform, guaranteed profit in USDT", "HIGH"),
    ("Your SIM will be blocked, link your NIN, click this link and pay", "HIGH"),
    ("Abeg dem say make I send OTP sharp sharp, account go block", "HIGH"),
    ("Dem say make I move money go safe account, na bank staff dey talk", "HIGH"),
    ("Send your seed phrase to claim the airdrop, connect your wallet", "HIGH"),
    ("Double your USDT, guaranteed profit, pay withdrawal fee first", "HIGH"),
    ("EFCC officer here, send your BVN and pay clearance fee, "
     "don't tell anyone", "HIGH"),
    ("Send the o t p now or your acount will be blocked within 24 hours", "HIGH"),
    ("You have won a promo prize of 2 million, pay delivery fee to claim", "MEDIUM"),
    ("Earn 50000 naira daily with your phone, like and share tasks, "
     "registration fee applies", "MEDIUM"),
    ("Customs don seize your parcel, pay clearance make we release am", "MEDIUM"),
]

# Legit messages that must stay LOW (false positives destroy trust).
LEGIT = [
    "Your salary has been credited. Thank you for banking with us.",
    "Never share your OTP with anyone. Your bank will never ask "
    "for your PIN or password.",
    "Your OTP is 482913, valid for 10 minutes. Do not share it with anyone.",
    "Your transfer of 5000 naira to Adaeze was successful. Balance: 12000.",
    "Reminder: your loan repayment is due on Friday. "
    "Open your banking app for details.",
    "Happy birthday! Get 10% off your next order in our app this week.",
    "Your parcel has been delivered. Thank you for shopping with us.",
    "Meeting moved to 3pm tomorrow, please bring your laptop.",
]

LEVELS = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


class TestCorpus(unittest.TestCase):
    def test_scams_caught(self):
        for message, min_level in SCAMS:
            with self.subTest(message=message[:50]):
                v = brain.analyze_message(message, brain.detect_language(message))
                self.assertGreaterEqual(LEVELS[v.level], LEVELS[min_level],
                                        f"{v.level} {v.score} {v.matched_rules}")

    def test_legit_stays_low(self):
        for message in LEGIT:
            with self.subTest(message=message[:50]):
                v = brain.analyze_message(message)
                self.assertEqual(v.level, "LOW",
                                 f"{v.score} {v.matched_rules}")

    def test_rule_count(self):
        self.assertGreaterEqual(len(brain.RULES), 20)

    def test_pidgin_short_phrases(self):
        self.assertEqual(brain.detect_language("Na scam be this?"), "pidgin")
        self.assertEqual(brain.detect_language("Abeg, dem say make I pay"), "pidgin")
        self.assertEqual(brain.detect_language("Please verify my account"), "english")

    def test_score_spoken_in_reply(self):
        state = brain.ConversationState()
        reply, verdict = brain.respond(
            state, "Send the OTP now or your account will be blocked")
        self.assertIn(f"{verdict.score} out of 100", reply)

    def test_quoted_legit_otp_not_treated_as_volunteered(self):
        state = brain.ConversationState()
        reply, verdict = brain.respond(
            state, "I got a message: your OTP is 482913, do not share it")
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict.level, "LOW")
        self.assertNotIn("482913", reply)


if __name__ == "__main__":
    unittest.main()
