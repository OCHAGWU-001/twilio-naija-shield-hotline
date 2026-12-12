"""Offline tests for the scam-check brain (stdlib unittest, no FastAPI)."""

import unittest

from app import brain


class TestAnalyze(unittest.TestCase):
    def test_otp_phishing_is_critical(self):
        v = brain.analyze_message(
            "Dear customer, your account will be blocked within 24 hours. "
            "Click this link and send the OTP code to verify your account now."
        )
        self.assertIn(v.level, ("HIGH", "CRITICAL"))
        self.assertIn("asks_secret", v.matched_rules)
        self.assertTrue(v.red_flags)
        self.assertTrue(v.safe_steps)

    def test_seed_phrase_request_flagged(self):
        v = brain.analyze_message(
            "Connect your wallet to claim free airdrop, send your seed phrase."
        )
        self.assertIn("asks_secret", v.matched_rules)
        self.assertEqual(v.category, "crypto")

    def test_double_money_fee_scam(self):
        v = brain.analyze_message(
            "Invest USDT and double your money, guaranteed profit. "
            "Pay the withdrawal fee first to claim."
        )
        self.assertIn("too_good", v.matched_rules)
        self.assertIn("pay_fee_first", v.matched_rules)
        self.assertGreaterEqual(v.score, 40)

    def test_benign_message_low(self):
        v = brain.analyze_message(
            "Your salary has been credited. Thank you for banking with us."
        )
        self.assertEqual(v.level, "LOW")
        self.assertEqual(v.matched_rules, [])

    def test_bvn_request_flagged(self):
        v = brain.analyze_message("Send your BVN to update your account.")
        self.assertIn("asks_bvn_nin", v.matched_rules)

    def test_score_capped_at_100(self):
        v = brain.analyze_message(
            "URGENT bank staff: send OTP pin password seed phrase BVN now, "
            "account blocked within 24 hours, click this link bit.ly/x, "
            "double your money guaranteed profit, pay withdrawal fee, "
            "don't tell anyone, continue on WhatsApp"
        )
        self.assertLessEqual(v.score, 100)
        self.assertEqual(v.level, "CRITICAL")


class TestLanguage(unittest.TestCase):
    def test_pidgin_detected(self):
        self.assertEqual(
            brain.detect_language("Abeg wetin be this wahala, dem dey rush me"),
            "pidgin",
        )

    def test_english_detected(self):
        self.assertEqual(
            brain.detect_language("Please check this message from my bank"),
            "english",
        )

    def test_pidgin_verdict_reply(self):
        state = brain.ConversationState()
        reply, verdict = brain.respond(
            state,
            "Abeg, dem say make I send OTP sharp sharp, my account go block. Wetin be that?",
        )
        self.assertEqual(state.language, "pidgin")
        self.assertIsNotNone(verdict)
        self.assertIn("Red flag", reply)


class TestConversation(unittest.TestCase):
    def test_language_switch(self):
        state = brain.ConversationState()
        reply, _ = brain.respond(state, "pidgin")
        self.assertEqual(state.language, "pidgin")
        self.assertIn("Pidgin", reply)
        reply, _ = brain.respond(state, "english")
        self.assertEqual(state.language, "english")

    def test_followup_none(self):
        state = brain.ConversationState()
        brain.respond(state, "Send the OTP now or your account will be blocked")
        reply, _ = brain.respond(state, "none")
        self.assertIn("Block and report", reply)
        self.assertEqual(state.stage, "intake")

    def test_followup_sent_money(self):
        state = brain.ConversationState()
        brain.respond(state, "Double your money, pay the withdrawal fee first")
        reply, _ = brain.respond(state, "I sent money")
        self.assertIn("reversal", reply)

    def test_followup_shared_code(self):
        state = brain.ConversationState()
        brain.respond(state, "Send your seed phrase to claim the airdrop")
        reply, _ = brain.respond(state, "I shared a code")
        self.assertIn("new wallet", reply)

    def test_volunteered_secret_not_echoed(self):
        state = brain.ConversationState()
        reply, _ = brain.respond(state, "my otp is 482913")
        self.assertNotIn("482913", reply)
        self.assertIn("never share", reply.lower())

    def test_agent_never_asks_for_secret(self):
        # Every canned reply must avoid asking the caller for a secret.
        import re

        state = brain.ConversationState()
        turns = ["hello", "help", "pidgin", "english",
                 "send OTP now account blocked", "none", "thank you bye"]
        for turn in turns:
            reply, _ = brain.respond(state, turn)
            self.assertIsNone(
                re.search(
                    r"\b(send|share|tell me|give me|enter)\b.{0,25}"
                    r"\b(your )?(pin|otp|password|cvv|seed phrase)\b",
                    reply, re.I,
                ),
                f"reply appears to ask for a secret: {reply}",
            )

    def test_redact_secrets(self):
        self.assertEqual(brain.redact_secrets("code 482913 ok"), "code [redacted] ok")


if __name__ == "__main__":
    unittest.main()
