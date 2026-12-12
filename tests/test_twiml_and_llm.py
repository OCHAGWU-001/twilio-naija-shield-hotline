"""Offline tests for TwiML, Twilio signature validation, LLM fallback."""

import base64
import hashlib
import hmac
import os
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

from app import llm
from app.twiml import conversation_relay_twiml, validate_twilio_signature


class TestTwiml(unittest.TestCase):
    def test_conversation_relay_twiml_shape(self):
        xml = conversation_relay_twiml("wss://example.com/ws")
        root = ET.fromstring(xml)
        self.assertEqual(root.tag, "Response")
        relay = root.find("./Connect/ConversationRelay")
        self.assertIsNotNone(relay)
        self.assertEqual(relay.get("url"), "wss://example.com/ws")
        self.assertIn("never ask for your PIN", relay.get("welcomeGreeting"))
        self.assertEqual(relay.get("interruptible"), "true")

    def test_twiml_escapes_attributes(self):
        xml = conversation_relay_twiml(
            "wss://example.com/ws?a=1&b=2", welcome_greeting='Say "hi" & bye'
        )
        root = ET.fromstring(xml)  # must stay well-formed
        relay = root.find("./Connect/ConversationRelay")
        self.assertEqual(relay.get("welcomeGreeting"), 'Say "hi" & bye')


class TestSignature(unittest.TestCase):
    def test_valid_and_invalid_signature(self):
        token, url = "test-auth-token", "https://example.com/voice"
        params = {"CallSid": "CA123", "From": "+2348000000000"}
        payload = url + "".join(k + params[k] for k in sorted(params))
        sig = base64.b64encode(
            hmac.new(token.encode(), payload.encode(), hashlib.sha1).digest()
        ).decode()
        self.assertTrue(validate_twilio_signature(token, url, params, sig))
        self.assertFalse(validate_twilio_signature(token, url, params, "bogus"))
        self.assertFalse(validate_twilio_signature("", url, params, sig))


class TestLlmFallback(unittest.TestCase):
    def test_disabled_by_default_returns_draft(self):
        with mock.patch.dict(os.environ, {"LLM_PROVIDER": "none"}, clear=False):
            self.assertFalse(llm.llm_enabled())
            self.assertEqual(llm.polish_reply("draft", "hello", "english"), "draft")

    def test_provider_without_key_is_disabled(self):
        env = {"LLM_PROVIDER": "openai"}
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("OPENAI_API_KEY", None)
            self.assertFalse(llm.llm_enabled())


if __name__ == "__main__":
    unittest.main()
