"""Naija Shield Hotline — deterministic scam-check brain.

Stdlib only, so the core logic (and its tests) run offline with no
FastAPI, no Twilio account and no LLM key. The optional LLM layer in
``app/llm.py`` may only *rephrase* what this module decides; it never
changes the verdict.

Safety invariants enforced here:
  * The agent NEVER asks for a PIN, OTP, password, CVV, BVN/NIN,
    seed phrase or private key.
  * If a caller volunteers something that looks like a secret, we warn
    them, do not echo it back, and do not store it in state.
  * No invented phone numbers: callers are told to use the number on
    their bank card / inside their official banking app.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# --------------------------------------------------------------------------
# Language detection (English vs Nigerian Pidgin)
# --------------------------------------------------------------------------

_PIDGIN_MARKERS = {
    "abeg", "wetin", "wahala", "dey", "don", "no be", "na so", "sharp sharp",
    "how far", "i no", "dem", "wey", "comot", "sabi", "chop", "oga",
    "madam abeg", "e don", "make i", "make we", "for inside", "no wahala",
    "yawa", "japa", "kolo", "mumu", "wayo", "419", "baba", "chai",
    "e be like", "i dey", "you dey", "wetin be", "na im", "na him",
    "gbese", "palava", "tok", "yarn", "gist", "small small",
    "dem say", "i don", "don send", "don click", "no send", "make you",
    "wetin be that", "na scam", "be like scam", "my pikin", "send am",
    "pay am", "click am", "for telegram", "for whatsapp", "guy man",
    "no fall", "shine your eye", "use your head", "e go", "go block",
    "don spoil", "wahala dey", "how market", "nothing spoil",
}
_STRONG_PIDGIN = {"abeg", "wetin", "wahala", "how far", "no wahala",
                  "sharp sharp", "dem say", "na scam", "shine your eye"}

_MISSPELLINGS = {
    "acount": "account", "accunt": "account", "verfy": "verify",
    "verifiy": "verify", "recieve": "receive", "seperate": "separate",
    "withdrwal": "withdrawal", "withrawal": "withdrawal",
    "guaranted": "guaranteed", "guarantee profit": "guaranteed profit",
    "o t p": "otp", "p i n": "pin", "b v n": "bvn", "n i n": "nin",
    "seedphrase": "seed phrase", "privatekey": "private key",
}

def normalize(text: str) -> str:
    """Lowercase + fix common scam-message misspellings/spacing tricks."""
    low = text.lower()
    for wrong, right in _MISSPELLINGS.items():
        low = low.replace(wrong, right)
    return low



def detect_language(text: str) -> str:
    """Return 'pidgin' or 'english'."""
    low = f" {normalize(text)} "
    hits = sum(1 for m in _PIDGIN_MARKERS if m in low)
    hits += sum(1 for m in _STRONG_PIDGIN if m in low)  # strong = double
    # 'na' alone is weak (also a name fragment); require company.
    if re.search(r"\bna\b", low) and hits >= 1:
        hits += 1
    return "pidgin" if hits >= 2 else "english"


# --------------------------------------------------------------------------
# Red-flag rules
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    name: str
    weight: int
    patterns: tuple[str, ...]
    flag_en: str
    flag_pidgin: str
    category: str = "general"


RULES: tuple[Rule, ...] = (
    Rule("asks_secret", 45, (
        r"\b(otp|one[- ]time (code|password|pin)|verification code)\b.*\b(send|share|tell|give|enter|read|forward)\b",
        r"\b(send|share|tell|give|enter|read|forward)\b.*\b(otp|pin|password|cvv|seed phrase|private key)\b",
        r"\b(seed phrase|recovery phrase|private key|secret key)\b",
        r"\b(your|the) (pin|password|cvv)\b",
    ), "it asks for a secret code, PIN, password or seed phrase — no real bank or crypto company will ever ask for that",
       "e dey ask for secret code, PIN, password or seed phrase — no real bank or crypto company go ever ask you that one",
       "otp_phishing"),
    Rule("asks_bvn_nin", 35, (
        r"\b(bvn|nin)\b.*\b(send|share|enter|verify|update|link)\b",
        r"\b(send|share|enter)\b.*\b(bvn|nin)\b",
    ), "it asks for your BVN or NIN, which scammers use to open accounts in your name",
       "e dey ask for your BVN or NIN — na so scammers take open account for your name",
       "bank"),
    Rule("urgency_threat", 20, (
        r"\b(urgent|urgently|immediately|act now|right now|sharp sharp)\b",
        r"\b(account|wallet|card).{0,30}\b(blocked|suspended|frozen|deactivated|closed|restricted)\b",
        r"\bwithin (24|48|12|6|2) ?(hours|hrs)\b",
        r"\b(account|wallet|card).{0,25}\b(go|will|fit|wan) (block|suspend|freeze|close)\b",
        r"\b(last chance|final warning|expires? (today|soon|in))\b",
    ), "it is rushing and threatening you, so you act before you think",
       "e dey rush you and dey threaten you, so you go act before you think",
       "general"),
    Rule("too_good", 25, (
        r"\b(double|triple) your (money|investment|bitcoin|btc|usdt)\b",
        r"\bguaranteed (profit|return|income)\b",
        r"\b\d{2,4}% (profit|return|interest|roi)\b",
        r"\bfree (money|bitcoin|btc|usdt|airtime|cash)\b",
        r"\byou (have )?won\b.{0,40}\b(prize|lottery|promo|draw|million)\b",
        r"\b(invest|put) .{0,20}\b(get|receive|earn) .{0,20}\b(double|triple|times)\b",
    ), "it promises free or doubled money — real investments never guarantee profit",
       "e dey promise free money or double money — real investment no dey guarantee profit",
       "investment"),
    Rule("pay_fee_first", 30, (
        r"\b(pay|send|transfer) .{0,30}\b(fee|charge)\b.{0,40}\b(withdraw|release|unlock|claim|receive|activate)\b",
        r"\b(activation|unlock|withdrawal|processing|clearance|delivery) fee\b",
        r"\bpay .{0,20}before (you|we) (can )?(withdraw|release|send|claim)\b",
    ), "it wants you to pay a fee before you can withdraw or claim — that fee is the scam",
       "e wan make you pay fee before you fit withdraw or claim — na that fee be the scam",
       "investment"),
    Rule("suspicious_link", 20, (
        r"\b(bit\.ly|tinyurl|t\.co|cutt\.ly|rb\.gy|shorturl|is\.gd|ow\.ly)\b",
        r"https?://[^\s]*\.(xyz|top|click|live|online|site|fun|icu|buzz)\b",
        r"\b(click|tap|open) (this|the) link\b",
        r"\bverify (your )?(account|identity|wallet) (here|now|via|through)\b",
    ), "it pushes you to a link to 'verify' — fake pages steal whatever you type there",
       "e dey push you make you click link to 'verify' — fake page go steal anything wey you type there",
       "otp_phishing"),
    Rule("impersonation", 20, (
        r"\b(bank staff|customer care|customer service|account officer)\b",
        r"\b(efcc|police|cbn|central bank|ndlea|customs|immigration) (officer|official|agent)?\b",
        r"\b(this is|i am|na) .{0,25}\b(from|for) (your bank|gtb|gtbank|access bank|firstbank|uba|zenith|opay|palmpay|kuda|moniepoint)\b",
        r"\bofficial (whatsapp|telegram|account|admin)\b",
    ), "it claims to be a bank, the police or an official — real officials do not settle account problems on WhatsApp or Telegram",
       "e dey claim say na bank, police or official — real official no dey settle account matter for WhatsApp or Telegram",
       "impersonation"),
    Rule("crypto_lure", 20, (
        r"\b(airdrop|giveaway).{0,40}\b(claim|fee|connect|wallet)\b",
        r"\bconnect your wallet\b",
        r"\b(mining|miner).{0,30}\b(earn|profit|daily|free)\b",
        r"\b(send|deposit) .{0,20}\b(btc|bitcoin|usdt|eth|bnb|sol)\b.{0,40}\b(get|receive|double|back)\b",
    ), "it uses a crypto airdrop, giveaway or wallet-connect lure — connecting to a fake site can drain a wallet",
       "e dey use crypto airdrop, giveaway or wallet-connect take lure you — fake site fit drain your wallet",
       "crypto"),
    Rule("secrecy", 15, (
        r"\b(don'?t|do not|no) tell (anyone|anybody|your family|the bank)\b",
        r"\bkeep (this|it) (secret|between us|confidential)\b",
        r"\bno tell anybody\b",
    ), "it tells you to keep it secret, so nobody can warn you",
       "e dey tell you make you keep am secret, so nobody go fit warn you",
       "general"),
    Rule("move_off_platform", 15, (
        r"\b(continue|chat|talk|message) (on|for) (whatsapp|telegram)\b",
        r"\b(whatsapp|telegram) (me|us|this number|admin)\b",
    ), "it tries to move you to WhatsApp or Telegram, away from the real company's channels",
       "e dey try move you go WhatsApp or Telegram, comot from the real company channel",
       "impersonation"),
    Rule("job_loan_lure", 20, (
        r"\b(loan|job|work from home).{0,40}\b(no collateral|instant|guaranteed|registration fee|processing fee)\b",
        r"\b(earn|make) .{0,15}(₦|naira|ngn)? ?\d[\d,]* ?(naira|ngn)? ?(daily|per day|every day)\b.{0,40}\b(phone|task|like|share)\b",
        r"\b(registration|processing) fee\b.{0,40}\b(job|loan|earn|task|work)\b",
    ), "it dangles an easy loan or easy daily earnings, a classic advance-fee trap",
       "e dey dangle easy loan or easy daily money — na classic advance-fee trap be that",
       "job_loan"),
    Rule("safe_account_transfer", 35, (
        r"\b(move|transfer|send) .{0,30}\b(safe|secure|new) account\b",
        r"\bmove money go (safe|secure) account\b",
    ), "it tells you to move money to a 'safe account' — your bank will never do that; that account belongs to the scammer",
       "e dey tell you make you move money go 'safe account' — your bank no go ever do that; na scammer account be that",
       "impersonation"),
    Rule("screen_share_remote", 45, (
        r"\b(anydesk|teamviewer|screen ?share|share your screen|remote access)\b",
        r"\b(download|install) .{0,25}\b(app|apk)\b.{0,40}\b(verify|bank|support|agent)\b",
        r"\bdownload this (app|apk)\b",
    ), "it wants screen-sharing or a strange app on your phone — that hands them your banking app",
       "e wan screen-share or strange app for your phone — na so dem go take enter your banking app",
       "otp_phishing"),
    Rule("fake_alert_overpayment", 25, (
        r"\b(credit alert|fake alert).{0,40}\b(refund|return|send back|overpay)",
        r"\b(overpaid|overpayment|sent (you )?too much|mistake transfer)\b.{0,40}\b(refund|return|send back)\b",
        r"\b(pos|agent).{0,30}\b(reversal|failed|declined).{0,40}\b(send|transfer|pay) (again|another)\b",
    ), "it uses a fake credit alert or 'overpayment' story to make you refund money you never received",
       "e dey use fake credit alert or 'overpayment' story make you refund money wey you never receive",
       "bank"),
    Rule("parcel_customs_fee", 25, (
        r"\b(parcel|package|delivery|courier|customs).{0,50}\b(pay|fee|clearance|release|held|seized|stuck)\b",
        r"\b(customs|ndlea) don (seize|hold)\b",
    ), "it claims a parcel is held until you pay — couriers and customs do not collect release fees by transfer to a personal account",
       "e dey claim say parcel dey held till you pay — courier and customs no dey collect release fee to personal account",
       "impersonation"),
    Rule("grant_palliative", 25, (
        r"\b(federal government|fg|government|palliative|grant|empowerment).{0,50}\b(register|registration fee|pay|claim|disbursement)\b",
        r"\b(n-?power|tradermoni|marketmoni).{0,40}\b(pay|fee|register|claim)\b",
    ), "it dangles a government grant or palliative that needs a fee or registration payment — real grants do not charge you to receive them",
       "e dey dangle government grant or palliative wey need fee — real grant no dey charge you before you receive am",
       "job_loan"),
    Rule("family_emergency", 25, (
        r"\b(hi|hello) (mum|mom|mummy|dad|daddy|papa|mama)\b.{0,60}\b(new number|lost my phone|send|transfer|urgent)\b",
        r"\bna me,? your (pikin|son|daughter|brother|sister)\b.{0,50}\b(new number|send|transfer)\b",
        r"\b(this is|it'?s) (your )?(son|daughter|brother|sister)\b.{0,50}\b(new number|lost my phone|send money)\b",
    ), "it pretends to be family on a new number asking for urgent money — call the old number or ask a question only family can answer",
       "e dey pretend say na family for new number dey ask urgent money — call the old number or ask question wey only family fit answer",
       "impersonation"),
    Rule("recovery_scam", 25, (
        r"\b(recover|recovery|retrieve) .{0,30}\b(bitcoin|btc|usdt|crypto|money|funds|account)\b.{0,40}\b(fee|pay|%)\b",
        r"\bhack(er)? .{0,20}\b(recover|get back) .{0,20}\b(money|crypto|account)\b",
    ), "it promises to recover lost crypto or money for a fee — recovery agents who charge upfront are a second scam",
       "e dey promise say e go recover lost crypto or money for fee — recovery agent wey charge first na second scam",
       "crypto"),
    Rule("gift_card_payment", 25, (
        r"\b(pay|buy|send) .{0,30}\b(gift ?card|steam card|itunes card|apple card|razer gold)\b",
        r"\b(gift ?card|steam card).{0,30}\b(code|pin|photo|scratch)\b",
    ), "it wants payment by gift card — no real company, bank or official is paid that way; the codes are untraceable",
       "e wan payment by gift card — no real company, bank or official dey collect payment like that; the code no get trace",
       "general"),
    Rule("romance_investment", 20, (
        r"\b(my love|darling|sweetheart|dear friend)\b.{0,80}\b(invest|trading|platform|usdt|bitcoin|profit)\b",
        r"\b(online|met online|dating).{0,50}\b(invest|trading platform|mentor)\b",
    ), "a sweet online stranger steering you to an investment platform is the classic pig-butchering pattern",
       "sweet online stranger wey dey push you go investment platform — na classic pig-butchering pattern be that",
       "investment"),
    Rule("sim_swap_nin_link", 25, (
        r"\b(sim|line|number).{0,30}\b(blocked|deactivated|link your nin|upgrade)\b.{0,40}\b(click|send|pay|dial)\b",
        r"\blink your (nin|sim)\b.{0,30}\b(click|link|pay|fee)\b",
    ), "it threatens your SIM or NIN linking to push a link or payment — use your network's official channel or office",
       "e dey threaten your SIM or NIN linking make you click or pay — use your network official channel or office",
       "otp_phishing"),
)


_CATEGORY_STEPS = {
    "crypto": [
        "Do not connect your wallet to any site they sent.",
        "Move funds to a fresh wallet if you ever shared a seed phrase — the old one is no longer safe.",
        "Check the project only through its official website that you typed yourself.",
    ],
    "bank": [
        "Call your bank using the number on your card or inside your official banking app — never a number in the message.",
        "Ask the bank to check for strange transactions and to restrict the account if needed.",
    ],
    "otp_phishing": [
        "Do not click the link and do not reply — delete the message and block the sender.",
        "If you typed your password anywhere else, change it from the official app and call your bank using the number on your card.",
    ],
    "investment": [
        "Do not pay any 'unlock' or 'withdrawal' fee — real platforms deduct fees, they do not ask for a separate payment.",
        "Screenshot everything: names, numbers, wallet addresses and receipts.",
    ],
    "impersonation": [
        "Hang up and call the real organisation back on a number you found yourself.",
        "Real bank staff will never ask you to move money to a 'safe account'.",
    ],
    "job_loan": [
        "A real employer or lender does not collect a registration fee before paying you.",
        "Do not send your BVN, NIN or bank details to an unverified 'agent'.",
    ],
    "general": [
        "Do not click, do not reply, and do not send money while you are still unsure.",
        "Show the message to somebody you trust before you act.",
    ],
}

_CATEGORY_STEPS_PIDGIN = {
    "crypto": [
        "No connect your wallet to any site wey dem send you.",
        "If you don share seed phrase before, move your money go new wallet — the old one no safe again.",
        "Check the project only for the official website wey you type by yourself.",
    ],
    "bank": [
        "Call your bank with the number for your card or inside your official banking app — no be number for inside the message.",
        "Tell the bank make dem check strange transaction and restrict the account if e need.",
    ],
    "otp_phishing": [
        "No click the link, no reply — delete the message, block the sender.",
        "If you type your password for another place, change am from the official app and call your bank with the number for your card.",
    ],
    "investment": [
        "No pay any 'unlock' or 'withdrawal' fee — real platform dey comot fee by demself, dem no dey ask separate payment.",
        "Screenshot everything: name, number, wallet address and receipt.",
    ],
    "impersonation": [
        "Cut the call, then call the real organisation back with number wey you find by yourself.",
        "Real bank staff no go ever tell you make you move money go 'safe account'.",
    ],
    "job_loan": [
        "Real employer or lender no dey collect registration fee before dem pay you.",
        "No send your BVN, NIN or bank details give person wey you never verify.",
    ],
    "general": [
        "No click, no reply, no send money as you never sure.",
        "Show the message give person wey you trust before you act.",
    ],
}


@dataclass
class Verdict:
    score: int
    level: str  # LOW | MEDIUM | HIGH | CRITICAL
    category: str
    red_flags: list[str]
    safe_steps: list[str]
    matched_rules: list[str] = field(default_factory=list)


def analyze_message(text: str, language: str = "english") -> Verdict:
    """Score a suspicious message. Pure function, no I/O."""
    low = normalize(text)
    score = 0
    weighted_flags: list[tuple[int, str]] = []
    matched: list[str] = []
    category_scores: dict[str, int] = {}
    # A genuine bank warning ("never share your OTP, we will never ask")
    # is protection, not a request — do not flag it as asks_secret unless
    # it also directly asks the reader to send a code somewhere.
    legit_warning = bool(re.search(
        r"\b(never|do not|don'?t|no) (share|send|disclose|give)\b", low)
        and re.search(r"\b(otp|pin|password|cvv|seed phrase)\b", low)
        ) and not re.search(
        r"\b(send|share|forward|enter) (the|your) (otp|code|pin|password)"
        r" (to|for|now|here)\b", low)
    for rule in RULES:
        if rule.name == "asks_secret" and legit_warning:
            continue
        if any(re.search(p, low) for p in rule.patterns):
            score += rule.weight
            matched.append(rule.name)
            weighted_flags.append(
                (rule.weight, rule.flag_pidgin if language == "pidgin" else rule.flag_en))
            if rule.category != "general":
                category_scores[rule.category] = (
                    category_scores.get(rule.category, 0) + rule.weight
                )
    if re.search(r"\b(seed phrase|private key|wallet|airdrop|usdt|btc|bitcoin|eth|bnb|sol|crypto)\b", low):
        category_scores["crypto"] = category_scores.get("crypto", 0) + 46
    # Dangerous combinations score extra: secret+pressure, lure+fee.
    if "asks_secret" in matched and {"urgency_threat", "suspicious_link"} & set(matched):
        score += 10
    if "too_good" in matched and "pay_fee_first" in matched:
        score += 10
    if "impersonation" in matched and "safe_account_transfer" in matched:
        score += 10
    flags = [f for _, f in sorted(weighted_flags, key=lambda t: -t[0])]
    score = min(score, 100)
    if score >= 70:
        level = "CRITICAL"
    elif score >= 40:
        level = "HIGH"
    elif score >= 18:
        level = "MEDIUM"
    else:
        level = "LOW"
    category = max(category_scores, key=category_scores.get) if category_scores else "general"
    steps_table = _CATEGORY_STEPS_PIDGIN if language == "pidgin" else _CATEGORY_STEPS
    steps = list(steps_table.get(category, steps_table["general"]))
    return Verdict(score=score, level=level, category=category,
                   red_flags=flags, safe_steps=steps, matched_rules=matched)


# --------------------------------------------------------------------------
# Secret-volunteering guard
# --------------------------------------------------------------------------

_SECRET_PATTERNS = (
    re.compile(r"\bmy (otp|pin|password|cvv|seed phrase|private key) is\b", re.I),
    re.compile(r"\b\d{4,6}\b.{0,15}\bmy (otp|code|pin)\b", re.I),
    re.compile(r"^\s*(the )?(otp|code|pin) is \d{4,6}\b", re.I),
)


def looks_like_volunteered_secret(text: str) -> bool:
    return any(p.search(text) for p in _SECRET_PATTERNS)


def redact_secrets(text: str) -> str:
    """Strip digit runs before anything is logged or sent to an LLM."""
    return re.sub(r"\d{4,}", "[redacted]", text)


# --------------------------------------------------------------------------
# Conversation state machine
# --------------------------------------------------------------------------

@dataclass
class ConversationState:
    language: str = "english"
    stage: str = "intake"  # intake -> followup -> closing
    turns: int = 0
    last_level: str | None = None
    last_category: str | None = None
    acted: str | None = None  # clicked | sent_money | shared_code | none

    def to_dict(self) -> dict:
        return {
            "language": self.language, "stage": self.stage,
            "turns": self.turns, "last_level": self.last_level,
            "last_category": self.last_category, "acted": self.acted,
        }


WELCOME_EN = (
    "Welcome to Naija Shield Hotline. I check suspicious crypto and bank "
    "messages and explain the red flags. I will never ask for your PIN, "
    "OTP, password or seed phrase. Tell me the message you received, or "
    "say 'pidgin' if you want Nigerian Pidgin."
)
WELCOME_PIDGIN = (
    "Welcome to Naija Shield Hotline. I dey check suspicious crypto and "
    "bank message, explain the red flag dem. I no go ever ask for your "
    "PIN, OTP, password or seed phrase. Yarn me the message wey you "
    "receive, or say 'english' if you wan English."
)

_LEVEL_PHRASE = {
    "english": {
        "CRITICAL": "This one is very dangerous. Treat it as a scam.",
        "HIGH": "This looks like a scam. Do not act on it.",
        "MEDIUM": "This has warning signs. Be careful and verify first.",
        "LOW": "I do not see strong scam signs in that, but still verify before you act.",
    },
    "pidgin": {
        "CRITICAL": "This one dangerous well well. Treat am as scam.",
        "HIGH": "This one be like scam. No act on top am.",
        "MEDIUM": "Warning sign dey inside. Take am small small, verify first.",
        "LOW": "I no see strong scam sign for inside, but still verify before you act.",
    },
}


def _verdict_reply(verdict: Verdict, language: str) -> str:
    head = _LEVEL_PHRASE[language][verdict.level]
    head += (f" Risk score {verdict.score} out of 100."
             if language == "english"
             else f" Risk score na {verdict.score} over 100.")
    if verdict.red_flags:
        intro = "Red flags: " if language == "english" else "Red flag dem: "
        # Voice-friendly: at most three flags per turn.
        flags = "; ".join(verdict.red_flags[:3])
        body = f"{head} {intro}{flags}."
    else:
        body = head
    step_intro = "Safe step: " if language == "english" else "Wetin to do: "
    body += f" {step_intro}{verdict.safe_steps[0]}"
    if language == "english":
        body += (" Quick check: did you already click the link, send money, "
                 "or share any code? Say 'I clicked', 'I sent money', "
                 "'I shared a code', or 'none'.")
    else:
        body += (" Quick check: you don click the link, send money, or share "
                 "any code? Say 'I don click', 'I don send money', "
                 "'I don share code', or 'none'.")
    return body


def _followup_reply(state: ConversationState) -> str:
    lang = state.language
    acted = state.acted
    if lang == "pidgin":
        if acted == "shared_code":
            return ("Chai, act fast. Call your bank now now with the number for "
                    "your card, tell dem make dem block or restrict the account. "
                    "Change your password from the official app. If na crypto "
                    "seed phrase you share, move your money go new wallet sharp "
                    "sharp — the old wallet don spoil.")
        if acted == "sent_money":
            return ("Call your bank immediately with the number for your card, "
                    "report the transfer and ask for reversal or recall. "
                    "Screenshot the receipt, the number and the chat. You fit "
                    "also report give EFCC or police with the evidence. No pay "
                    "anybody wey promise say dem go recover am for fee — na "
                    "second scam be that.")
        if acted == "clicked":
            return ("No type anything for that page again. Close am, change your "
                    "banking and email password from the official app, and turn "
                    "on two-factor authentication. Watch your account for "
                    "strange debit, and call your bank if you see any.")
        return ("Good, you never fall. Block and report the number, no reply "
                "again, and warn your people make dem no fall for the same "
                "message. You fit yarn me another message, or say 'bye'.")
    if acted == "shared_code":
        return ("Act fast. Call your bank right now using the number on your "
                "card and ask them to block or restrict the account. Change "
                "your password in the official app. If you shared a crypto "
                "seed phrase, move your funds to a brand new wallet at once — "
                "the old wallet is compromised.")
    if acted == "sent_money":
        return ("Call your bank immediately using the number on your card, "
                "report the transfer and ask for a reversal or recall. "
                "Screenshot the receipt, the number and the chat. You can "
                "also report to the EFCC or the police with that evidence. "
                "Do not pay anyone who promises recovery for a fee — that is "
                "a second scam.")
    if acted == "clicked":
        return ("Do not type anything else on that page. Close it, change your "
                "banking and email passwords from the official app, and turn "
                "on two-factor authentication. Watch for strange debits and "
                "call your bank if you see any.")
    return ("Good, you did not fall for it. Block and report the number, do "
            "not reply again, and warn your people about the same message. "
            "You can tell me another message, or say 'bye'.")


_GREETING = re.compile(r"^\s*(hello|hi|hey|good (morning|afternoon|evening)|how far|wetin dey|yo)\b", re.I)
_BYE = re.compile(r"\b(bye|goodbye|thank(s| you)|tank you|na gode|ese|daalu)\b", re.I)
_HELP = re.compile(r"^\s*(help|menu|wetin you fit do|what can you do)\b", re.I)


def respond(state: ConversationState, user_text: str) -> tuple[str, Verdict | None]:
    """One conversational turn. Mutates ``state``; returns (reply, verdict?)."""
    text = (user_text or "").strip()
    state.turns += 1
    if not text:
        return (WELCOME_PIDGIN if state.language == "pidgin" else WELCOME_EN), None

    low = text.lower()

    # Explicit language switch always wins.
    if re.search(r"\b(pidgin|naija)\b", low) and len(text) < 40:
        state.language = "pidgin"
        return ("No wahala, we go yarn for Pidgin. Yarn me the suspicious "
                "message wey you receive — but keep your PIN, OTP and "
                "seed phrase to yourself o."), None
    if re.search(r"\benglish\b", low) and len(text) < 40:
        state.language = "english"
        return ("Alright, we will speak English. Tell me the suspicious "
                "message you received — and keep your PIN, OTP and "
                "seed phrase to yourself."), None

    # Adopt Pidgin when the caller is clearly speaking it.
    if detect_language(text) == "pidgin":
        state.language = "pidgin"

    # Safety guard before anything else.
    if looks_like_volunteered_secret(text):
        state.stage = "followup"
        state.acted = "shared_code"
        if state.language == "pidgin":
            return ("Stop o — no share that kind code with anybody, including "
                    "me. I no go store am. If na OTP or PIN be that and you "
                    "don give person before, call your bank now with the "
                    "number for your card make dem restrict the account."), None
        return ("Stop — never share that kind of code with anyone, including "
                "me. I will not store it. If that was an OTP or PIN and you "
                "have given it to someone, call your bank now using the "
                "number on your card and ask them to restrict the account."), None

    if _HELP.search(low):
        if state.language == "pidgin":
            return ("Yarn me any suspicious crypto or bank message, I go check "
                    "the red flag dem and tell you wetin to do. Say 'pidgin' "
                    "or 'english' to change language. I no go ever ask for "
                    "PIN, OTP, password or seed phrase."), None
        return ("Tell me any suspicious crypto or bank message and I will "
                "check the red flags and tell you what to do. Say 'pidgin' "
                "or 'english' to switch language. I will never ask for your "
                "PIN, OTP, password or seed phrase."), None

    if _BYE.search(low) and len(text) < 60 and (state.turns > 1 or "bye" in low):
        state.stage = "closing"
        if state.language == "pidgin":
            return ("You welcome. Remember: no bank or crypto company go ask "
                    "for PIN, OTP or seed phrase. Stay sharp, stay safe. Bye bye."), None
        return ("You are welcome. Remember: no bank or crypto company will "
                "ask for your PIN, OTP or seed phrase. Stay sharp, stay safe. "
                "Goodbye."), None

    # Follow-up answers after a verdict.
    if state.stage == "followup":
        if re.search(r"\b(shared|share|gave|give|sent).{0,15}\b(code|otp|pin|password|seed)\b|\bi don share\b", low):
            state.acted = "shared_code"
        elif re.search(r"\b(sent|send|transfer|paid|pay).{0,15}\b(money|naira|usdt|btc|₦|\d)\b|\bi don send\b", low):
            state.acted = "sent_money"
        elif re.search(r"\b(click|clicked|open|opened|tap|tapped|don click)\b", low):
            state.acted = "clicked"
        elif re.search(r"\b(none|no|nothing|i no|never|not yet|didn'?t|did not)\b", low):
            state.acted = "none"
        else:
            state.acted = None
        if state.acted is not None:
            state.stage = "intake"
            return _followup_reply(state), None
        # Otherwise treat it as a fresh message to check (fall through).

    if _GREETING.search(low) and len(text) < 40:
        return (WELCOME_PIDGIN if state.language == "pidgin" else WELCOME_EN), None

    # Default: analyse the message they described.
    verdict = analyze_message(text, state.language)
    state.last_level = verdict.level
    state.last_category = verdict.category
    state.stage = "followup"
    return _verdict_reply(verdict, state.language), verdict
