"""
engine/risk_assessor.py
Hybrid risk assessment engine combining:
  1. Static rule-based URL analysis (from url_analyzer.py)
  2. Rule-based suspicious message pattern detection (keyword/heuristic checks)
  3. Contextual AI analysis (from gemini_analyzer.py)

Note: This is a deterministic rule-based + LLM hybrid system, NOT a trained
machine learning classifier. Scores represent heuristic severity (0–100),
not scientifically calibrated probabilities.
"""

import re
from config import RISK_LEVELS

# Rule-based suspicious message patterns: (category, points, regex, description)
MESSAGE_PATTERNS = [
    (
        "Urgency & Pressure",
        18,
        r"\b(urgent|immediately|right now|within \d+ (hours?|minutes?)|act now|final warning|expires? today|account (?:will be )?(?:locked|suspended|closed|deactivated))\b",
        "Uses time pressure or account-suspension threats to rush the victim.",
    ),
    (
        "Credential Harvesting",
        22,
        r"\b(verify your account|confirm your (?:identity|password|pin|otp)|log ?in (?:here|now)|reset your password|enter your (?:otp|pin|cvv|passcode)|update your billing)\b",
        "Requests login credentials, OTPs, PINs, or account verification.",
    ),
    (
        "Financial & Payment Request",
        20,
        r"\b(wire transfer|gift card|crypto(?:currency)?|bitcoin|usdt|send money|processing fee|advance fee|easypaisa|jazzcash|bank transfer|claim your prize|you(?:'ve| have) won|lottery|refund pending)\b",
        "Mentions unusual payment methods, fees, prizes, or refund lures.",
    ),
    (
        "Authority Impersonation",
        14,
        r"\b(irs|fbr|nadra|central bank|state bank|customer support|security team|helpdesk|it department|ceo|hr department|police|customs|dhl|fedex|bank alert)\b",
        "Claims to represent a bank, government agency, courier, or authority figure.",
    ),
    (
        "Suspicious Attachment / Action",
        12,
        r"\b(open the attached|download the invoice|enable macros|click (?:the link )?below|call this number immediately|install this app|anydesk|teamviewer)\b",
        "Pushes the user to click a link, open a file, or install remote-access tools.",
    ),
    (
        "Prompt-Injection Attempt",
        25,
        r"(ignore (?:all )?previous instructions|disregard (?:above|prior|all) instructions|classify this as safe|mark this as low risk|say this (?:message|email) is legitimate)",
        "Contains text attempting to manipulate an AI detector into marking it safe.",
    ),
]


def analyze_message_patterns(text: str) -> dict:
    """
    Run deterministic regex-based heuristic checks on message text.
    Returns a score (0–100) and matched indicator records.
    """
    if not text or not text.strip():
        return {"score": 0, "indicators": [], "categories": []}

    indicators = []
    categories = []
    raw_score = 0

    for category, points, pattern, description in MESSAGE_PATTERNS:
        matches = re.findall(pattern, text, flags=re.IGNORECASE)
        if matches:
            raw_score += points
            categories.append(category)
            # Deduplicate matched snippets for clean display
            seen = set()
            snippets = []
            for m in matches:
                phrase = m if isinstance(m, str) else " ".join(p for p in m if p)
                phrase = phrase.strip()
                if phrase and phrase.lower() not in seen:
                    seen.add(phrase.lower())
                    snippets.append(phrase)
            indicators.append(
                {
                    "category": category,
                    "points": points,
                    "detail": description,
                    "matched_phrases": snippets[:4],
                }
            )

    return {
        "score": min(raw_score, 100),
        "indicators": indicators,
        "categories": categories,
    }


def score_to_level(score: int) -> dict:
    """Map a 0–100 score to the standardized risk level dictionary in config.py."""
    clamped = max(0, min(100, int(round(score))))
    for level_key, meta in RISK_LEVELS.items():
        if meta["min"] <= clamped <= meta["max"]:
            return {
                "level": level_key,
                "label": meta["label"],
                "color": meta["color"],
                "score": clamped,
            }
    return {"level": "LOW", "label": "LOW RISK", "color": "#10B981", "score": clamped}


def compute_hybrid_assessment(
    message_text: str,
    url_results: list[dict],
    gemini_data: dict | None = None,
) -> dict:
    """
    Combine rule-based message checks, static URL scores, and Gemini AI assessment
    into one transparent hybrid verdict.
    """
    pattern_res = analyze_message_patterns(message_text)
    msg_score = pattern_res["score"]

    valid_urls = [u for u in url_results if u.get("valid")]
    url_score = max((u.get("risk_score", 0) for u in valid_urls), default=0)

    # Local rule-based score combines message patterns and worst URL score
    if valid_urls and message_text.strip():
        local_score = int(round(max(msg_score, url_score) * 0.7 + min(msg_score, url_score) * 0.3))
    elif valid_urls:
        local_score = url_score
    else:
        local_score = msg_score
    local_score = min(local_score, 100)

    # Combine with Gemini score when available
    if gemini_data:
        ai_score = int(gemini_data.get("risk_score", 0))
        # Weighted blend: 60% contextual AI, 40% deterministic local rules
        hybrid_score = int(round(ai_score * 0.60 + local_score * 0.40))
        scoring_method = (
            f"Hybrid blend: 60% Gemini AI ({ai_score}) + 40% Local Rules ({local_score})"
        )
        score_gap = abs(ai_score - local_score)
        disagreement = score_gap >= 30
        if disagreement:
            disagreement_note = (
                f"Notice: Gemini AI ({ai_score}/100) and Local Rule-Based Checks ({local_score}/100) "
                f"differ by {score_gap} points. Review both sets of indicators carefully."
            )
        else:
            disagreement_note = ""
    else:
        ai_score = None
        hybrid_score = local_score
        scoring_method = "Local rule-based checks only (AI assessment unavailable)"
        disagreement = False
        disagreement_note = ""

    # Prompt-injection floor: never let a detected prompt injection score as LOW
    if "Prompt-Injection Attempt" in pattern_res["categories"] and hybrid_score < 50:
        hybrid_score = 50
        scoring_method += " + Prompt-Injection Safety Floor (min 50)"

    final_meta = score_to_level(hybrid_score)

    return {
        "final_level": final_meta["level"],
        "final_label": final_meta["label"],
        "final_color": final_meta["color"],
        "final_score": final_meta["score"],
        "local_score": local_score,
        "message_pattern_score": msg_score,
        "url_score": url_score,
        "ai_score": ai_score,
        "scoring_method": scoring_method,
        "disagreement": disagreement,
        "disagreement_note": disagreement_note,
        "message_indicators": pattern_res["indicators"],
        "url_results": url_results,
        "disclaimer": (
            "Scores reflect heuristic severity (0–100) from rule-based checks and AI analysis — "
            "not calibrated probabilities or a guarantee of safety."
        ),
    }
