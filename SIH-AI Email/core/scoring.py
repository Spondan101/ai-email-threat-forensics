BENIGN_INTENTS = {
    "legitimate communication",
    "legitimate_email",
    "legitimate_url",
    "marketing promotion or newsletter",
    "routine business communication",
    "legitimate business",
    "insufficient text (empty body/subject)",
}


def calculate_risk_detailed(spoof_flags: dict, intent_data: dict) -> dict:
    """Compute threat score (0-100), verdict, and per-signal breakdown."""
    f = lambda k: bool(spoof_flags.get(k, False))
    score = 0
    breakdown: dict[str, int] = {}

    # 1. Email authentication signals
    if f("spf_fail"):
        score += 30
        breakdown["spf_fail"] = 30
    if f("dkim_fail"):
        score += 25
        breakdown["dkim_fail"] = 25
    if f("dmarc_fail"):
        score += 30
        breakdown["dmarc_fail"] = 30

    auth_passed = not f("spf_fail") and not f("dkim_fail") and not f("dmarc_fail") and not f("missing_auth")
    if f("from_mismatch"):
        pts = 5 if auth_passed else 25
        score += pts
        breakdown["from_mismatch"] = pts
    if f("missing_auth"):
        score += 10
        breakdown["missing_auth"] = 10

    # 2. Impersonation, lure, URL, and attachment signals
    if f("lookalike_domain"):
        score += 30
        breakdown["lookalike_domain"] = 30
    if f("display_name_spoof"):
        score += 25
        breakdown["display_name_spoof"] = 25
    if f("free_reply_to"):
        score += 15
        breakdown["free_reply_to"] = 15
    if f("payment_pressure"):
        score += 25
        breakdown["payment_pressure"] = 25
    if f("suspicious_links"):
        score += 25
        breakdown["suspicious_links"] = 25
    if f("risky_attachments"):
        score += 25
        breakdown["risky_attachments"] = 25

    # 3. AI intent scoring (weighted high enough that strong malicious intent reaches SUSPICIOUS alone)
    top_intent = intent_data.get("top_intent", "")
    confidence = float(intent_data.get("confidence", 0.0) or 0.0)
    all_scores = intent_data.get("all_scores") or {}

    if top_intent not in BENIGN_INTENTS and confidence >= 0.45:
        ai_pts = int(round(confidence * 55))
        score += ai_pts
        breakdown["ai_intent"] = ai_pts
    else:
        # Even if split across multiple threat labels, sum total malicious probability
        malicious_mass = sum(
            float(prob) for lbl, prob in all_scores.items() if lbl not in BENIGN_INTENTS
        )
        if malicious_mass >= 0.60:
            ai_pts = int(round(malicious_mass * 35))
            score += ai_pts
            breakdown["ai_malicious_mass"] = ai_pts

    score = min(100, score)
    if score >= 70:
        verdict = "CRITICAL"
    elif score >= 40:
        verdict = "SUSPICIOUS"
    else:
        verdict = "BENIGN"

    return {
        "threat_score": score,
        "verdict": verdict,
        "breakdown": breakdown,
    }


def calculate_risk(spoof_flags: dict, intent_data: dict) -> tuple[int, str]:
    """Backwards-compatible wrapper returning (score, verdict)."""
    res = calculate_risk_detailed(spoof_flags, intent_data)
    return res["threat_score"], res["verdict"]
