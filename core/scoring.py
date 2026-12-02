def calculate_risk(spoof_flags: dict, intent_data: dict) -> tuple[int, str]:
    score = 0  # Start at 0, not 15
    
    # Check authentication
    if spoof_flags["spf_fail"]: 
        score += 35
    if spoof_flags["dmarc_fail"]: 
        score += 30

    # Forgive from_mismatch if both SPF and DMARC passed (common in marketing/newsletters)
    auth_passed = not spoof_flags["spf_fail"] and not spoof_flags["dmarc_fail"]
    if spoof_flags["from_mismatch"]:
        if not auth_passed:
            score += 35
        else:
            score += 5  # Small informational penalty only

    # Only penalize AI intent if the model is confident (> 50%)
    top_intent = intent_data["top_intent"]
    confidence = intent_data["confidence"]
    
    if top_intent != "legitimate business" and confidence >= 0.50:
        score += int(confidence * 35)

    score = min(100, score)

    # Stricter thresholds
    if score >= 70:
        verdict = "CRITICAL"
    elif score >= 40:
        verdict = "SUSPICIOUS"
    else:
        verdict = "BENIGN"

    return score, verdict