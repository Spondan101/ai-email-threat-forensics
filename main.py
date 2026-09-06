import json
import os
import sys
from core.parser import compute_evidence_hash, extract_message_data
from core.geolocator import trace_received_hops
from core.nlp_engine import ThreatIntentClassifier
from core.scoring import calculate_risk

def run_analysis(raw_eml: bytes, nlp_model: ThreatIntentClassifier) -> dict:
    evidence_hash = compute_evidence_hash(raw_eml)
    parsed = extract_message_data(raw_eml)
    hops = trace_received_hops(parsed["received_headers"])
    intent = nlp_model.detect_intent(parsed["body_text"])
    risk_score, verdict = calculate_risk(parsed["spoof_flags"], intent)
    
    return {
        "forensic_hash": evidence_hash,
        "threat_score": risk_score,
        "verdict": verdict,
        "spoof_audit": parsed["spoof_flags"],
        "intent_analysis": intent,
        "geo_hops": hops
    }

if __name__ == "__main__":
    print("=" * 60)
    print("  SIH26106: Email Forensics & Threat Detection Engine")
    print("=" * 60)
    
    print("Initializing AI engine...")
    nlp = ThreatIntentClassifier()
    print("Ready.\n")

    while True:
        print("\nChoose input method:")
        print("1. Enter .eml file path")
        print("2. Paste raw email content directly")
        print("3. Exit")
        
        choice = input("\nEnter choice (1/2/3): ").strip()

        if choice == "1":
            file_path = input("Enter .eml file path: ").strip().strip('"').strip("'")
            if not os.path.exists(file_path):
                print(f"[!] Error: File '{file_path}' not found.")
                continue
            
            with open(file_path, "rb") as f:
                raw_bytes = f.read()
            
            print(f"\nAnalyzing '{file_path}'...")
            result = run_analysis(raw_bytes, nlp)
            print(json.dumps(result, indent=2))

        elif choice == "2":
            print("\nPaste the email headers + body below.")
            print("(When finished, press Enter, then type 'EOF' on a new line and press Enter):")
            
            lines = []
            while True:
                line = input()
                if line.strip() == "EOF":
                    break
                lines.append(line)
            
            raw_text = "\n".join(lines)
            if not raw_text.strip():
                print("[!] Error: No email content provided.")
                continue
                
            raw_bytes = raw_text.encode("utf-8")
            print("\nAnalyzing pasted email...")
            result = run_analysis(raw_bytes, nlp)
            print(json.dumps(result, indent=2))

        elif choice == "3":
            print("Exiting.")
            sys.exit(0)

        else:
            print("[!] Invalid option. Please enter 1, 2, or 3.")