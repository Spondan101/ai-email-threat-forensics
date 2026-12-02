import getpass
import json
import os
import sys
from core.parser import compute_evidence_hash, extract_message_data
from core.geolocator import trace_received_hops
from core.gmail_client import (
    GmailAuthError,
    GmailClientError,
    fetch_gmail_messages,
    load_env_credentials,
)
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

def _prompt_gmail_credentials(cached_creds: dict) -> tuple[str, str]:
    """Resolve Gmail credentials from cache, environment/.env, or interactive prompt."""
    if cached_creds.get("email") and cached_creds.get("password"):
        return cached_creds["email"], cached_creds["password"]

    env_email, env_password = load_env_credentials()
    if env_email and env_password:
        cached_creds["email"] = env_email
        cached_creds["password"] = env_password
        print(f"Using configured Gmail credentials for {env_email}.")
        return env_email, env_password

    email_addr = env_email or input("Enter Gmail address: ").strip()
    try:
        app_pwd = getpass.getpass("Enter 16-char Google App Password (hidden; right-click to paste): ")
    except Exception:
        app_pwd = input("Enter 16-char Google App Password: ")

    app_pwd = app_pwd.replace(" ", "").strip()
    if len(app_pwd) != 16:
        print(f"[!] Note: Received {len(app_pwd)} non-space character(s); a Google App Password is 16 letters.")
    cached_creds["email"] = email_addr
    cached_creds["password"] = app_pwd
    return email_addr, app_pwd


def _prompt_gmail_query() -> tuple[str, str, int]:
    """Prompt the user for Gmail folder, IMAP search filter, and fetch limit."""
    print("\nGmail scan mode:")
    print("1. Latest emails in Inbox")
    print("2. Unread emails only (UNSEEN)")
    print("3. Filter by sender email/domain")
    print("4. Custom Gmail folder & IMAP query")

    mode = input("Select mode (1/2/3/4, default 1): ").strip() or "1"
    folder = "INBOX"
    criteria = "ALL"

    if mode == "2":
        criteria = "UNSEEN"
    elif mode == "3":
        sender = input("Enter sender email or domain (e.g. paypal.com): ").strip().replace('"', "")
        criteria = f'FROM "{sender}"' if sender else "ALL"
    elif mode == "4":
        folder = input("Folder (default INBOX, or [Gmail]/Spam): ").strip() or "INBOX"
        criteria = input("IMAP search query (default ALL, e.g. UNSEEN): ").strip() or "ALL"

    raw_limit = input("How many recent emails to analyze? (default 5): ").strip()
    try:
        limit = max(1, min(50, int(raw_limit))) if raw_limit else 5
    except ValueError:
        limit = 5

    return folder, criteria, limit


def handle_gmail_scan(nlp_model: ThreatIntentClassifier, cached_creds: dict) -> None:
    """Fetch emails directly from Gmail via IMAP and run forensic analysis on each."""
    email_addr, app_pwd = _prompt_gmail_credentials(cached_creds)
    folder, criteria, limit = _prompt_gmail_query()

    print(f"\nConnecting to Gmail ({folder}, filter={criteria}, limit={limit})...")
    try:
        messages = fetch_gmail_messages(
            email_address=email_addr,
            app_password=app_pwd,
            folder=folder,
            search_criteria=criteria,
            limit=limit,
        )
    except GmailAuthError as exc:
        cached_creds.clear()
        print(f"[!] Auth Error: {exc}")
        return
    except GmailClientError as exc:
        print(f"[!] Gmail Error: {exc}")
        return

    if not messages:
        print("No matching emails found.")
        return

    print(f"Fetched {len(messages)} email(s). Running analysis...\n")
    for idx, msg in enumerate(messages, start=1):
        result = run_analysis(msg["raw_bytes"], nlp_model)
        result["email_metadata"] = {
            "uid": msg["uid"],
            "from": msg["from"],
            "subject": msg["subject"],
            "date": msg["date"],
        }
        print("-" * 60)
        print(
            f"[{idx}/{len(messages)}] {result['verdict']} "
            f"(Score: {result['threat_score']}/100) | From: {msg['from']}"
        )
        print(f"Subject: {msg['subject']}")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    print("=" * 60)
    print("  SIH26106: Email Forensics & Threat Detection Engine")
    print("=" * 60)
    
    print("Initializing AI engine...")
    nlp = ThreatIntentClassifier()
    print("Ready.\n")

    gmail_creds_cache: dict[str, str] = {}

    while True:
        print("\nChoose input method:")
        print("1. Enter .eml file path")
        print("2. Paste raw email content directly")
        print("3. Scan Gmail Inbox directly (IMAP)")
        print("4. Exit")
        
        choice = input("\nEnter choice (1/2/3/4): ").strip()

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
            handle_gmail_scan(nlp, gmail_creds_cache)

        elif choice == "4":
            print("Exiting.")
            sys.exit(0)

        else:
            print("[!] Invalid option. Please enter 1, 2, 3, or 4.")