import hashlib
import email
from email import policy
from email.parser import BytesParser
import re

def compute_evidence_hash(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()

def extract_message_data(raw_bytes: bytes) -> dict:
    # Use default modern email policy to automatically handle decoding & headers
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    
    # 1. Extract Body Text (handles multipart, plain text, and HTML fallback)
    body_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            cdispo = str(part.get('Content-Disposition'))
            
            # Skip attachments
            if 'attachment' in cdispo:
                continue
                
            if ctype == 'text/plain':
                try:
                    body_text = part.get_content()
                    break
                except Exception:
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_text = payload.decode('utf-8', errors='ignore')
                        break
            elif ctype == 'text/html' and not body_text:
                try:
                    html_content = part.get_content()
                except Exception:
                    payload = part.get_payload(decode=True)
                    html_content = payload.decode('utf-8', errors='ignore') if payload else ""
                # Strip basic HTML tags
                body_text = re.sub(r'<[^>]+>', ' ', html_content)
    else:
        try:
            body_text = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True)
            body_text = payload.decode('utf-8', errors='ignore') if payload else ""

    # Fallback to subject if body remains completely blank
    if not body_text.strip():
        body_text = msg.get("Subject", "")

    # 2. Extract Spoof / Authentication Headers
    from_header = str(msg.get("From", ""))
    reply_to_header = str(msg.get("Reply-To", ""))
    auth_results = str(msg.get("Authentication-Results", "")).lower()

    # Domain extraction helper
    def extract_domain(addr: str) -> str:
        match = re.search(r'@([\w\.-]+)', addr)
        return match.group(1).lower() if match else ""

    from_domain = extract_domain(from_header)
    reply_to_domain = extract_domain(reply_to_header)
    
    from_mismatch = bool(from_domain and reply_to_domain and (from_domain != reply_to_domain))
    spf_fail = "spf=fail" in auth_results or "spf=softfail" in auth_results
    dmarc_fail = "dmarc=fail" in auth_results

    # 3. Extract Received Headers for IP Hops
    received_headers = msg.get_all("Received", [])

    return {
        "body_text": body_text.strip(),
        "spoof_flags": {
            "from_mismatch": from_mismatch,
            "spf_fail": spf_fail,
            "dmarc_fail": dmarc_fail
        },
        "received_headers": received_headers
    }