import hashlib
import html as html_lib
import ipaddress
import re
from difflib import SequenceMatcher
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from urllib.parse import parse_qs, unquote, urlparse

FREE_MAIL_LABELS = {
    "gmail", "googlemail", "yahoo", "ymail", "outlook", "hotmail", "live",
    "msn", "aol", "protonmail", "proton", "pm", "rediffmail", "icloud", "me",
    "mac", "mail", "gmx", "yandex", "zoho", "fastmail", "tutanota", "tuta",
}

BRAND_LABELS = [
    "paypal", "google", "microsoft", "amazon", "apple", "netflix", "facebook",
    "instagram", "linkedin", "sbi", "hdfc", "icici", "axis", "paytm",
    "flipkart", "dropbox", "docusign", "incometax", "uidai", "aadhaar",
    "irctc", "fedex", "dhl", "usps", "chase", "citibank", "wellsfargo",
    "adobe", "whatsapp", "telegram", "binance", "coinbase", "phonepe",
]

OFFICIAL_GOV_KEYWORDS = {
    "incometax", "efiling", "uidai", "aadhaar", "epfo", "gst", "mca", "rbi",
    "sebi", "passport", "irs", "hmrc", "gov",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "rebrand.ly", "tiny.cc",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "support",
    "loan", "zip", "mov", "rest", "cfd", "sbs", "icu", "buzz",
}

RISKY_ATTACHMENT_EXTS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".hta", ".msi", ".dll", ".com", ".pif", ".lnk", ".iso", ".img",
    ".vhd", ".vhdx", ".docm", ".xlsm", ".pptm", ".dotm", ".html", ".htm",
    ".svg", ".jar", ".apk", ".zip", ".rar", ".7z",
}

# Common multi-label public suffixes (second-level + TLD)
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk",
    "co.in", "org.in", "gov.in", "ac.in", "net.in", "nic.in", "edu.in",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.br", "com.mx", "com.sg", "com.hk", "co.nz", "co.za",
}

PAYMENT_RE = re.compile(
    r"wire transfer|bank transfer|account (?:no|number)|\bifsc\b|\bswift\b|"
    r"routing number|beneficiary|new vendor|gift cards?|\bupi\b|\bvpa\b|"
    r"tax refund|bank mandate|process (?:the |a )?(?:payment|transfer)|"
    r"outstanding invoice|remittance",
    re.I,
)

PRESSURE_RE = re.compile(
    r"\burgent(?:ly)?\b|\basap\b|\bimmediately\b|\bconfidential\b|"
    r"do not discuss|don't tell|cannot take calls|within \d+ hours|"
    r"as soon as|permanently closed|suspended|limited|surrendered|"
    r"action required|verify (?:your )?(?:identity|account|login|password|pan)",
    re.I,
)

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)
HREF_RE = re.compile(
    r"""<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>""",
    re.I | re.S,
)
SENSITIVE_URL_PATH_RE = re.compile(
    r"login|signin|verify|password|reset|confirm|update|refund|wallet|pan|kyc|banking",
    re.I,
)
CREDENTIAL_URGENCY_RE = re.compile(
    r"password|passcode|\botp\b|\bcvv\b|card number|pin number|"
    r"verify your (?:account|identity|login)|account (?:suspended|limited|closed|locked)|"
    r"reset your password",
    re.I,
)

BRAND_OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "aws.com", "aws.amazon.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "withgoogle.com", "cloud.google.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "azure.com"},
    "apple": {"apple.com", "icloud.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com", "meta.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
}


def compute_evidence_hash(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


def _parse_addresses(header_values: list[str] | str | None) -> list[tuple[str, str]]:
    """Parse RFC 5322 address headers into [(display_name, email_address), ...]."""
    if not header_values:
        return []
    if isinstance(header_values, str):
        header_values = [header_values]
    parsed = []
    for name, addr in getaddresses(header_values):
        clean_addr = (addr or "").strip().lower()
        clean_name = (name or "").strip()
        if "@" in clean_addr:
            parsed.append((clean_name, clean_addr))
    return parsed


def _domain_from_addr(addr: str) -> str:
    if not addr or "@" not in addr:
        return ""
    domain = addr.rsplit("@", 1)[1].strip().strip("<>").lower()
    if domain.startswith("xn--") or ".xn--" in domain:
        try:
            domain = domain.encode("ascii").decode("idna").lower()
        except Exception:
            pass
    return domain


def _registrable_domain(domain: str) -> str:
    """Best-effort registrable domain extraction handling common multi-part TLDs."""
    parts = [p for p in (domain or "").lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def _core_label(domain: str) -> str:
    """Primary registrable label (e.g., acme-holdings.co.uk -> acme-holdings)."""
    reg = _registrable_domain(domain)
    parts = reg.split(".")
    return parts[0] if parts else domain


def _normalize_homoglyphs(text: str) -> str:
    """Normalize common ASCII lookalikes (0->o, 1->l, 3->e, 5->s, I->l, rn->m)."""
    t = text.replace("I", "l").lower()
    t = t.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"}))
    return t


def _similar(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def _is_brand_lookalike(domain: str) -> tuple[bool, str]:
    """Check whether any label in domain imitates a known brand or official entity."""
    if not domain:
        return False, ""
    reg = _registrable_domain(domain)
    labels = [p for p in domain.lower().split(".") if p]

    # Check subdomains impersonating a full brand domain (e.g. paypal.com.evil.xyz)
    sub_labels = labels[:-len(reg.split("."))]
    for sub in sub_labels:
        for token in re.split(r"[-_]", sub):
            norm = _normalize_homoglyphs(token)
            if norm in BRAND_LABELS or any(k in norm for k in OFFICIAL_GOV_KEYWORDS if len(k) >= 5):
                return True, f"brand/gov keyword '{token}' in subdomain of '{reg}'"

    core = _core_label(domain)
    tokens = [t for t in re.split(r"[-_]", core) if t]

    for token in tokens:
        t_low = token.lower()
        t_norm = _normalize_homoglyphs(token)
        t_norm_i = t_norm.replace("l", "i")
        for brand in BRAND_LABELS:
            # Exact brand embedded with extra words/hyphens in non-brand domain
            # e.g., paypa1-secure.example or incometax-efiling-gov.in
            if len(tokens) > 1 and (t_norm == brand or t_norm_i == brand):
                return True, f"brand '{brand}' combined in '{domain}'"

            if t_low != brand and len(token) >= max(3, len(brand) - 1):
                if (
                    _similar(t_low, brand) >= 0.80
                    or _similar(t_norm, brand) >= 0.85
                    or _similar(t_norm_i, brand) >= 0.85
                ):
                    return True, f"'{token}' resembles '{brand}' in '{domain}'"

    # Flag gov-style compound labels on non-gov TLDs (e.g., incometax-efiling-gov.in)
    if not (domain.endswith(".gov") or ".gov." in domain or domain.endswith(".nic.in")):
        matched_gov = [t for t in tokens if _normalize_homoglyphs(t) in OFFICIAL_GOV_KEYWORDS]
        if len(matched_gov) >= 2:
            return True, f"government-style domain '{domain}' not on an official .gov TLD"

    return False, ""


def _lookalike(from_domain: str, to_domains: list[str]) -> tuple[bool, str]:
    """True if the sender domain imitates a recipient's domain or a known brand."""
    if not from_domain:
        return False, ""
    f_reg = _registrable_domain(from_domain)
    f_core = _core_label(from_domain)
    f_norm = _normalize_homoglyphs(f_core)

    # 1) Near-copy of the recipient's own domain (CEO/BEC lookalike)
    for td in to_domains:
        t_reg = _registrable_domain(td)
        t_core = _core_label(td)
        t_norm = _normalize_homoglyphs(t_core)
        if t_core and f_reg != t_reg:
            if f_core != t_core and (
                _similar(f_core, t_core) >= 0.85 or _similar(f_norm, t_norm) >= 0.88
            ):
                return True, f"sender '{from_domain}' imitates recipient domain '{td}'"

    # 2) Brand / government impersonation
    return _is_brand_lookalike(from_domain)


def _decode_part_text(part) -> str:
    try:
        content = part.get_content()
        return content if isinstance(content, str) else str(content)
    except Exception:
        payload = part.get_payload(decode=True)
        if not payload:
            return ""
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="ignore")


def _html_to_text_and_links(html_str: str) -> tuple[str, list[tuple[str, str]]]:
    """Extract visible text and (href, anchor_text) pairs from HTML."""
    links: list[tuple[str, str]] = []
    for m in HREF_RE.finditer(html_str):
        href = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        anchor_raw = re.sub(r"<[^>]+>", " ", m.group(4) or "")
        anchor = html_lib.unescape(re.sub(r"\s+", " ", anchor_raw)).strip()
        if href:
            links.append((html_lib.unescape(href), anchor))

    cleaned = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", html_str)
    cleaned = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</li>", "\n", cleaned)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = html_lib.unescape(cleaned)
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip(), links


def _extract_body_and_artifacts(msg) -> tuple[str, list[tuple[str, str]], list[dict]]:
    """Extract combined plain + HTML body text, HTML links, and attachment metadata."""
    plain_parts: list[str] = []
    html_parts: list[str] = []
    html_links: list[tuple[str, str]] = []
    attachments: list[dict] = []

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        disp = str(part.get("Content-Disposition") or "").lower()
        filename = part.get_filename()
        ctype = (part.get_content_type() or "").lower()

        if "attachment" in disp or filename:
            payload = part.get_payload(decode=True) or b""
            fname = filename or "(unnamed)"
            ext = ""
            if "." in fname:
                ext = "." + fname.rsplit(".", 1)[1].lower()
            attachments.append({
                "filename": fname,
                "content_type": ctype,
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest() if payload else "",
                "risky": ext in RISKY_ATTACHMENT_EXTS,
            })
            continue

        if ctype == "text/plain":
            text = _decode_part_text(part).strip()
            if text:
                plain_parts.append(text)
        elif ctype == "text/html":
            raw_html = _decode_part_text(part)
            if raw_html:
                text, links = _html_to_text_and_links(raw_html)
                if text:
                    html_parts.append(text)
                html_links.extend(links)

    # Combine plain and unique HTML text so phishing lures hidden only in HTML are captured
    combined_parts: list[str] = []
    if plain_parts:
        combined_parts.append("\n\n".join(plain_parts))
    for hp in html_parts:
        if hp not in (plain_parts[0] if plain_parts else ""):
            if not plain_parts or hp[:120] not in "\n".join(plain_parts):
                combined_parts.append(hp)

    return "\n\n".join(combined_parts).strip(), html_links, attachments


def _unwrap_tracking_url(url: str) -> str:
    """Decode common ESP/security wrapper URLs (e.g. awstrack.me, SafeLinks) to destination URL."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host.endswith("awstrack.me"):
        m = re.search(r"/L\d+/(https?(?::|%3A)(?://|%2F%2F).+)$", parsed.path or "", re.I)
        if m:
            decoded = unquote(m.group(1))
            # Strip trailing /<digit>/<msg-id>/<sig>=<num> added by SES awstrack.me
            decoded = re.sub(r"/\d+/[0-9a-f-]{16,}/[^/\s]+$", "", decoded, flags=re.I)
            if decoded.lower().startswith(("http://", "https://")):
                return decoded
    if "safelinks.protection.outlook.com" in host:
        qs = parse_qs(parsed.query)
        if qs.get("url"):
            return qs["url"][0]
    return ""


def _analyze_urls(body_text: str, html_links: list[tuple[str, str]], to_domains: list[str]) -> tuple[list[dict], list[str]]:
    """Extract and evaluate URLs (and unwrapped tracking destinations) from text and HTML."""
    seen: dict[str, dict] = {}
    reasons: list[str] = []

    def _check_target(url_str: str, flags: list[str]) -> None:
        parsed = urlparse(url_str)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            return
        host = (parsed.hostname or "").lower()
        if not host:
            return

        try:
            ipaddress.ip_address(host)
            flags.append("ip_literal_url")
        except ValueError:
            pass

        reg = _registrable_domain(host)
        if reg in URL_SHORTENERS or host in URL_SHORTENERS:
            flags.append("url_shortener")

        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in SUSPICIOUS_TLDS:
            flags.append(f"suspicious_tld:.{tld}")

        is_look, look_reason = _lookalike(host, to_domains)
        if is_look:
            flags.append("lookalike_url_domain")
            if look_reason:
                msg_reason = f"URL {look_reason}"
                if msg_reason not in reasons:
                    reasons.append(msg_reason)

        if parsed.scheme.lower() == "http" and SENSITIVE_URL_PATH_RE.search(parsed.path or ""):
            flags.append("insecure_http_sensitive_path")

    def _inspect_url(raw_url: str, anchor_text: str = "") -> None:
        url = raw_url.rstrip(".,;:)>\"'")
        parsed = urlparse(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            return
        host = (parsed.hostname or "").lower()
        if not host:
            return

        reg = _registrable_domain(host)
        flags: list[str] = []
        _check_target(url, flags)

        unwrapped = _unwrap_tracking_url(url)
        target_host = ""
        if unwrapped:
            target_host = (urlparse(unwrapped).hostname or "").lower()
            _check_target(unwrapped, flags)

        # Anchor text looks like a URL to a different domain than href (or unwrapped destination)
        if anchor_text:
            target_reg = _registrable_domain(target_host) if target_host else reg
            for au in URL_RE.findall(anchor_text):
                ahost = (urlparse(au).hostname or "").lower()
                areg = _registrable_domain(ahost)
                if ahost and areg != reg and areg != target_reg:
                    flags.append("anchor_href_mismatch")

        entry = seen.setdefault(url, {"url": url, "host": host, "flags": []})
        if unwrapped:
            entry["target_url"] = unwrapped
            entry["target_host"] = target_host
        for fl in flags:
            if fl not in entry["flags"]:
                entry["flags"].append(fl)

    for href, anchor in html_links:
        _inspect_url(href, anchor)
    for raw_url in URL_RE.findall(body_text or ""):
        _inspect_url(raw_url)

    urls = list(seen.values())
    for u in urls:
        if u["flags"]:
            reasons.append(f"Suspicious URL '{u['url']}' ({', '.join(u['flags'])})")
    return urls, reasons


def _parse_auth_results(msg) -> dict:
    """Parse the topmost Authentication-Results (and ARC fallback) cleanly."""
    auth_headers = msg.get_all("Authentication-Results", []) or []
    arc_headers = msg.get_all("ARC-Authentication-Results", []) or []
    # Topmost header is written by the final receiving MTA
    primary_raw = str(auth_headers[0]) if auth_headers else (str(arc_headers[0]) if arc_headers else "")
    primary_low = primary_raw.lower()

    def _extract_verdict(mech: str) -> str:
        m = re.search(rf"\b{mech}\s*=\s*([a-z0-9_-]+)", primary_low)
        return m.group(1) if m else "absent"

    spf = _extract_verdict("spf")
    dkim = _extract_verdict("dkim")
    dmarc = _extract_verdict("dmarc")

    return {
        "present": bool(auth_headers or arc_headers),
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "spf_fail": spf in {"fail", "softfail", "permerror"},
        "dkim_fail": dkim in {"fail", "permerror"},
        "dmarc_fail": dmarc in {"fail", "permerror"},
    }


def _official_domains_for_brand(brand: str) -> set[str]:
    if brand in BRAND_OFFICIAL_DOMAINS:
        return BRAND_OFFICIAL_DOMAINS[brand]
    return {f"{brand}.com", f"{brand}.in", f"{brand}.org", f"{brand}.co.uk"}


def _check_display_name_spoof(
    from_display: str,
    from_domain: str,
    to_domains: list[str],
    trusted_partner_context: bool = False,
    url_reg_domains: set[str] | None = None,
    has_bulk_headers: bool = False,
) -> tuple[bool, str]:
    """Detect display names impersonating a brand, gov body, or another domain."""
    if not from_display or not from_domain:
        return False, ""
    disp_low = from_display.lower()
    from_reg = _registrable_domain(from_domain)

    # Embedded email address in display name pointing to a different domain is always spoofed
    embedded_domains = [_domain_from_addr(f"x@{m}") for m in re.findall(r"@([\w\.-]+)", disp_low)]
    for ed in embedded_domains:
        if ed and _registrable_domain(ed) != from_reg:
            return True, f"Display name contains '@{ed}' but sender is '{from_domain}'"

    # Display name mentions a known brand not matching the sender domain
    from_core = _normalize_homoglyphs(_core_label(from_domain))
    link_domains = url_reg_domains or set()
    for brand in BRAND_LABELS:
        if re.search(rf"\b{re.escape(brand)}\b", disp_low) and brand not in from_core:
            # Skip false positives on fully authenticated partner/event/newsletter emails
            # when no credential/payment/link risk exists and official links or List-Unsubscribe confirm it.
            links_official = bool(link_domains & _official_domains_for_brand(brand))
            if trusted_partner_context and (links_official or has_bulk_headers):
                continue
            return True, f"Display name mentions '{brand}' but sender domain is '{from_domain}'"

    # Display name mentions recipient org name while sender is external
    for td in to_domains:
        t_core = _core_label(td)
        if len(t_core) >= 4 and re.search(rf"\b{re.escape(t_core)}\b", disp_low):
            if _registrable_domain(td) != from_reg:
                return True, f"Display name mentions '{t_core}' from external domain '{from_domain}'"

    return False, ""


def extract_message_data(raw_bytes: bytes) -> dict:
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    subject = str(msg.get("Subject", "") or "").strip()
    body_text, html_links, attachments = _extract_body_and_artifacts(msg)
    effective_body = body_text if body_text.strip() else subject

    from_pairs = _parse_addresses(msg.get_all("From", []))
    reply_to_pairs = _parse_addresses(msg.get_all("Reply-To", []))
    return_path_pairs = _parse_addresses(msg.get_all("Return-Path", []))
    to_pairs = _parse_addresses((msg.get_all("To", []) or []) + (msg.get_all("Cc", []) or []))

    from_display, from_addr = from_pairs[0] if from_pairs else ("", "")
    reply_to_addr = reply_to_pairs[0][1] if reply_to_pairs else ""
    return_path_addr = return_path_pairs[0][1] if return_path_pairs else ""

    from_domain = _domain_from_addr(from_addr)
    reply_to_domain = _domain_from_addr(reply_to_addr)
    return_path_domain = _domain_from_addr(return_path_addr)
    to_domains = [_domain_from_addr(addr) for _, addr in to_pairs if _domain_from_addr(addr)]

    from_reg = _registrable_domain(from_domain)
    reply_to_reg = _registrable_domain(reply_to_domain)

    # Cross-org Reply-To mismatch (ignore same-organization subdomains like news.example vs example)
    from_mismatch = bool(from_reg and reply_to_reg and from_reg != reply_to_reg)
    auth_summary = _parse_auth_results(msg)

    reply_labels = set(reply_to_domain.split(".")[:-1]) if reply_to_domain else set()
    from_labels = set(from_domain.split(".")[:-1]) if from_domain else set()
    free_reply_to = bool(
        (from_mismatch and (reply_labels & FREE_MAIL_LABELS))
        or (from_display and (from_labels & FREE_MAIL_LABELS) and any(b in from_display.lower() for b in BRAND_LABELS))
    )

    lookalike_hit, lookalike_reason = _lookalike(from_domain, to_domains)

    scan_text = f"{subject}\n{effective_body}"
    payment_pressure = bool(PAYMENT_RE.search(scan_text) and PRESSURE_RE.search(scan_text))

    urls, url_reasons = _analyze_urls(effective_body, html_links, to_domains)
    suspicious_links = any(bool(u["flags"]) for u in urls)
    risky_attachments = any(a["risky"] for a in attachments)

    url_reg_domains: set[str] = set()
    for u in urls:
        if u.get("host"):
            url_reg_domains.add(_registrable_domain(u["host"]))
        if u.get("target_host"):
            url_reg_domains.add(_registrable_domain(u["target_host"]))

    full_auth_pass = (
        auth_summary["spf"] == "pass"
        and auth_summary["dkim"] == "pass"
        and auth_summary["dmarc"] == "pass"
    )
    has_bulk_headers = bool(
        msg.get("List-Unsubscribe")
        or msg.get("List-ID")
        or "bulk" in str(msg.get("Precedence", "")).lower()
    )
    has_cred_urgency = bool(CREDENTIAL_URGENCY_RE.search(scan_text))
    trusted_partner_context = (
        full_auth_pass
        and not from_mismatch
        and not lookalike_hit
        and not payment_pressure
        and not suspicious_links
        and not risky_attachments
        and not has_cred_urgency
    )
    disp_spoof, disp_reason = _check_display_name_spoof(
        from_display,
        from_domain,
        to_domains,
        trusted_partner_context=trusted_partner_context,
        url_reg_domains=url_reg_domains,
        has_bulk_headers=has_bulk_headers,
    )

    reasons: list[str] = []
    if auth_summary["spf_fail"]:
        reasons.append(f"SPF check failed ({auth_summary['spf']})")
    if auth_summary["dkim_fail"]:
        reasons.append(f"DKIM check failed ({auth_summary['dkim']})")
    if auth_summary["dmarc_fail"]:
        reasons.append(f"DMARC check failed ({auth_summary['dmarc']})")
    if not auth_summary["present"]:
        reasons.append("Missing Authentication-Results header")
    if from_mismatch:
        reasons.append(f"From domain '{from_domain}' differs from Reply-To domain '{reply_to_domain}'")
    if lookalike_hit and lookalike_reason:
        reasons.append(f"Lookalike domain: {lookalike_reason}")
    if disp_spoof and disp_reason:
        reasons.append(disp_reason)
    if free_reply_to:
        reasons.append(f"Free webmail address involved in Reply-To/Sender mismatch")
    if payment_pressure:
        reasons.append("Combined financial/payment request and urgency/secrecy pressure")
    reasons.extend(url_reasons)
    for att in attachments:
        if att["risky"]:
            reasons.append(f"Risky attachment '{att['filename']}' ({att['size_bytes']} bytes)")

    return {
        "subject": subject,
        "body_text": effective_body.strip(),
        "headers": {
            "from": str(msg.get("From", "") or ""),
            "from_address": from_addr,
            "from_domain": from_domain,
            "reply_to": str(msg.get("Reply-To", "") or ""),
            "return_path": str(msg.get("Return-Path", "") or ""),
            "to": [addr for _, addr in to_pairs],
            "date": str(msg.get("Date", "") or ""),
            "message_id": str(msg.get("Message-ID", "") or ""),
        },
        "auth_summary": auth_summary,
        "spoof_flags": {
            "from_mismatch": from_mismatch,
            "spf_fail": auth_summary["spf_fail"],
            "dkim_fail": auth_summary["dkim_fail"],
            "dmarc_fail": auth_summary["dmarc_fail"],
            "lookalike_domain": lookalike_hit,
            "display_name_spoof": disp_spoof,
            "free_reply_to": free_reply_to,
            "payment_pressure": payment_pressure,
            "suspicious_links": suspicious_links,
            "risky_attachments": risky_attachments,
            "missing_auth": not auth_summary["present"],
        },
        "urls": urls,
        "attachments": attachments,
        "indicators": reasons,
        "received_headers": msg.get_all("Received", []),
    }
