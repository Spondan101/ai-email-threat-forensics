import csv
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import json
import os


GMAIL_FOLDERS = {
    "1": ("Inbox", "INBOX"),
    "2": ("Spam", "[Gmail]/Spam"),
    "3": ("All Mail", "[Gmail]/All Mail"),
    "4": ("Sent Mail", "[Gmail]/Sent Mail"),
    "5": ("Trash", "[Gmail]/Trash"),
}

VERDICT_PRIORITY = {
    "CRITICAL": 3,
    "SUSPICIOUS": 2,
    "BENIGN": 1,
}

VALID_SORTS = (
    "score_desc",
    "score_asc",
    "date_desc",
    "date_asc",
    "sender",
    "verdict",
)


def _escape_imap_term(value: str) -> str:
    return (value or "").replace("\\", "").replace('"', "").strip()


def build_imap_query(
    unread_only: bool = False,
    since_days: int | None = None,
    sender: str = "",
    subject: str = "",
    keyword: str = "",
    custom_query: str = "",
) -> str:
    """Build a valid IMAP SEARCH query from simple user-friendly filter options."""
    if custom_query and custom_query.strip():
        return custom_query.strip()

    terms: list[str] = []
    if unread_only:
        terms.append("UNSEEN")
    if since_days is not None and since_days > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(days=since_days)
        # IMAP SINCE format requires English month abbreviation (DD-Mon-YYYY)
        months = (
            "Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        )
        imap_date = f"{cutoff.day:02d}-{months[cutoff.month - 1]}-{cutoff.year}"
        terms.append(f"SINCE {imap_date}")

    clean_sender = _escape_imap_term(sender)
    if clean_sender:
        terms.append(f'FROM "{clean_sender}"')

    clean_subject = _escape_imap_term(subject)
    if clean_subject:
        terms.append(f'SUBJECT "{clean_subject}"')

    clean_keyword = _escape_imap_term(keyword)
    if clean_keyword:
        terms.append(f'TEXT "{clean_keyword}"')

    return " ".join(terms) if terms else "ALL"


def _parse_email_timestamp(result: dict) -> float:
    """Parse RFC 2822 Date header into a sortable UTC timestamp (0.0 if missing)."""
    meta = result.get("email_metadata") or {}
    headers = result.get("headers") or {}
    raw_date = meta.get("date") or headers.get("date") or ""
    if not raw_date:
        return 0.0
    try:
        dt = parsedate_to_datetime(raw_date)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def _sender_key(result: dict) -> str:
    headers = result.get("headers") or {}
    meta = result.get("email_metadata") or {}
    return (
        headers.get("from_address")
        or headers.get("from")
        or meta.get("from")
        or ""
    ).lower()


def filter_results(
    results: list[dict],
    verdicts: set[str] | list[str] | None = None,
    min_score: int = 0,
    max_score: int = 100,
    sender_filter: str = "",
    search_text: str = "",
    has_links: bool = False,
    has_attachments: bool = False,
) -> list[dict]:
    """Filter analyzed email results by verdict, score range, sender, text, links, or attachments."""
    allowed_verdicts = {v.strip().upper() for v in verdicts if v.strip()} if verdicts else None
    sender_q = (sender_filter or "").strip().lower()
    text_q = (search_text or "").strip().lower()

    filtered: list[dict] = []
    for res in results:
        score = int(res.get("threat_score", 0))
        verdict = str(res.get("verdict", "")).upper()

        if allowed_verdicts and verdict not in allowed_verdicts:
            continue
        if score < min_score or score > max_score:
            continue
        if has_links and not res.get("urls"):
            continue
        if has_attachments and not res.get("attachments"):
            continue

        if sender_q:
            headers = res.get("headers") or {}
            meta = res.get("email_metadata") or {}
            sender_blob = " ".join([
                str(headers.get("from", "")),
                str(headers.get("from_address", "")),
                str(headers.get("reply_to", "")),
                str(meta.get("from", "")),
            ]).lower()
            if sender_q not in sender_blob:
                continue

        if text_q:
            headers = res.get("headers") or {}
            meta = res.get("email_metadata") or {}
            intent = res.get("intent_analysis") or {}
            searchable = " ".join([
                str(res.get("file", "")),
                str(meta.get("subject", "")),
                str(meta.get("from", "")),
                str(headers.get("from", "")),
                str(intent.get("top_intent", "")),
                " ".join(res.get("reasons") or []),
                " ".join(u.get("url", "") for u in (res.get("urls") or [])),
                " ".join(a.get("filename", "") for a in (res.get("attachments") or [])),
            ]).lower()
            if text_q not in searchable:
                continue

        filtered.append(res)

    return filtered


def sort_results(results: list[dict], sort_by: str = "score_desc") -> list[dict]:
    """Sort analyzed email results by risk score, date, sender, or verdict."""
    mode = (sort_by or "score_desc").lower()
    if mode == "score_asc":
        return sorted(results, key=lambda r: (int(r.get("threat_score", 0)), _sender_key(r)))
    if mode == "date_desc":
        return sorted(results, key=lambda r: (_parse_email_timestamp(r), int(r.get("threat_score", 0))), reverse=True)
    if mode == "date_asc":
        return sorted(results, key=lambda r: (_parse_email_timestamp(r), -int(r.get("threat_score", 0))))
    if mode == "sender":
        return sorted(results, key=lambda r: (_sender_key(r), -int(r.get("threat_score", 0))))
    if mode == "verdict":
        return sorted(
            results,
            key=lambda r: (
                VERDICT_PRIORITY.get(str(r.get("verdict", "")).upper(), 0),
                int(r.get("threat_score", 0)),
            ),
            reverse=True,
        )
    # Default: highest threat score first
    return sorted(
        results,
        key=lambda r: (int(r.get("threat_score", 0)), _parse_email_timestamp(r)),
        reverse=True,
    )


def export_results(results: list[dict], output_path: str) -> str:
    """Export forensic results to JSON or CSV based on file extension."""
    abs_path = os.path.abspath(output_path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    if abs_path.lower().endswith(".csv"):
        fieldnames = [
            "source",
            "verdict",
            "threat_score",
            "from",
            "subject",
            "date",
            "top_intent",
            "confidence",
            "spf",
            "dkim",
            "dmarc",
            "url_count",
            "attachment_count",
            "reasons",
            "forensic_hash",
        ]
        with open(abs_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in results:
                headers = r.get("headers") or {}
                meta = r.get("email_metadata") or {}
                auth = r.get("auth_summary") or {}
                intent = r.get("intent_analysis") or {}
                writer.writerow({
                    "source": r.get("file") or meta.get("uid") or "",
                    "verdict": r.get("verdict", ""),
                    "threat_score": r.get("threat_score", 0),
                    "from": meta.get("from") or headers.get("from", ""),
                    "subject": meta.get("subject") or "",
                    "date": meta.get("date") or headers.get("date", ""),
                    "top_intent": intent.get("top_intent", ""),
                    "confidence": intent.get("confidence", 0.0),
                    "spf": auth.get("spf", ""),
                    "dkim": auth.get("dkim", ""),
                    "dmarc": auth.get("dmarc", ""),
                    "url_count": len(r.get("urls") or []),
                    "attachment_count": len(r.get("attachments") or []),
                    "reasons": " | ".join(r.get("reasons") or []),
                    "forensic_hash": r.get("forensic_hash", ""),
                })
    else:
        with open(abs_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

    return abs_path
