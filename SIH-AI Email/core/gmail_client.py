import imaplib
import os
from email import policy
from email.header import decode_header
from email.parser import BytesParser


GMAIL_IMAP_HOST = "imap.gmail.com"
GMAIL_IMAP_PORT = 993
DEFAULT_TIMEOUT_SECONDS = 15


class GmailClientError(Exception):
    """Base error for Gmail IMAP operations."""


class GmailAuthError(GmailClientError):
    """Raised when Gmail IMAP login fails."""


DEFAULT_ENV_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"
)
_PLACEHOLDER_VALUES = {
    "your_email@gmail.com",
    "abcd efgh ijkl mnop",
    "abcdefghijkl mnop",
    "PASTE_YOUR_16_CHAR_APP_PASSWORD_HERE",
}


def load_env_credentials(env_path: str = DEFAULT_ENV_PATH) -> tuple[str, str]:
    """Load GMAIL_ADDRESS and GMAIL_APP_PASSWORD from environment or a local .env file."""
    file_vars: dict[str, str] = {}
    if os.path.isfile(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                file_vars[key.strip()] = value.strip().strip('"').strip("'")

    raw_address = (os.environ.get("GMAIL_ADDRESS") or file_vars.get("GMAIL_ADDRESS", "")).strip()
    raw_password = (os.environ.get("GMAIL_APP_PASSWORD") or file_vars.get("GMAIL_APP_PASSWORD", "")).strip()

    address = "" if raw_address in _PLACEHOLDER_VALUES else raw_address
    password = "" if raw_password in _PLACEHOLDER_VALUES else raw_password.replace(" ", "").strip()
    return address, password


def _decode_mime_header(value: str | None) -> str:
    """Decode RFC 2047 encoded email headers into readable text."""
    if not value:
        return ""
    parts = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            parts.append(chunk.decode(charset or "utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return "".join(parts).strip()


def _extract_raw_bytes(fetch_data: list) -> bytes | None:
    """Extract raw RFC 5322 bytes from an IMAP FETCH response."""
    for item in fetch_data:
        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
            return bytes(item[1])
    return None


def _imap_uid_search(mail: imaplib.IMAP4_SSL, search_criteria: str) -> list[bytes]:
    """Run IMAP UID search with UTF-8 fallback for non-ASCII queries."""
    criteria = (search_criteria or "ALL").strip()
    try:
        criteria.encode("ascii")
        status, search_data = mail.uid("search", None, criteria)
    except UnicodeEncodeError:
        status, search_data = mail.uid("search", "UTF-8", criteria.encode("utf-8"))

    if status != "OK":
        raise GmailClientError(f"IMAP search failed for criteria: {criteria}")
    return search_data[0].split() if search_data and search_data[0] else []


def fetch_gmail_messages(
    email_address: str,
    app_password: str,
    folder: str = "INBOX",
    search_criteria: str = "ALL",
    limit: int = 5,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> list[dict]:
    """Connect to Gmail via IMAP SSL and fetch raw RFC 5322 email bytes without altering read state."""
    clean_email = email_address.strip()
    clean_password = app_password.replace(" ", "").strip()

    if not clean_email or not clean_password:
        raise GmailAuthError("Gmail address and App Password are required.")

    mail = None
    try:
        mail = imaplib.IMAP4_SSL(GMAIL_IMAP_HOST, GMAIL_IMAP_PORT, timeout=timeout)
        try:
            mail.login(clean_email, clean_password)
        except imaplib.IMAP4.error as exc:
            detail = (
                exc.args[0].decode("utf-8", errors="replace")
                if exc.args and isinstance(exc.args[0], bytes)
                else str(exc)
            )
            raise GmailAuthError(
                f"Gmail login failed ({detail}). Verify that the 16-character App Password was "
                f"created for '{clean_email}' (not another signed-in Google account) and entered correctly."
            ) from exc

        clean_folder = folder.strip().strip('"')
        status, _ = mail.select(f'"{clean_folder}"', readonly=True)
        if status != "OK":
            raise GmailClientError(f"Could not open Gmail folder '{clean_folder}'.")

        raw_uids = _imap_uid_search(mail, search_criteria)
        if not raw_uids:
            return []

        # Sort UIDs numerically so newest messages are always picked first
        raw_uids.sort(key=lambda u: int(u) if u.isdigit() else 0)
        selected_uids = list(reversed(raw_uids[-max(1, limit):]))
        messages: list[dict] = []

        for uid in selected_uids:
            uid_str = uid.decode("ascii", errors="ignore")
            fetch_status, fetch_data = mail.uid("fetch", uid, "(BODY.PEEK[])")
            if fetch_status != "OK" or not fetch_data:
                continue

            raw_bytes = _extract_raw_bytes(fetch_data)
            if not raw_bytes:
                continue

            parsed_hdrs = BytesParser(policy=policy.default).parsebytes(raw_bytes, headersonly=True)
            messages.append({
                "uid": uid_str,
                "subject": _decode_mime_header(parsed_hdrs.get("Subject", "(No Subject)")),
                "from": _decode_mime_header(parsed_hdrs.get("From", "")),
                "date": _decode_mime_header(parsed_hdrs.get("Date", "")),
                "raw_bytes": raw_bytes,
            })

        return messages

    except GmailClientError:
        raise
    except TimeoutError as exc:
        raise GmailClientError(f"Connection to {GMAIL_IMAP_HOST} timed out after {timeout}s.") from exc
    except OSError as exc:
        raise GmailClientError(f"Network error connecting to {GMAIL_IMAP_HOST}: {exc}") from exc
    except imaplib.IMAP4.error as exc:
        raise GmailClientError(f"IMAP error: {exc}") from exc
    finally:
        if mail is not None:
            try:
                mail.logout()
            except Exception:
                pass
