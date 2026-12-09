import argparse
import getpass
import glob
import json
import os
import sys

from core.display import (
    console,
    render_banner,
    render_email_report,
    render_summary_table,
)
from core.filters import (
    GMAIL_FOLDERS,
    VALID_SORTS,
    build_imap_query,
    export_results,
    filter_results,
    sort_results,
)
from core.geolocator import trace_received_hops
from core.gmail_client import (
    GmailAuthError,
    GmailClientError,
    fetch_gmail_messages,
    load_env_credentials,
)
from core.nlp_engine import ThreatIntentClassifier
from core.parser import compute_evidence_hash, extract_message_data
from core.scoring import BENIGN_INTENTS, calculate_risk_detailed


def run_analysis(raw_eml: bytes, nlp_model: ThreatIntentClassifier) -> dict:
    evidence_hash = compute_evidence_hash(raw_eml)
    parsed = extract_message_data(raw_eml)
    hops = trace_received_hops(parsed["received_headers"])
    has_spoof_flags = any(parsed["spoof_flags"].values())
    intent = nlp_model.detect_intent(
        parsed["body_text"],
        subject=parsed["subject"],
        has_spoof_flags=has_spoof_flags,
    )
    risk = calculate_risk_detailed(parsed["spoof_flags"], intent)

    reasons = list(parsed["indicators"])
    if "ai_intent" in risk["breakdown"]:
        reasons.append(
            f"NLP detected '{intent['top_intent']}' (confidence {intent['confidence']:.0%})"
        )
    elif "ai_malicious_mass" in risk["breakdown"]:
        mal_pct = sum(
            prob for lbl, prob in intent["all_scores"].items() if lbl not in BENIGN_INTENTS
        )
        reasons.append(
            f"NLP aggregate malicious intent {mal_pct:.0%} (top: '{intent['top_intent']}')"
        )

    headers = dict(parsed["headers"])
    headers["subject"] = parsed["subject"]

    return {
        "forensic_hash": evidence_hash,
        "threat_score": risk["threat_score"],
        "verdict": risk["verdict"],
        "score_breakdown": risk["breakdown"],
        "reasons": reasons,
        "headers": headers,
        "auth_summary": parsed["auth_summary"],
        "spoof_audit": parsed["spoof_flags"],
        "urls": parsed["urls"],
        "attachments": parsed["attachments"],
        "intent_analysis": intent,
        "geo_hops": hops,
    }


def _print_result(
    result: dict,
    label: str | None = None,
    json_only: bool = False,
    show_raw: bool = False,
) -> None:
    if json_only:
        print(json.dumps(result, indent=2))
        return
    render_email_report(result, label=label)
    if show_raw:
        console.print_json(data=result)


def _prompt_gmail_credentials(cached_creds: dict) -> tuple[str, str]:
    """Resolve Gmail credentials from cache, environment/.env, or interactive prompt."""
    if cached_creds.get("email") and cached_creds.get("password"):
        return cached_creds["email"], cached_creds["password"]

    env_email, env_password = load_env_credentials()
    if env_email and env_password:
        cached_creds["email"] = env_email
        cached_creds["password"] = env_password
        console.print(f"[green]Using configured Gmail credentials for {env_email}.[/green]")
        return env_email, env_password

    email_addr = env_email or input("Enter Gmail address: ").strip()
    try:
        app_pwd = getpass.getpass("Enter 16-char Google App Password (hidden; right-click to paste): ")
    except Exception:
        app_pwd = input("Enter 16-char Google App Password: ")

    app_pwd = app_pwd.replace(" ", "").strip()
    if len(app_pwd) != 16:
        console.print(
            f"[yellow][!] Note: Received {len(app_pwd)} non-space character(s); "
            "a Google App Password is 16 letters.[/yellow]"
        )
    cached_creds["email"] = email_addr
    cached_creds["password"] = app_pwd
    return email_addr, app_pwd


def _prompt_gmail_query() -> tuple[str, str, int, str]:
    """Prompt the user for Gmail folder, easy IMAP filters, fetch limit, and sort order."""
    console.print("\n[bold cyan]Gmail Folder:[/bold cyan]")
    for key, (label, imap_name) in GMAIL_FOLDERS.items():
        console.print(f"  [bold]{key}.[/bold] {label} [dim]({imap_name})[/dim]")
    console.print("  [bold]6.[/bold] Custom folder")

    f_choice = input("Select folder (1-6, default 1): ").strip() or "1"
    if f_choice in GMAIL_FOLDERS:
        folder = GMAIL_FOLDERS[f_choice][1]
    elif f_choice == "6":
        folder = input("Enter IMAP folder name (default INBOX): ").strip() or "INBOX"
    else:
        folder = "INBOX"

    console.print("\n[bold cyan]Email Filter Mode:[/bold cyan]")
    console.print("  [bold]1.[/bold] All recent emails")
    console.print("  [bold]2.[/bold] Unread emails only")
    console.print("  [bold]3.[/bold] Recent days (e.g., last 7 days)")
    console.print("  [bold]4.[/bold] Filter by sender email/domain")
    console.print("  [bold]5.[/bold] Filter by subject or keyword")
    console.print("  [bold]6.[/bold] Combined filter builder (unread + days + sender + keyword)")
    console.print("  [bold]7.[/bold] Custom raw IMAP query")

    mode = input("Select filter mode (1-7, default 1): ").strip() or "1"
    criteria = "ALL"

    if mode == "2":
        criteria = build_imap_query(unread_only=True)
    elif mode == "3":
        raw_days = input("Fetch emails from last how many days? (default 7): ").strip()
        days = int(raw_days) if raw_days.isdigit() and int(raw_days) > 0 else 7
        criteria = build_imap_query(since_days=days)
    elif mode == "4":
        sender = input("Sender email or domain (e.g. paypal.com): ").strip()
        criteria = build_imap_query(sender=sender)
    elif mode == "5":
        kw = input("Subject or text keyword (e.g. invoice, verify): ").strip()
        criteria = build_imap_query(keyword=kw)
    elif mode == "6":
        unread = (input("Unread only? (y/N): ").strip().lower() == "y")
        raw_days = input("Last N days (leave blank for any): ").strip()
        days = int(raw_days) if raw_days.isdigit() and int(raw_days) > 0 else None
        sender = input("Sender email/domain (leave blank for any): ").strip()
        subject = input("Subject contains (leave blank for any): ").strip()
        keyword = input("Body/text contains (leave blank for any): ").strip()
        criteria = build_imap_query(
            unread_only=unread,
            since_days=days,
            sender=sender,
            subject=subject,
            keyword=keyword,
        )
    elif mode == "7":
        criteria = input("Raw IMAP query (default ALL): ").strip() or "ALL"

    raw_limit = input("How many recent emails to analyze? (1-100, default 10): ").strip()
    try:
        limit = max(1, min(100, int(raw_limit))) if raw_limit else 10
    except ValueError:
        limit = 10

    console.print("\n[bold cyan]Sort Results By:[/bold cyan]")
    console.print("  [bold]1.[/bold] Highest threat score first [dim](default)[/dim]")
    console.print("  [bold]2.[/bold] Newest date first")
    console.print("  [bold]3.[/bold] Oldest date first")
    console.print("  [bold]4.[/bold] Sender (A-Z)")
    console.print("  [bold]5.[/bold] Verdict severity")
    sort_map = {
        "1": "score_desc",
        "2": "date_desc",
        "3": "date_asc",
        "4": "sender",
        "5": "verdict",
    }
    sort_choice = input("Select sort order (1-5, default 1): ").strip() or "1"
    sort_by = sort_map.get(sort_choice, "score_desc")

    return folder, criteria, limit, sort_by


def _describe_active_filters(
    verdicts: set[str] | None = None,
    min_score: int = 0,
    sender_filter: str = "",
    search_text: str = "",
    has_links: bool = False,
    has_attachments: bool = False,
) -> str:
    parts = []
    if verdicts:
        parts.append(f"verdict={','.join(sorted(verdicts))}")
    if min_score > 0:
        parts.append(f"score>={min_score}")
    if sender_filter:
        parts.append(f"sender~'{sender_filter}'")
    if search_text:
        parts.append(f"search~'{search_text}'")
    if has_links:
        parts.append("has_links")
    if has_attachments:
        parts.append("has_attachments")
    return ", ".join(parts)


def _triage_results_interactive(
    all_results: list[dict],
    title: str = "Email Threat Triage Summary",
    initial_sort: str = "score_desc",
) -> None:
    """Interactive post-scan filter, sort, detail inspection, and export loop."""
    sort_by = initial_sort
    verdicts: set[str] | None = None
    min_score = 0
    sender_filter = ""
    search_text = ""
    has_links = False
    has_attachments = False

    while True:
        filtered = filter_results(
            all_results,
            verdicts=verdicts,
            min_score=min_score,
            sender_filter=sender_filter,
            search_text=search_text,
            has_links=has_links,
            has_attachments=has_attachments,
        )
        view = sort_results(filtered, sort_by=sort_by)
        active_desc = _describe_active_filters(
            verdicts, min_score, sender_filter, search_text, has_links, has_attachments
        )

        console.print()
        render_summary_table(
            view,
            title=title,
            sort_by=sort_by,
            active_filters=active_desc,
            total_scanned=len(all_results),
        )

        console.print("\n[bold cyan]Triage Actions:[/bold cyan]")
        console.print("  [bold]#[/bold]   Enter row number (e.g. 1) to inspect full report")
        console.print("  [bold]t[/bold]   Inspect all CRITICAL / SUSPICIOUS reports")
        console.print("  [bold]f[/bold]   Filter results (verdict / score / sender / keyword / links)")
        console.print("  [bold]s[/bold]   Change sort order")
        console.print("  [bold]r[/bold]   Reset filters")
        console.print("  [bold]e[/bold]   Export current view to JSON or CSV")
        console.print("  [bold]b[/bold]   Back to main menu")

        action = input("\nSelect action: ").strip().lower()
        if action in {"b", "back", "q", ""}:
            break

        if action.isdigit():
            idx = int(action)
            if 1 <= idx <= len(view):
                res = view[idx - 1]
                meta = res.get("email_metadata") or {}
                lbl = res.get("file") or meta.get("subject") or f"Email #{idx}"
                render_email_report(res, label=f"[{idx}/{len(view)}] {lbl}")
            else:
                console.print(f"[yellow][!] Enter a number between 1 and {len(view)}.[/yellow]")

        elif action == "t":
            threats = [r for r in view if r.get("verdict") in {"CRITICAL", "SUSPICIOUS"}]
            if not threats:
                console.print("[green]No CRITICAL or SUSPICIOUS emails in the current view.[/green]")
            for idx, r in enumerate(threats, start=1):
                meta = r.get("email_metadata") or {}
                lbl = r.get("file") or meta.get("subject") or f"Threat #{idx}"
                render_email_report(r, label=f"[{idx}/{len(threats)}] {lbl}")

        elif action == "f":
            console.print("\n[bold cyan]Quick Filter Presets:[/bold cyan]")
            console.print("  1. CRITICAL only")
            console.print("  2. CRITICAL + SUSPICIOUS (threats only)")
            console.print("  3. BENIGN only")
            console.print("  4. Minimum threat score")
            console.print("  5. Sender or keyword search")
            console.print("  6. Emails with URLs / attachments")
            fmode = input("Choose filter (1-6): ").strip()
            if fmode == "1":
                verdicts = {"CRITICAL"}
            elif fmode == "2":
                verdicts = {"CRITICAL", "SUSPICIOUS"}
            elif fmode == "3":
                verdicts = {"BENIGN"}
            elif fmode == "4":
                raw_min = input("Minimum threat score (0-100): ").strip()
                if raw_min.isdigit():
                    min_score = max(0, min(100, int(raw_min)))
            elif fmode == "5":
                sender_filter = input("Sender contains (blank to clear): ").strip()
                search_text = input("Subject/findings/URL contains (blank to clear): ").strip()
            elif fmode == "6":
                has_links = input("Only emails with URLs? (y/N): ").strip().lower() == "y"
                has_attachments = input("Only emails with attachments? (y/N): ").strip().lower() == "y"

        elif action == "s":
            console.print("\n[bold cyan]Sort Options:[/bold cyan]")
            console.print("  1. Highest score first (score_desc)")
            console.print("  2. Lowest score first (score_asc)")
            console.print("  3. Newest date first (date_desc)")
            console.print("  4. Oldest date first (date_asc)")
            console.print("  5. Sender (A-Z)")
            console.print("  6. Verdict severity")
            smode = input("Choose sort (1-6): ").strip()
            smap = {
                "1": "score_desc",
                "2": "score_asc",
                "3": "date_desc",
                "4": "date_asc",
                "5": "sender",
                "6": "verdict",
            }
            if smode in smap:
                sort_by = smap[smode]

        elif action == "r":
            verdicts = None
            min_score = 0
            sender_filter = ""
            search_text = ""
            has_links = False
            has_attachments = False

        elif action == "e":
            out_path = input("Export path (e.g. report.json or report.csv): ").strip().strip('"')
            if out_path:
                saved = export_results(view, out_path)
                console.print(f"[green]Exported {len(view)} record(s) to {saved}[/green]")

        else:
            console.print("[yellow][!] Unrecognized triage command.[/yellow]")


def handle_gmail_scan(nlp_model: ThreatIntentClassifier, cached_creds: dict) -> None:
    """Fetch emails directly from Gmail via IMAP and run forensic analysis on each."""
    email_addr, app_pwd = _prompt_gmail_credentials(cached_creds)
    folder, criteria, limit, sort_by = _prompt_gmail_query()

    try:
        with console.status(
            f"[cyan]Connecting to Gmail ({folder}, filter={criteria}, limit={limit})...[/cyan]"
        ):
            messages = fetch_gmail_messages(
                email_address=email_addr,
                app_password=app_pwd,
                folder=folder,
                search_criteria=criteria,
                limit=limit,
            )
    except GmailAuthError as exc:
        cached_creds.clear()
        console.print(f"[bold red][!] Auth Error:[/bold red] {exc}")
        return
    except GmailClientError as exc:
        console.print(f"[bold red][!] Gmail Error:[/bold red] {exc}")
        return

    if not messages:
        console.print("[yellow]No matching emails found.[/yellow]")
        return

    results: list[dict] = []
    with console.status(f"[cyan]Analyzing {len(messages)} email(s)...[/cyan]") as status:
        for idx, msg in enumerate(messages, start=1):
            status.update(f"[cyan]Analyzing email {idx}/{len(messages)}: {msg['subject'][:40]}[/cyan]")
            res = run_analysis(msg["raw_bytes"], nlp_model)
            res["email_metadata"] = {
                "uid": msg["uid"],
                "from": msg["from"],
                "subject": msg["subject"],
                "date": msg["date"],
            }
            results.append(res)

    _triage_results_interactive(
        results,
        title=f"Gmail Scan ({folder} | {criteria})",
        initial_sort=sort_by,
    )


def _analyze_file(
    file_path: str,
    nlp_model: ThreatIntentClassifier,
    json_only: bool = False,
    show_raw: bool = False,
) -> bool:
    if not os.path.isfile(file_path):
        console.print(f"[bold red][!] Error:[/bold red] File '{file_path}' not found.")
        return False
    with open(file_path, "rb") as f:
        raw_bytes = f.read()
    result = run_analysis(raw_bytes, nlp_model)
    _print_result(result, label=os.path.basename(file_path), json_only=json_only, show_raw=show_raw)
    return True


def _collect_eml_files(directory: str, recursive: bool = False) -> list[str]:
    if recursive:
        matches: list[str] = []
        for root, _, files in os.walk(directory):
            for name in files:
                if name.lower().endswith(".eml"):
                    matches.append(os.path.join(root, name))
        return sorted(matches)
    return sorted(glob.glob(os.path.join(directory, "*.eml")))


def _run_interactive(nlp_model: ThreatIntentClassifier) -> None:
    gmail_creds_cache: dict[str, str] = {}

    while True:
        console.print("\n[bold cyan]Choose Input Method:[/bold cyan]")
        console.print("  [bold]1.[/bold] Analyze single .eml file")
        console.print("  [bold]2.[/bold] Scan & triage folder of .eml files")
        console.print("  [bold]3.[/bold] Paste raw email content directly")
        console.print("  [bold]4.[/bold] Scan Gmail Inbox directly (IMAP)")
        console.print("  [bold]5.[/bold] Exit")

        choice = input("\nEnter choice (1-5): ").strip()

        if choice == "1":
            file_path = input("Enter .eml file path: ").strip().strip('"').strip("'")
            _analyze_file(file_path, nlp_model)

        elif choice == "2":
            folder_path = input("Enter folder path (default current folder '.'): ").strip().strip('"') or "."
            if not os.path.isdir(folder_path):
                console.print(f"[bold red][!] Error:[/bold red] Folder '{folder_path}' not found.")
                continue
            eml_files = _collect_eml_files(folder_path)
            if not eml_files:
                console.print(f"[yellow]No .eml files found in '{folder_path}'.[/yellow]")
                continue
            results: list[dict] = []
            with console.status(f"[cyan]Scanning {len(eml_files)} .eml file(s)...[/cyan]") as status:
                for idx, path in enumerate(eml_files, start=1):
                    status.update(f"[cyan]Analyzing {idx}/{len(eml_files)}: {os.path.basename(path)}[/cyan]")
                    with open(path, "rb") as f:
                        res = run_analysis(f.read(), nlp_model)
                    res["file"] = os.path.basename(path)
                    results.append(res)
            _triage_results_interactive(results, title=f"Directory Scan ({folder_path})")

        elif choice == "3":
            console.print("\nPaste the email headers + body below.")
            console.print("[dim](When finished, type '---END---' on a new line and press Enter, or send EOF):[/dim]")

            lines = []
            while True:
                try:
                    line = input()
                except EOFError:
                    break
                if line.strip() in {"---END---", "EOF"}:
                    break
                lines.append(line)

            raw_text = "\n".join(lines)
            if not raw_text.strip():
                console.print("[bold red][!] Error:[/bold red] No email content provided.")
                continue

            raw_bytes = raw_text.encode("utf-8", errors="replace")
            result = run_analysis(raw_bytes, nlp_model)
            _print_result(result, label="Pasted Email")

        elif choice == "4":
            handle_gmail_scan(nlp_model, gmail_creds_cache)

        elif choice == "5":
            console.print("[dim]Exiting.[/dim]")
            sys.exit(0)

        else:
            console.print("[yellow][!] Invalid option. Please enter 1, 2, 3, 4, or 5.[/yellow]")


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Email Forensics & Threat Detection Engine"
    )
    parser.add_argument("-f", "--file", help="Analyze a single .eml file and exit")
    parser.add_argument("-d", "--dir", help="Analyze all .eml files in a directory and exit")
    parser.add_argument("--recursive", action="store_true", help="Recurse subdirectories when using --dir")
    parser.add_argument("--gmail", action="store_true", help="Run non-interactive Gmail scan using .env credentials")
    parser.add_argument("--folder", default="INBOX", help="Gmail IMAP folder (e.g. INBOX, '[Gmail]/Spam')")
    parser.add_argument("--unread", action="store_true", help="Gmail: scan unread (UNSEEN) emails only")
    parser.add_argument("--days", type=int, help="Gmail: scan emails from the last N days")
    parser.add_argument("--sender", default="", help="Filter by sender email/domain (Gmail IMAP & local filter)")
    parser.add_argument("--subject", default="", help="Gmail: filter where Subject contains text")
    parser.add_argument("--query", default="", help="Gmail: raw IMAP search query override")
    parser.add_argument("--limit", type=int, default=10, help="Gmail: max recent emails to fetch (default 10)")
    parser.add_argument("--sort", choices=VALID_SORTS, default="score_desc", help="Sort order (default score_desc)")
    parser.add_argument("--verdict", default="", help="Comma-separated verdicts to keep (e.g. CRITICAL,SUSPICIOUS)")
    parser.add_argument("--min-score", type=int, default=0, help="Minimum threat score (0-100)")
    parser.add_argument("--search", default="", help="Filter results containing text in sender/subject/URLs/reasons")
    parser.add_argument("--has-links", action="store_true", help="Keep only emails containing extracted URLs")
    parser.add_argument("--has-attachments", action="store_true", help="Keep only emails containing attachments")
    parser.add_argument("--export", help="Export filtered & sorted results to a .json or .csv file")
    parser.add_argument("--json", action="store_true", help="Output raw JSON only")
    parser.add_argument("--raw", action="store_true", help="Also print raw JSON below formatted report cards")
    parser.add_argument("--fast", action="store_true", help="Use Stage-1 DistilBERT only (skip Stage-2 refiner)")
    return parser.parse_args(argv)


def _apply_cli_filters_and_output(
    results: list[dict],
    args: argparse.Namespace,
    title: str,
) -> None:
    verdicts = [v for v in args.verdict.split(",") if v.strip()] if args.verdict else None
    filtered = filter_results(
        results,
        verdicts=verdicts,
        min_score=args.min_score,
        sender_filter=args.sender,
        search_text=args.search,
        has_links=args.has_links,
        has_attachments=args.has_attachments,
    )
    ordered = sort_results(filtered, sort_by=args.sort)

    if args.export:
        saved_path = export_results(ordered, args.export)
        if not args.json:
            console.print(f"[green]Exported {len(ordered)} record(s) to {saved_path}[/green]")

    if args.json:
        print(json.dumps(ordered, indent=2))
        return

    active_desc = _describe_active_filters(
        {v.strip().upper() for v in verdicts} if verdicts else None,
        args.min_score,
        args.sender,
        args.search,
        args.has_links,
        args.has_attachments,
    )
    render_summary_table(
        ordered,
        title=title,
        sort_by=args.sort,
        active_filters=active_desc,
        total_scanned=len(results),
    )
    for idx, res in enumerate(ordered, start=1):
        meta = res.get("email_metadata") or {}
        lbl = res.get("file") or meta.get("subject") or f"Email #{idx}"
        render_email_report(res, label=f"[{idx}/{len(ordered)}] {lbl}")
        if args.raw:
            console.print_json(data=res)


if __name__ == "__main__":
    args = _parse_args(sys.argv[1:])

    if not args.json:
        render_banner(fast_mode=args.fast)
        with console.status("[cyan]Loading AI threat detection model...[/cyan]"):
            nlp = ThreatIntentClassifier(enable_stage2=not args.fast)
        console.print("[green]AI engine ready.[/green]")
    else:
        nlp = ThreatIntentClassifier(enable_stage2=not args.fast)

    if args.file:
        ok = _analyze_file(args.file, nlp, json_only=args.json, show_raw=args.raw)
        sys.exit(0 if ok else 1)

    if args.dir:
        eml_files = _collect_eml_files(args.dir, recursive=args.recursive)
        if not eml_files:
            print(f"[!] No .eml files found in '{args.dir}'.", file=sys.stderr)
            sys.exit(1)
        results = []
        for path in eml_files:
            with open(path, "rb") as f:
                res = run_analysis(f.read(), nlp)
            res["file"] = path
            results.append(res)
        _apply_cli_filters_and_output(results, args, title=f"Directory Scan ({args.dir})")
        sys.exit(0)

    if args.gmail:
        email_addr, app_pwd = load_env_credentials()
        if not email_addr or not app_pwd:
            print("[!] Gmail credentials not configured in environment or .env.", file=sys.stderr)
            sys.exit(1)
        criteria = build_imap_query(
            unread_only=args.unread,
            since_days=args.days,
            sender=args.sender,
            subject=args.subject,
            custom_query=args.query,
        )
        try:
            messages = fetch_gmail_messages(
                email_address=email_addr,
                app_password=app_pwd,
                folder=args.folder,
                search_criteria=criteria,
                limit=max(1, min(100, args.limit)),
            )
        except GmailClientError as exc:
            print(f"[!] Gmail error: {exc}", file=sys.stderr)
            sys.exit(1)
        results = []
        for msg in messages:
            res = run_analysis(msg["raw_bytes"], nlp)
            res["email_metadata"] = {
                "uid": msg["uid"],
                "from": msg["from"],
                "subject": msg["subject"],
                "date": msg["date"],
            }
            results.append(res)
        _apply_cli_filters_and_output(results, args, title=f"Gmail Scan ({args.folder} | {criteria})")
        sys.exit(0)

    _run_interactive(nlp)
