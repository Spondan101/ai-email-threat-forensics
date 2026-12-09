from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

console = Console()

VERDICT_STYLES = {
    "CRITICAL": "bold white on red",
    "SUSPICIOUS": "bold black on yellow",
    "BENIGN": "bold white on green",
}

VERDICT_BORDER_STYLES = {
    "CRITICAL": "red",
    "SUSPICIOUS": "yellow",
    "BENIGN": "green",
}


def _truncate(value: str, max_len: int) -> str:
    text = (value or "").replace("\r", " ").replace("\n", " ").strip()
    if len(text) <= max_len:
        return text
    return text[: max(0, max_len - 3)] + "..."


def _threat_meter(score: int, width: int = 20) -> Text:
    clamped = max(0, min(100, int(score)))
    filled = round((clamped / 100) * width)
    bar = "#" * filled + "-" * (width - filled)
    color = "red" if clamped >= 70 else ("yellow" if clamped >= 40 else "green")
    txt = Text()
    txt.append("[", style="dim")
    txt.append(bar, style=f"bold {color}")
    txt.append(f"] {clamped}/100", style=f"bold {color}")
    return txt


def _auth_badge(label: str, status: str) -> Text:
    st = (status or "absent").lower()
    txt = Text(f"{label}:")
    if st == "pass":
        txt.append("PASS", style="bold green")
    elif st in {"fail", "softfail", "permerror"}:
        txt.append(st.upper(), style="bold red")
    elif st in {"none", "absent", "neutral", "temperror"}:
        txt.append(st.upper(), style="yellow")
    else:
        txt.append(st.upper(), style="dim")
    return txt


def render_banner(fast_mode: bool = False, target_console: Console | None = None) -> None:
    out = target_console or console
    mode_label = (
        "Fast Mode (Stage-1 DistilBERT)"
        if fast_mode
        else "Two-Stage Cascade (DistilBERT + DeBERTa-xsmall)"
    )
    body = Text()
    body.append("Email Forensics & Threat Detection Engine\n", style="bold cyan")
    body.append("AI Engine: ", style="dim")
    body.append(mode_label, style="bold white")
    out.print(Panel(body, border_style="cyan", box=box.ROUNDED, padding=(0, 2)))


def render_summary_table(
    results: list[dict],
    title: str = "Email Threat Triage Summary",
    sort_by: str = "score_desc",
    active_filters: str = "",
    total_scanned: int | None = None,
    target_console: Console | None = None,
) -> None:
    out = target_console or console

    counts = {"CRITICAL": 0, "SUSPICIOUS": 0, "BENIGN": 0}
    for r in results:
        v = str(r.get("verdict", "")).upper()
        if v in counts:
            counts[v] += 1

    header_text = Text()
    header_text.append(f"Showing {len(results)}", style="bold white")
    if total_scanned is not None and total_scanned != len(results):
        header_text.append(f" of {total_scanned}", style="dim")
    header_text.append(" email(s)   |   ")
    header_text.append(f"CRITICAL: {counts['CRITICAL']}", style="bold red")
    header_text.append("  |  ")
    header_text.append(f"SUSPICIOUS: {counts['SUSPICIOUS']}", style="bold yellow")
    header_text.append("  |  ")
    header_text.append(f"BENIGN: {counts['BENIGN']}", style="bold green")
    header_text.append(f"   |   Sort: {sort_by}", style="cyan")
    if active_filters:
        header_text.append(f"   |   Filters: {active_filters}", style="magenta")

    table = Table(
        title=title,
        caption=header_text,
        box=box.ROUNDED,
        show_lines=False,
        header_style="bold cyan",
        expand=True,
    )
    table.add_column("#", justify="right", style="dim", width=3, no_wrap=True)
    table.add_column("Verdict", justify="center", width=11, no_wrap=True)
    table.add_column("Score", justify="right", width=7, no_wrap=True)
    table.add_column("From", style="white", ratio=2, min_width=16, no_wrap=True, overflow="ellipsis")
    table.add_column("Subject", style="white", ratio=3, min_width=18, no_wrap=True, overflow="ellipsis")
    table.add_column("Auth", justify="center", width=6, no_wrap=True)
    table.add_column("Lead Signal", ratio=3, min_width=18, no_wrap=True, overflow="ellipsis")

    for idx, res in enumerate(results, start=1):
        verdict = str(res.get("verdict", "BENIGN")).upper()
        score = int(res.get("threat_score", 0))
        headers = res.get("headers") or {}
        meta = res.get("email_metadata") or {}
        auth = res.get("auth_summary") or {}
        intent = res.get("intent_analysis") or {}
        reasons = res.get("reasons") or []

        from_disp = meta.get("from") or headers.get("from_address") or headers.get("from") or "(unknown)"
        subj = meta.get("subject") or headers.get("subject") or res.get("file") or "(no subject)"

        auth_compact = Text()
        for idx_a, key in enumerate(("spf", "dkim", "dmarc")):
            if idx_a:
                auth_compact.append("/")
            val = str(auth.get(key, "absent")).lower()
            if val == "pass":
                auth_compact.append("P", style="bold green")
            elif val in {"fail", "softfail", "permerror"}:
                auth_compact.append("F", style="bold red")
            else:
                auth_compact.append("-", style="dim")

        top_signal = reasons[0] if reasons else str(intent.get("top_intent", ""))
        score_color = "red" if score >= 70 else ("yellow" if score >= 40 else "green")

        table.add_row(
            str(idx),
            Text(f" {verdict} ", style=VERDICT_STYLES.get(verdict, "bold")),
            Text(f"{score}/100", style=f"bold {score_color}"),
            _truncate(from_disp, 34),
            _truncate(subj, 46),
            auth_compact,
            _truncate(top_signal, 50),
        )

    out.print(table)


def render_email_report(
    result: dict,
    label: str | None = None,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    verdict = str(result.get("verdict", "BENIGN")).upper()
    score = int(result.get("threat_score", 0))
    border = VERDICT_BORDER_STYLES.get(verdict, "white")
    headers = result.get("headers") or {}
    meta = result.get("email_metadata") or {}
    auth = result.get("auth_summary") or {}
    intent = result.get("intent_analysis") or {}
    breakdown = result.get("score_breakdown") or {}
    reasons = result.get("reasons") or []
    urls = result.get("urls") or []
    attachments = result.get("attachments") or []
    geo_hops = result.get("geo_hops") or []

    sections = []

    # 1. Verdict & Threat Score bar
    top_line = Text()
    top_line.append(f" {verdict} ", style=VERDICT_STYLES.get(verdict, "bold"))
    top_line.append("   Threat Score: ")
    top_line.append_text(_threat_meter(score))
    if breakdown:
        chips = ", ".join(f"{k}: +{v}" for k, v in breakdown.items())
        top_line.append(f"   ({chips})", style="dim")
    sections.append(top_line)

    # 2. Metadata & Authentication Grid
    info_grid = Table(box=None, show_header=False, padding=(0, 1), expand=True)
    info_grid.add_column("Field", style="bold cyan", width=13, no_wrap=True)
    info_grid.add_column("Value", style="white")

    from_val = meta.get("from") or headers.get("from") or "(unknown)"
    subj_val = meta.get("subject") or headers.get("subject") or "(none)"
    date_val = meta.get("date") or headers.get("date") or "(none)"
    to_val = ", ".join(headers.get("to") or []) or "(none)"
    reply_val = headers.get("reply_to") or "(same / none)"

    auth_line = Text()
    auth_line.append_text(_auth_badge("SPF", auth.get("spf", "absent")))
    auth_line.append("   ")
    auth_line.append_text(_auth_badge("DKIM", auth.get("dkim", "absent")))
    auth_line.append("   ")
    auth_line.append_text(_auth_badge("DMARC", auth.get("dmarc", "absent")))

    info_grid.add_row("From", from_val)
    info_grid.add_row("Reply-To", reply_val)
    info_grid.add_row("To", to_val)
    info_grid.add_row("Subject", subj_val)
    info_grid.add_row("Date", date_val)
    info_grid.add_row("Auth", auth_line)
    info_grid.add_row("SHA-256", Text(result.get("forensic_hash", ""), style="dim"))
    sections.append(info_grid)

    # 3. Key Findings
    findings_text = Text()
    findings_text.append("Key Findings:\n", style="bold cyan")
    if reasons:
        bullet_style = "red" if verdict == "CRITICAL" else ("yellow" if verdict == "SUSPICIOUS" else "white")
        for r in reasons:
            findings_text.append("  * ", style=f"bold {bullet_style}")
            findings_text.append(f"{r}\n", style="white")
    else:
        findings_text.append("  * No suspicious heuristic or authentication indicators detected.\n", style="green")
    sections.append(findings_text)

    # 4. AI Intent Analysis
    ai_text = Text()
    ai_text.append("AI Intent: ", style="bold cyan")
    ai_text.append(str(intent.get("top_intent", "unknown")), style="bold white")
    conf = float(intent.get("confidence", 0.0) or 0.0)
    ai_text.append(f" ({conf:.1%})", style="cyan")
    if intent.get("model"):
        ai_text.append(f"   |   Model: {intent['model']}", style="dim")
    if "stage2" in intent:
        s2 = intent["stage2"]
        if s2.get("downgraded_false_positive"):
            ai_text.append("\n  Stage-2 Guard: Downgraded clean-auth newsletter false positive", style="green")
        else:
            ai_text.append(
                f"\n  Stage-2 Refiner: {s2.get('top_intent')} ({float(s2.get('confidence', 0.0)):.1%})",
                style="dim",
            )
    sections.append(ai_text)

    # Full list of all scored intents (Stage 2 6-intent breakdown if available, else Stage 1 scores)
    s2_scores = (intent.get("stage2") or {}).get("all_scores") or {}
    s1_scores = intent.get("stage1_scores") or intent.get("all_scores") or {}
    display_scores = s2_scores or s1_scores
    if display_scores:
        intent_table = Table(
            title="AI Intent Breakdown (All Classes)" if s2_scores else "AI Classifier Scores (All Classes)",
            box=box.SIMPLE,
            header_style="bold cyan",
            expand=True,
        )
        intent_table.add_column("Intent Label", ratio=3)
        intent_table.add_column("Score", justify="right", width=8)
        intent_table.add_column("Confidence Bar", width=22)
        for lbl, prob in sorted(display_scores.items(), key=lambda kv: float(kv[1]), reverse=True):
            p = max(0.0, min(1.0, float(prob)))
            filled = round(p * 16)
            bar = "#" * filled + "-" * (16 - filled)
            is_benign_lbl = lbl in {
                "marketing promotion or newsletter",
                "routine business communication",
                "legitimate_email",
                "legitimate_url",
            }
            bar_color = "green" if is_benign_lbl else ("red" if p >= 0.45 else "yellow")
            intent_table.add_row(
                Text(lbl, style="bold white" if p >= 0.40 else "white"),
                Text(f"{p:.1%}", style=f"bold {bar_color}"),
                Text(f"[{bar}]", style=bar_color),
            )
        if s2_scores and s1_scores:
            s1_summary = ", ".join(f"{k}: {float(v):.1%}" for k, v in s1_scores.items())
            intent_table.caption = Text(f"Stage-1 DistilBERT: {s1_summary}", style="dim")
        sections.append(intent_table)

    # 5. URLs table (if present)
    if urls:
        url_table = Table(title="Extracted URLs", box=box.SIMPLE, header_style="bold cyan", expand=True)
        url_table.add_column("URL", ratio=3, overflow="fold")
        url_table.add_column("Risk Flags", ratio=2)
        for u in urls:
            flags = u.get("flags") or []
            flag_txt = Text(", ".join(flags), style="bold red") if flags else Text("none", style="green")
            url_table.add_row(u.get("url", ""), flag_txt)
        sections.append(url_table)

    # 6. Attachments table (if present)
    if attachments:
        att_table = Table(title="Attachments", box=box.SIMPLE, header_style="bold cyan", expand=True)
        att_table.add_column("Filename", ratio=2)
        att_table.add_column("Type", ratio=2)
        att_table.add_column("Size", justify="right", width=10)
        att_table.add_column("Risk", justify="center", width=10)
        for att in attachments:
            is_risky = bool(att.get("risky"))
            att_table.add_row(
                att.get("filename", ""),
                att.get("content_type", ""),
                f"{att.get('size_bytes', 0)} B",
                Text("RISKY", style="bold red") if is_risky else Text("OK", style="green"),
            )
        sections.append(att_table)

    # 7. Network Hops (if present)
    if geo_hops:
        hop_table = Table(title="Network Route (Origin -> Recipient)", box=box.SIMPLE, header_style="bold cyan", expand=True)
        hop_table.add_column("Hop", justify="right", width=4)
        hop_table.add_column("IP Address", width=18)
        hop_table.add_column("Location", ratio=2)
        hop_table.add_column("ISP / ASN", ratio=2)
        hop_table.add_column("Status", width=18)
        for idx, hop in enumerate(geo_hops, start=1):
            st = str(hop.get("status", ""))
            loc_parts = [p for p in (hop.get("city"), hop.get("country")) if p]
            loc = ", ".join(loc_parts) if loc_parts else "-"
            isp = hop.get("as") or hop.get("isp") or "-"
            st_style = "green" if st == "success" else "yellow"
            hop_table.add_row(
                str(idx),
                str(hop.get("ip", "")),
                loc,
                _truncate(isp, 40),
                Text(st, style=st_style),
            )
        sections.append(hop_table)

    panel_title = f"[bold]{label}[/bold]" if label else "[bold]Forensic Email Report[/bold]"
    out.print(Panel(Group(*sections), title=panel_title, border_style=border, box=box.ROUNDED, padding=(1, 2)))
