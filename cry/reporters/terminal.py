"""Terminal reporting for CRY scan and triage verdicts."""

from collections import Counter
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cry.models import TriagedFinding, Verdict, VerdictReport

console = Console()


def print_verdict_report(
    report: VerdictReport,
    all_findings: bool = False,
    max_detailed_blockers: int = 5,
    max_compact_warnings: int = 10,
    max_false_positives: int = 5,
    show_suppressed: bool = False,
) -> None:
    """Render a comprehensive, developer-friendly terminal report.

    Provides a clean, scannable layout designed for terminal viewports:
    - Headline verdict banner
    - Detailed blocker cards with code snippets and copy-paste replacements
    - Compact, high-density table for advisory warnings (preventing scroll blowout)
    - Grouped summary of remaining warnings when count > 10 (unless all_findings=True)
    - Actionable verdict summary card at the bottom above the shell prompt
    """
    console.print()

    err_count = report.file_errors_count or len(report.file_errors)
    err_phrase = (
        f"{err_count} {'file' if err_count == 1 else 'files'} could not be analyzed"
        if report.file_errors
        else ""
    )

    # 1. Headline Verdict Banner
    if report.verdict == Verdict.DONT_SHIP:
        verdict_badge = "[bold white on red]  DON'T SHIP  [/bold white on red]"
        border_style = "red"
        headline = "[bold red]CRITICAL SECURITY BLOCKERS DETECTED[/bold red]"
    elif report.verdict == Verdict.FIX_FIRST:
        verdict_badge = "[bold black on yellow]  FIX FIRST  [/bold black on yellow]"
        border_style = "yellow"
        headline = "[bold yellow]SECURITY WARNINGS FOUND — FIX BEFORE PRODUCTION[/bold yellow]"
    else:
        verdict_badge = "[bold white on green]  SAFE TO SHIP  [/bold white on green]"
        border_style = "green"
        headline = "[bold green]NO BLOCKERS FOUND — YOUR APP IS SAFE TO SHIP[/bold green]"
    if err_phrase:
        headline += f"\n[bold yellow]Status: {report.verdict.value} ({err_phrase})[/bold yellow]"

    model_info = (
        f"\n[bold]Triage Engine:[/bold] [cyan]{report.model_used}[/cyan]"
        if report.model_used
        else ""
    )
    failover_info = ""
    if report.failover_events:
        failover_info = (
            "\n[bold yellow]⚡ Multi-Model Failover Events:[/bold yellow]\n"
            + "\n".join(
                f"  • [yellow]{ev.provider}[/yellow] ({ev.model}) — Reason: [dim]{ev.reason}[/dim] (Triaged {ev.findings_handled} finding{'s' if ev.findings_handled != 1 else ''})"
                for ev in report.failover_events
            )
        )
    elif report.model_switches:
        failover_info = "\n[bold yellow]⚡ Multi-Model Resilience:[/bold yellow]\n" + "\n".join(
            f"  • [dim yellow]{sw}[/dim yellow]" for sw in report.model_switches
        )

    console.print(
        Panel(
            f"{verdict_badge}  {headline}\n\n"
            f"[bold]Target:[/bold] [cyan]{report.target}[/cyan]{model_info}{failover_info}\n"
            f"[bold]Summary:[/bold] {report.summary}",
            title="CRY Security Verdict",
            border_style=border_style,
        )
    )

    # 2. Blockers Section (Must Fix)
    if report.blockers:
        total_blockers = len(report.blockers)
        remaining_blockers: list[TriagedFinding]
        if all_findings or total_blockers <= max_detailed_blockers:
            detailed_blockers = report.blockers
            remaining_blockers = []
        else:
            detailed_blockers = report.blockers[:max_detailed_blockers]
            remaining_blockers = report.blockers[max_detailed_blockers:]

        console.print()
        table = Table(
            title=f"🚨 Critical Blockers ({total_blockers} issue{'s' if total_blockers != 1 else ''})",
            border_style="red",
            show_lines=True,
            expand=True,
        )
        table.add_column("#", width=3, style="dim")
        table.add_column("Rule & Flaw", style="bold red", width=22)
        table.add_column("Location", style="cyan", width=22)
        table.add_column("Plain-English Explanation & Fix", ratio=1)

        for idx, item in enumerate(detailed_blockers, 1):
            f = item.finding
            loc = f"{f.file_path}:{f.line_start}" if f.file_path else "—"
            cwe_str = f" ({f.cwe_id})" if f.cwe_id else ""
            rule_header = f"{f.title}{cwe_str}\n[dim]Tool: {f.tool}[/dim]"

            details: list[str] = [
                f"[bold]Problem:[/bold] {item.plain_english_explanation}",
            ]
            if f.code_snippet:
                details.append(
                    f"[bold red]🔴 Vulnerable Code:[/bold red]\n[red]   {f.code_snippet}[/red]"
                )

            if item.exploitability_reasoning:
                details.append(
                    f"[bold red]🛡️ Threat Analysis & Attack Vector:[/bold red] {item.exploitability_reasoning}"
                )

            details.append(f"[bold green]💡 How to fix:[/bold green] {item.fix_recommendation}")

            if item.suggested_replacement_code:
                label = (
                    "[bold yellow]🟡 Example (not applicable as-is):[/bold yellow]"
                    if item.replacement_kind == "example"
                    else "[bold green]🟢 Replacement Code:[/bold green]"
                )
                details.append(f"{label}\n[green]   {item.suggested_replacement_code}[/green]")

            table.add_row(str(idx), rule_header, loc, "\n".join(details))

        console.print(table)

        # If there are additional blockers beyond the detailed view
        if remaining_blockers:
            console.print()
            rem_table = Table(
                title=f"🚨 Additional Critical Blockers ({len(remaining_blockers)} more)",
                border_style="red",
                show_lines=True,
                expand=True,
            )
            rem_table.add_column("#", width=3, style="dim")
            rem_table.add_column("Rule & Flaw", style="bold red", width=24)
            rem_table.add_column("Location", style="cyan", width=24)
            rem_table.add_column("Problem & Recommended Fix", ratio=1)

            compact_sub = (
                remaining_blockers[:5]
                if len(remaining_blockers) > 5 and not all_findings
                else remaining_blockers
            )
            for sub_idx, item in enumerate(compact_sub, max_detailed_blockers + 1):
                f = item.finding
                loc = f"{f.file_path}:{f.line_start}" if f.file_path else "—"
                cwe_str = f" ({f.cwe_id})" if f.cwe_id else ""
                desc = item.plain_english_explanation
                if item.fix_recommendation:
                    desc += f"\n[dim green]💡 Fix: {item.fix_recommendation}[/dim green]"
                rem_table.add_row(
                    str(sub_idx),
                    f"{f.title}{cwe_str}\n[dim]{f.tool}[/dim]",
                    loc,
                    desc,
                )
            console.print(rem_table)

            if len(remaining_blockers) > 5 and not all_findings:
                hidden_blockers = len(remaining_blockers) - 5
                console.print(
                    f"[bold red]🚨 ... and {hidden_blockers} more critical blocker{'s' if hidden_blockers != 1 else ''} omitted from terminal.[/bold red]"
                )
                console.print(
                    "[dim]💡 Run with --all or export to -m AUDIT.md / -o report.json for full code diffs for all blockers.[/dim]"
                )

    # 3. Warnings Section (Compact, high-density table to prevent terminal overflow)
    if report.warnings:
        total_warnings = len(report.warnings)
        omitted_warnings: list[TriagedFinding]
        if all_findings or total_warnings <= max_compact_warnings:
            displayed_warnings = report.warnings
            omitted_warnings = []
        else:
            displayed_warnings = report.warnings[:max_compact_warnings]
            omitted_warnings = report.warnings[max_compact_warnings:]

        console.print()
        warn_title = (
            f"⚠️ Warnings & Advisories ({total_warnings} item{'s' if total_warnings != 1 else ''})"
            if not omitted_warnings
            else f"⚠️ Warnings & Advisories (Showing top {len(displayed_warnings)} of {total_warnings})"
        )
        table = Table(
            title=warn_title,
            border_style="yellow",
            show_lines=True,
            expand=True,
        )
        table.add_column("#", width=3, style="dim")
        table.add_column("Issue & Tool", style="bold yellow", width=24)
        table.add_column("Location", style="cyan", width=24)
        table.add_column("Advisory & Recommended Fix", ratio=1)

        for idx, item in enumerate(displayed_warnings, 1):
            f = item.finding
            loc = f"{f.file_path}:{f.line_start}" if f.file_path else "—"
            cwe_str = f" ({f.cwe_id})" if f.cwe_id else ""
            desc = item.plain_english_explanation
            if item.fix_recommendation:
                desc += f"\n[dim green]💡 Fix: {item.fix_recommendation}[/dim green]"

            table.add_row(
                str(idx),
                f"{f.title}{cwe_str}\n[dim]{f.tool}[/dim]",
                loc,
                desc,
            )

        console.print(table)

        # Grouped breakdown for remaining warnings
        if omitted_warnings:
            console.print()
            console.print(
                f"[bold yellow]⚠️  ... and {len(omitted_warnings)} additional advisory warning{'s' if len(omitted_warnings) != 1 else ''} omitted from terminal view:[/bold yellow]"
            )
            counts = Counter(w.finding.title for w in omitted_warnings)
            for title, count in counts.most_common(5):
                console.print(
                    f"   [dim]•[/dim] [yellow]{title}[/yellow] [dim]({count} occurrence{'s' if count != 1 else ''})[/dim]"
                )
            if len(counts) > 5:
                console.print(
                    f"   [dim]• ... and {len(counts) - 5} other advisory categories[/dim]"
                )
            console.print(
                f"[dim]💡 Full vulnerability details, risk analysis & replacement code for all {total_warnings} "
                "warnings are preserved in report exports (-m AUDIT.md or -o report.json). "
                "Run with --all to display all in terminal.[/dim]"
            )

    # 4. Transparent False Positives Section
    if report.likely_false_positives:
        total_fps = len(report.likely_false_positives)
        if all_findings or total_fps <= max_false_positives:
            displayed_fps = report.likely_false_positives
            omitted_fps_count = 0
        else:
            displayed_fps = report.likely_false_positives[:max_false_positives]
            omitted_fps_count = total_fps - max_false_positives

        console.print()
        table = Table(
            title=f"🔍 Likely False Positives ({total_fps} item{'s' if total_fps != 1 else ''} — kept visible for full transparency)",
            border_style="blue",
            show_lines=True,
            expand=True,
        )
        table.add_column("#", width=3, style="dim")
        table.add_column("Flagged Item", style="dim", width=24)
        table.add_column("Location", style="cyan", width=24)
        table.add_column("Why the AI believes this is safe", ratio=1)

        for idx, item in enumerate(displayed_fps, 1):
            f = item.finding
            loc = f"{f.file_path}:{f.line_start}" if f.file_path else "—"
            table.add_row(
                str(idx),
                f"{f.title}\n[dim]{f.tool}[/dim]",
                loc,
                f"[italic]{item.exploitability_reasoning}[/italic]",
            )

        console.print(table)

        if omitted_fps_count > 0:
            console.print(
                f"[dim blue]🔍 ... and {omitted_fps_count} more likely false positive{'s' if omitted_fps_count != 1 else ''} suppressed. "
                "See report export for complete audit log.[/dim blue]"
            )

    # 4b. Suppressed & Baselined Findings Section
    all_suppressed_items = report.suppressed + report.baselined
    if show_suppressed and all_suppressed_items:
        console.print()
        supp_table = Table(
            title=f"📋 Suppressed & Baselined Findings ({len(all_suppressed_items)} item{'s' if len(all_suppressed_items) != 1 else ''})",
            border_style="magenta",
            show_lines=True,
            expand=True,
        )
        supp_table.add_column("#", width=3, style="dim")
        supp_table.add_column("Rule & Flaw", style="bold magenta", width=24)
        supp_table.add_column("Type", style="cyan", width=14)
        supp_table.add_column("Location", style="cyan", width=22)
        supp_table.add_column("Reason", ratio=1)

        for idx, item in enumerate(all_suppressed_items, 1):
            f = item.finding
            loc = f"{f.file_path}:{f.line_start}" if f.file_path else "—"
            stype = "Baseline" if f.is_baselined else "Inline"
            reason = f.suppression_reason or "No reason provided"
            supp_table.add_row(
                str(idx),
                f"{f.title}\n[dim]{f.rule_id}[/dim]",
                stype,
                loc,
                reason,
            )
        console.print(supp_table)
    elif (report.suppressed_count > 0 or report.baselined_count > 0) and not show_suppressed:
        console.print()
        console.print(
            f"[dim]💡 {report.baselined_count} baselined and {report.suppressed_count} inline-suppressed "
            "finding(s) hidden. Run with [bold]--show-suppressed[/bold] to display them with reasons.[/dim]"
        )

    if report.file_errors:
        console.print()
        console.print("[bold yellow]⚠️  Analysis Errors:[/bold yellow]")
        for err in report.file_errors:
            console.print(f"   • [yellow]{err}[/yellow]", soft_wrap=True)

    # 5. Final Sticky Verdict Card (at the bottom, visible above the user prompt)
    console.print()
    b_count = len(report.blockers)
    w_count = len(report.warnings)
    verdict_err_line = (
        f"\n[bold yellow]Verdict: {report.verdict.value} ({err_phrase})[/bold yellow]"
        if err_phrase
        else ""
    )
    if report.verdict == Verdict.DONT_SHIP:
        console.print(
            Panel(
                f"[bold white on red]  FINAL VERDICT: DON'T SHIP  [/bold white on red]  "
                f"[bold red]{b_count} Blocker{'s' if b_count != 1 else ''}, {w_count} Warning{'s' if w_count != 1 else ''}[/bold red]{verdict_err_line}\n\n"
                f"[bold]Action Required:[/bold] Resolve {b_count} critical production blocker{'s' if b_count != 1 else ''} before shipping.\n"
                f"[dim]Tip: Full code diffs & copy-paste replacement code are in -m AUDIT.md or -o report.json.[/dim]",
                border_style="red",
                title="Verdict Summary",
            )
        )
    elif report.verdict == Verdict.FIX_FIRST:
        console.print(
            Panel(
                f"[bold black on yellow]  FINAL VERDICT: FIX FIRST  [/bold black on yellow]  "
                f"[bold yellow]0 Blockers, {w_count} Warning{'s' if w_count != 1 else ''}[/bold yellow]{verdict_err_line}\n\n"
                f"[bold]Action Recommended:[/bold] Review and resolve {w_count} warning{'s' if w_count != 1 else ''} before deploying to production.\n"
                f"[dim]Tip: Advisory details and fix recommendations are in -m AUDIT.md or -o report.json.[/dim]",
                border_style="yellow",
                title="Verdict Summary",
            )
        )
    else:
        console.print(
            Panel(
                "[bold white on green]  FINAL VERDICT: SAFE TO SHIP  [/bold white on green]  "
                f"[bold green]0 Blockers, 0 Warnings[/bold green]{verdict_err_line}\n\n"
                "No production security blockers detected. Your application is safe to ship!",
                border_style="green",
                title="Verdict Summary",
            )
        )

    # 6. Telemetry & Cost Footer
    telemetry_parts = [f"Scanned in {report.scan_duration_seconds:.2f}s"]
    if report.skipped_files_summary:
        telemetry_parts.append(f"Exclusions: {report.skipped_files_summary}")
    if err_phrase:
        telemetry_parts.append(f"Unanalyzed: {err_phrase}")
    usage = report.token_usage
    if usage.total_tokens > 0:
        telemetry_parts.append(
            f"Tokens: {usage.prompt_tokens} prompt + {usage.completion_tokens} completion = {usage.total_tokens} total"
        )
        telemetry_parts.append(f"Est. Cost: ${usage.estimated_cost_usd:.4f}")

    console.print()
    console.print(f"[dim]{'  |  '.join(telemetry_parts)}[/dim]")
    console.print()


def print_network_report(report: Any) -> None:
    """Render a comprehensive network, IP intelligence, and security headers terminal report."""
    console.print()

    if hasattr(report, "discovered_endpoints"):
        print_project_network_report(report)
        return

    if getattr(report, "authorization_token", None):
        console.print(
            Panel(
                f"[bold yellow]⚠️ Target Authorization Required[/bold yellow]\n\n"
                f"{report.error_message}\n\n"
                f"[bold]Verification Token:[/bold] [bold cyan]{report.authorization_token}[/bold cyan]\n\n"
                f"[bold]Choose one of the following methods to prove control:[/bold]\n"
                f"  1. [bold]DNS TXT Record:[/bold] Add a TXT record for '{report.hostname}' with value:\n"
                f"     [cyan]cry-verification={report.authorization_token}[/cyan]\n"
                f"  2. [bold]Well-Known HTTP File:[/bold] Host a plain text file at:\n"
                f"     [cyan]https://{report.hostname}/.well-known/cry-challenge.txt[/cyan]\n"
                f"     containing: [cyan]{report.authorization_token}[/cyan]\n\n"
                f"Once configured, run:\n"
                f"  [bold green]cry net {report.target} --authorize[/bold green]",
                title="CRY Target Authorization Gate",
                border_style="yellow",
            )
        )
        return

    if report.error_message:
        console.print(
            Panel(
                f"[bold red]Network Audit Blocked[/bold red]\n\n{report.error_message}",
                title="CRY Network & IP Intelligence",
                border_style="red",
            )
        )
        return

    # 1. Headline Score Banner
    grade = report.security_score
    if getattr(report, "service_offline", False):
        grade_color = "yellow"
        badge = "[bold white on dark_orange]  STATUS: SERVICE OFFLINE  [/bold white on dark_orange]"
    else:
        grade_color = (
            "green" if grade in ("A+", "A") else ("yellow" if grade in ("B", "C") else "red")
        )
        badge = f"[bold white on {grade_color}]  OBSERVED GRADE: {grade}  [/bold white on {grade_color}]"
    auth_badge = (
        f"  [dim]| Auth: {report.authorization_status}[/dim]"
        if getattr(report, "authorization_status", None)
        else ""
    )
    banner_text = [
        f"{badge}  [bold {grade_color}]NETWORK DEFENSE & HOST OBSERVABILITY[/bold {grade_color}]{auth_badge}\n",
        f"[bold]Target:[/bold] [cyan]{report.target}[/cyan] (Resolved Host: {report.hostname})",
    ]
    if getattr(report, "service_offline", False) and getattr(
        report, "service_offline_message", None
    ):
        banner_text.append(f"\n[bold yellow]⚠️ {report.service_offline_message}[/bold yellow]")
    if getattr(report, "is_deep", False):
        banner_text.append(
            "[bold cyan]Mode:[/bold cyan] Deep Active Scan (Extended Ports & Protocols)"
        )
    if getattr(report, "waf_or_cdn", None):
        banner_text.append(
            f"[bold dim]Edge Ingress / CDN:[/bold dim] {report.waf_or_cdn} [dim](Informational)[/dim]"
        )
    if report.ssrf_risk_warning:
        if (
            getattr(report, "authorization_status", None) == "AUTHORIZED_LOCAL"
            and report.is_private_ip
            and not getattr(report, "is_metadata_ip", False)
        ):
            banner_text.append(
                f"\n[bold cyan]ℹ️ Scope: Authorized Local Development Target ({report.hostname})[/bold cyan]"
            )
        else:
            banner_text.append(f"\n[bold red]🚨 ALERT: {report.ssrf_risk_warning}[/bold red]")

    console.print(
        Panel(
            "\n".join(banner_text),
            title="CRY Network & Host Intelligence",
            border_style=grade_color,
        )
    )

    # 1.5 Database Exposure Critical Alert
    db_exposures = getattr(report, "database_exposures_count", 0)
    if db_exposures > 0:
        console.print(
            Panel(
                f"[bold white on red]  CRITICAL SECURITY ALERT  [/bold white on red]\n\n"
                f"[bold red]Detected {db_exposures} database / cache port(s) directly exposed on public routable internet![/bold red]\n"
                "[yellow]Database services should never listen on public interfaces. Restrict ingress via firewall / VPC security groups immediately.[/yellow]",
                border_style="red",
            )
        )

    # 2. IP & DNS Resolution Table
    ip_table = Table(
        title="🌐 IP Resolution & DNS Intelligence",
        border_style="cyan",
        show_lines=True,
        expand=True,
    )
    ip_table.add_column("Record Type", style="bold", width=20)
    ip_table.add_column("Resolved Value", style="cyan")
    ip_table.add_column("Security Context", style="dim")

    ipv4_str = ", ".join(report.ipv4_addresses) if report.ipv4_addresses else "None detected"
    ipv4_ctx = (
        "[red]Private RFC-1918 / Loopback[/red]"
        if report.is_private_ip
        else (
            "[red]Cloud IMDS Metadata[/red]"
            if report.is_metadata_ip
            else "[green]Public Routable Internet[/green]"
        )
    )
    ip_table.add_row("IPv4 (A)", ipv4_str, ipv4_ctx)

    ipv6_str = ", ".join(report.ipv6_addresses) if report.ipv6_addresses else "None detected"
    ip_table.add_row(
        "IPv6 (AAAA)",
        ipv6_str,
        "[dim]IPv6 Dual-Stack Support[/dim]"
        if report.ipv6_addresses
        else "[yellow]No IPv6 record[/yellow]",
    )

    ptr_str = report.reverse_dns or "No PTR record found"
    ip_table.add_row(
        "Reverse DNS (PTR)",
        ptr_str,
        "[green]Verified Canonical Host[/green]"
        if report.reverse_dns
        else "[dim]Unmapped PTR[/dim]",
    )

    console.print(ip_table)

    # 2.5 Port Reachability Table
    ports_checked = getattr(report, "ports_checked", [])
    if ports_checked:
        port_table = Table(
            title=f"🔌 Port Reachability & Service Exposure ({len(ports_checked)} probed)",
            border_style="magenta",
            show_lines=True,
            expand=True,
        )
        port_table.add_column("Port", style="bold", width=10)
        port_table.add_column("Service", width=22)
        port_table.add_column("Status", width=14)
        port_table.add_column("Exposure & Risk Context", ratio=1)

        for pr in ports_checked:
            if pr.status == "OPEN":
                status_style = "[bold green]OPEN[/bold green]"
            elif pr.status == "CLOSED":
                status_style = "[dim]CLOSED[/dim]"
            else:
                status_style = "[yellow]FILTERED[/yellow]"

            if pr.severity == "CRITICAL":
                context_str = (
                    f"[bold red]CRITICAL: {pr.note or 'Exposed database on public IP!'}[/bold red]"
                )
            elif pr.severity == "HIGH":
                context_str = f"[bold yellow]HIGH RISK: {pr.note}[/bold yellow]"
            elif pr.status == "OPEN":
                context_str = f"[green]Reachable ({pr.service})[/green]"
            else:
                context_str = "[dim]Unreachable or blocked by firewall[/dim]"

            port_table.add_row(str(pr.port), pr.service, status_style, context_str)

        console.print(port_table)

    # 3. SSL/TLS Certificate Table
    if report.ssl_info:
        ssl_info = report.ssl_info
        ssl_color = (
            "red"
            if (ssl_info.is_expired or ssl_info.days_remaining < 7)
            else ("yellow" if ssl_info.days_remaining < 30 else "green")
        )
        ssl_status = (
            "[red]EXPIRED[/red]"
            if ssl_info.is_expired
            else f"[{ssl_color}]VALID ({ssl_info.days_remaining} days left)[/{ssl_color}]"
        )

        tls_table = Table(
            title="🔒 SSL/TLS Certificate & Transport Security",
            border_style=ssl_color,
            show_lines=True,
            expand=True,
        )
        tls_table.add_column("Property", style="bold", width=20)
        tls_table.add_column("Value", style="cyan")
        tls_table.add_column("Status / Risk", style="dim")

        tls_table.add_row("Certificate Status", ssl_status, f"Expires: {ssl_info.valid_to}")
        tls_table.add_row("Issuer Authority", ssl_info.issuer, "Trusted CA Hierarchy")
        tls_table.add_row("Subject CN", ssl_info.subject, "Domain Name Match")
        tls_table.add_row(
            "TLS Protocol",
            ssl_info.tls_version,
            "[green]Modern Transport Protocol[/green]"
            if "1.3" in ssl_info.tls_version or "1.2" in ssl_info.tls_version
            else "[red]Deprecated Protocol[/red]",
        )

        cipher_display = ssl_info.cipher_suite
        if getattr(ssl_info, "weak_ciphers", None):
            cipher_display += (
                f" [bold red](WEAK CIPHER: {', '.join(ssl_info.weak_ciphers)})[/bold red]"
            )
        tls_table.add_row("Cipher Suite", cipher_display, "Negotiated Cipher Suite")

        if getattr(ssl_info, "legacy_protocols_supported", None):
            tls_table.add_row(
                "Legacy Protocols",
                f"[bold red]{', '.join(ssl_info.legacy_protocols_supported)}[/bold red]",
                "[red]HIGH RISK: Deprecated TLS 1.0/1.1 accepted[/red]",
            )

        if getattr(ssl_info, "platform_limitation_note", None):
            tls_table.add_row(
                "Platform Note",
                "[dim]OpenSSL SECLEVEL Limitation[/dim]",
                f"[dim]{ssl_info.platform_limitation_note}[/dim]",
            )

        console.print(tls_table)

    # 4. HTTP Security Headers Table
    if getattr(report, "service_offline", False):
        console.print(
            Panel(
                "[yellow]Target web service is offline or unreachable on the probed port.[/yellow]\n"
                "[dim]Start your web server and rerun the command to audit HTTP security headers and defenses.[/dim]",
                title="🛡️ HTTP Defense-in-Depth Security Headers",
                border_style="yellow",
            )
        )
    elif report.security_headers:
        hdr_table = Table(
            title="🛡️ HTTP Defense-in-Depth Security Headers",
            border_style="blue",
            show_lines=True,
            expand=True,
        )
        hdr_table.add_column("Security Header", style="bold", width=26)
        hdr_table.add_column("Status", width=14)
        hdr_table.add_column("Current Value or Recommended Action", ratio=1)

        for h in report.security_headers:
            status_badge = "[green]✓ PRESENT[/green]" if h.present else "[red]✗ MISSING[/red]"
            val_or_rec = (
                f"[green]{h.value}[/green]" if h.present else f"[yellow]{h.recommendation}[/yellow]"
            )
            hdr_table.add_row(h.name, status_badge, val_or_rec)

        console.print(hdr_table)

    # 5. Non-Certifying Observability Disclaimer
    console.print(
        Panel(
            "[dim]ℹ️ [bold]CRY Observability Assurance:[/bold] Reported indicators reflect technical observations "
            "obtained from authorized active probes. CRY reports observed technical attributes only and never declares "
            "a host or application 'secure' or free of vulnerabilities.[/dim]",
            border_style="dim",
        )
    )
    console.print()


def print_project_network_report(report: Any) -> None:
    """Render comprehensive project-wide network footprint and IP discovery report."""
    console.print()
    alert_color = "red" if report.ssrf_risks_count > 0 else "green"
    badge = (
        "[bold white on red]  SSRF ALERT  [/bold white on red]"
        if report.ssrf_risks_count > 0
        else "[bold white on green]  NETWORK POSTURE OK  [/bold white on green]"
    )

    mode_label = (
        "PASSIVE FOOTPRINT (Zero Network Packets Dispatched)"
        if getattr(report, "is_passive", True)
        else "LIVE NETWORK AUDIT (Active DNS/SSL Probes)"
    )

    banner_text = [
        f"{badge}  [bold {alert_color}]PROJECT NETWORK & IP FOOTPRINT AUDIT[/bold {alert_color}]\n",
        f"[bold]Project Target:[/bold] [cyan]{report.project_dir}[/cyan]",
        f"[bold]Scan Mode:[/bold] {mode_label}",
        f"[bold]Endpoints Discovered:[/bold] {report.total_endpoints_found} declared targets | [bold yellow]{report.private_ips_count} internal/private[/bold yellow] | [bold red]{report.ssrf_risks_count} SSRF risks[/bold red]",
    ]

    console.print(
        Panel(
            "\n".join(banner_text),
            title="CRY Project Network Footprint",
            border_style=alert_color,
        )
    )

    # 1. Internal & Sensitive Network Scope Endpoints (RFC-1918, Loopback, Link-Local, Cloud Metadata)
    internal_list = getattr(
        report,
        "internal_endpoints",
        [
            ep
            for ep in report.discovered_endpoints
            if ep.is_internal or ep.is_private or ep.is_metadata
        ],
    )
    if internal_list:
        table_int = Table(
            title=f"🔒 Internal & Sensitive Network Scope ({len(internal_list)} endpoint{'s' if len(internal_list) != 1 else ''})",
            border_style="yellow",
            show_lines=True,
            expand=True,
        )
        table_int.add_column("Endpoint / Reference", style="bold cyan", width=30)
        table_int.add_column("Normalized IP", width=18)
        table_int.add_column("Security Scope", width=22)
        table_int.add_column("Source Location", width=26, style="dim")
        table_int.add_column("SSRF / Risk Warning", ratio=1)

        for ep in internal_list:
            ip_display = ep.normalized_ip or (
                ", ".join(ep.resolved_ips) if ep.resolved_ips else "N/A"
            )
            ctx = (
                f"[yellow]{ep.security_scope}[/yellow]"
                if "Public" not in ep.security_scope
                else "[green]Public Routable[/green]"
            )
            if ep.is_metadata:
                ctx = "[bold red]Cloud Metadata (IMDS)[/bold red]"
            warn = (
                f"[bold red]🚨 {ep.ssrf_warning}[/bold red]"
                if ep.ssrf_warning
                else "[dim]Internal service[/dim]"
            )
            loc = f"{ep.source_file}:{ep.line_number}"
            table_int.add_row(ep.raw_reference[:35], ip_display, ctx, loc, warn)

        console.print(table_int)
        console.print()

    # 2. External Public Scope Endpoints
    external_list = getattr(
        report,
        "external_endpoints",
        [
            ep
            for ep in report.discovered_endpoints
            if not (ep.is_internal or ep.is_private or ep.is_metadata)
        ],
    )
    if external_list:
        table_ext = Table(
            title=f"🌐 External Public Scope ({len(external_list)} endpoint{'s' if len(external_list) != 1 else ''})",
            border_style="cyan",
            show_lines=True,
            expand=True,
        )
        table_ext.add_column("Endpoint / Reference", style="bold cyan", width=35)
        table_ext.add_column("Host / Target", width=25)
        table_ext.add_column("Security Scope", width=20)
        table_ext.add_column("Source Location", style="dim", ratio=1)

        for ep in external_list:
            loc = f"{ep.source_file}:{ep.line_number}"
            table_ext.add_row(
                ep.raw_reference[:40], ep.host, f"[green]{ep.security_scope}[/green]", loc
            )

        console.print(table_ext)

    if not report.discovered_endpoints:
        console.print(
            "[dim]No hardcoded network endpoints or external IP addresses found in project files.[/dim]"
        )

    console.print()


def print_benchmark_scorecard(card: Any) -> None:
    """Render an individual AI model benchmark scorecard."""
    console.print()
    table = Table(
        title=f"📊 CRY Model Benchmark Scorecard: {card.model_name}",
        border_style="cyan",
        expand=True,
    )
    table.add_column("Evaluation Metric", style="bold", width=30)
    table.add_column("Score / Count", style="bold", width=20)
    table.add_column("Target Expectation", style="dim")

    table.add_row("Model Name", f"[cyan]{card.model_name}[/cyan]", "Tested Architecture")
    table.add_row("Provider Endpoint", card.provider_endpoint, "Inference Gateway")
    table.add_row("Total Ground-Truth Cases", str(card.total_cases), "-")
    table.add_row(
        "True Positives (Caught Bugs)",
        f"[green]{card.true_positives}[/green]",
        "Higher is better",
    )
    table.add_row(
        "True Negatives (Safe Code Passed)",
        f"[green]{card.true_negatives}[/green]",
        "Higher is better",
    )
    table.add_row(
        "False Positives (Noisy Alarms)",
        f"[yellow]{card.false_positives}[/yellow]",
        "Aim for 0",
    )

    fn_style = "[bold red]" if card.false_negatives > 0 else "[green]"
    table.add_row(
        "False Negatives (Missed Vulnerabilities)",
        f"{fn_style}{card.false_negatives}[/]",
        "[bold red]MUST BE 0[/bold red]",
    )

    table.add_row("Precision", f"{card.precision:.2%}", "Higher is better (> 85%)")
    table.add_row("Recall (Sensitivity)", f"{card.recall:.2%}", "Must be > 95%")
    table.add_row("F1 Score", f"{card.f1_score:.2%}", "Must be > 90%")
    table.add_row("Inference Latency", f"{card.latency_seconds:.2f}s", "Fast triage turnaround")
    if hasattr(card, "actionable_patch_rate") and card.actionable_patch_rate > 0:
        table.add_row(
            "Actionable Patch Rate",
            f"{card.actionable_patch_rate:.1%}",
            "Valid replacement code provided",
        )
    table.add_row(
        "Token Usage & Cost",
        f"{card.token_usage.total_tokens} tokens (${card.token_usage.estimated_cost_usd:.4f})",
        "Cost efficiency",
    )

    console.print(table)
    console.print()


def print_model_comparison_table(leaderboard: Any) -> None:
    """Render side-by-side comparative leaderboard for multiple evaluated models."""
    console.print()
    table = Table(
        title="🏆 AI Security Model Leaderboard & Comparison",
        border_style="magenta",
        expand=True,
    )
    table.add_column("Model Identifier", style="bold cyan")
    table.add_column("Precision", justify="center")
    table.add_column("Recall", justify="center")
    table.add_column("F1 Score", justify="center")
    table.add_column("False Negatives", justify="center")
    table.add_column("Latency", justify="center")
    table.add_column("Est. Cost", justify="center")

    for card in leaderboard.scorecards:
        fn_text = (
            f"[bold red]{card.false_negatives}[/bold red]"
            if card.false_negatives > 0
            else "[bold green]0[/bold green]"
        )
        f1_color = "green" if card.f1_score >= 0.9 else "yellow"
        table.add_row(
            card.model_name,
            f"{card.precision:.1%}",
            f"{card.recall:.1%}",
            f"[{f1_color}]{card.f1_score:.1%}[/{f1_color}]",
            fn_text,
            f"{card.latency_seconds:.2f}s",
            f"${card.token_usage.estimated_cost_usd:.4f}",
        )

    console.print(table)

    if hasattr(leaderboard, "get_recommendation"):
        rec = leaderboard.get_recommendation()
        if rec:
            reasons_text = "\n".join(f"  • {r}" for r in rec["reasons"])
            rec_content = (
                f"[bold green]⭐ Recommended Model:[/bold green] [bold cyan]{rec['winner_model']}[/bold cyan]\n"
                f"[dim]Why:[/dim]\n{reasons_text}\n\n"
                f"[dim]Quick Setup:[/dim] Run [bold]cry configure[/bold] or set [cyan]LLM_MODEL={rec['winner_model']}[/cyan] in your .env"
            )
            console.print(
                Panel(
                    rec_content,
                    title="🎯 Optimal Model Recommendation",
                    border_style="green",
                    expand=True,
                )
            )

    console.print()
