"""
APKRadar — APK compliance auditor.
GDPR art. 5, 6, 9 and 46 — tracker detection, permissions analysis.
Art. 9 is cited only for the permissions it can apply to; see law_checker.
Requires: mailradar + cookieradar
"""
import asyncio
import contextlib
import os
import pathlib
import re
import socket
import ssl
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import typer
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from apkradar import __version__

# The store `search` asks unless told otherwise. Imported rather than repeated:
# the option's default and the lookup's default have to be the same store, or the
# result names one shop and came from another.
from apkradar.search_cmd import DEFAULT_COUNTRY, DEFAULT_LANG


def enable_utf8_output() -> None:
    """Make stdout and stderr accept characters the console cannot encode.

    On Windows the console code page is cp1252, and Python encodes output with
    it: the first emoji — the one in this CLI's own help text — ended the
    program with UnicodeEncodeError before any command had run. It was never
    the command failing, only the printing of its output.

    errors="replace" rather than "strict": a glyph the terminal cannot show
    should come out as a question mark, never as a traceback.

    Streams that cannot be reconfigured are left alone. pytest's capture and
    anything wrapping a pipe are not TextIOWrapper, and replacing them would
    break whatever is reading them; a cosmetic setting is not worth raising
    over, so this gives up quietly.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        encoding = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if encoding == "utf8":
            continue
        with contextlib.suppress(ValueError, OSError):
            reconfigure(encoding="utf-8", errors="replace")

enable_utf8_output()


app = typer.Typer(
    name="apkradar",
    help="📱 APK compliance auditor — GDPR",
    add_completion=False,
)

console = Console()


@contextlib.contextmanager
def _status(message: str):
    """console.status(), flushing the streams before the spinner stops.

    While the spinner runs, Rich replaces sys.stdout and sys.stderr with a
    FileProxy that holds text until it meets a newline, and `Live` puts the
    original streams back without flushing it. A partial line written by a
    library - androguard writes them - stays in that buffer and is printed only
    when the interpreter finalises the proxy, at a point where importing is no
    longer possible:

        Exception ignored while finalizing file <rich.file_proxy.FileProxy ...>
        ImportError: sys.meta_path is None, Python is likely shutting down

    Seen on 112 Where ARE U with rich 15.0.0 and Python 3.14.7, with the report
    complete and an exit code of 0: the analysis had succeeded and looked as
    though it had ended in a crash. Only on a terminal, because only there does
    Rich install the proxy - through a pipe it cannot be seen.

    The exception path is covered too, and it is the one where the library's
    partial message matters most — see the comment below for how it was not, until
    2026-09-29.
    """
    # Both flushes in a `finally`, including the outer one. It sat after the
    # `with` block until 2026-09-29, where an exception leaving the body skipped
    # it — the path where a library's partial line matters most, because it is the
    # run about to print a traceback. SonarCloud's python:S9152 found it; no test
    # did, because every test exercised the success path.
    try:
        with console.status(message):
            try:
                yield
            finally:
                sys.stdout.flush()
                sys.stderr.flush()
    finally:
        console.file.flush()


# `audit --output` writes whatever the terminal showed. Rich records the
# rendered output, so the file is the report rather than a second rendering of
# it that could drift from what the operator saw.
_REPORT_FORMATS = {".txt": "text", ".html": "html", ".svg": "svg"}


def _report_format(path: str) -> str:
    """The format the filename asks for, or ValueError naming the known ones."""
    suffix = Path(path).suffix.lower()
    if suffix in _REPORT_FORMATS:
        return _REPORT_FORMATS[suffix]
    known = ", ".join(sorted(_REPORT_FORMATS))
    raise ValueError(f"cannot tell the format from '{Path(path).name}'; known extensions: {known}")


def _check_report_target(output: str) -> str:
    """Validate the target before any analysis runs.

    Refusing a filename after scanning an APK would throw the work away, and
    the two things that can be wrong — an unknown extension, a directory that
    is not there — are both knowable up front.
    """
    chosen = _report_format(output)
    target = Path(output).expanduser().resolve()
    # Both seen on 2026-10-09: `--output /data/x.html` on a read-only mount in
    # the published image ran the whole audit and then ended in a traceback from
    # console.save_html — the directory existed, which was all that was checked.
    # A directory carrying the report's name fails the same way.
    if target.is_dir():
        raise ValueError(f"'{target.name}' is a directory, not a file to write the report to")
    parent = target.parent
    if not parent.is_dir():
        raise ValueError(f"no directory to write into: {parent}")
    if not os.access(parent, os.W_OK):
        raise ValueError(f"cannot write into {parent}: read-only, or no permission")
    return chosen


def _save_report(output: str, chosen: str) -> None:
    target = Path(output).expanduser()
    if chosen == "html":
        console.save_html(str(target))
    elif chosen == "svg":
        console.save_svg(str(target), title="APKRadar")
    else:
        console.save_text(str(target))



def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"APKRadar {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """📱 APK compliance auditor — GDPR"""


def _print_result(result) -> None:
    """Print scan result to console."""
    score_color = {
        "GOOD": "green",
        "MODERATE": "yellow",
        "POOR": "orange3",
        "CRITICAL": "red",
    }.get(result.score_label, "white")

    console.print(f"\n[bold]📱 APKRadar Report — {escape(result.package_name or result.apk_path)}[/bold]")
    # "Score: N/A", not "0/100": the second invites a comparison with results
    # that were actually measured.
    score_text = "N/A" if result.score is None else f"{result.score}/100"
    console.print(f"[{score_color}]Score: {score_text} — {result.score_label}[/{score_color}]")
    # The working, so the number is auditable without reading the source — and so
    # that a 0 reached by clamping does not read as a measured bottom of scale.
    if result.score_arithmetic:
        console.print(f"[dim]{escape(result.score_arithmetic)}[/dim]")
    console.print()

    if result.error:
        console.print(f"[red]❌ Error: {escape(result.error)}[/red]")
        return

    console.print(f"[dim]App:     {escape(result.app_name)}[/dim]")
    console.print(f"[dim]Version: {escape(result.version_name)} ({escape(result.version_code)})[/dim]")
    console.print(f"[dim]SDK:     min={escape(result.min_sdk)} target={escape(result.target_sdk)}[/dim]")
    console.print(f"[dim]Format:  {escape(result.apk_format.upper())}[/dim]")
    # Whole: a digest exists to be verified, and sixteen characters out of
    # sixty-four compare with nothing — not with the hash the store publishes,
    # not with a list, not in an annex. The letter to the DPO already carried it
    # complete: the third party being challenged had something to check against
    # and whoever was analysing did not.
    console.print(f"[dim]SHA256:  {result.sha256}[/dim]\n")

    # Identifiers fold onto the next line rather than end in an ellipsis. Rich's
    # default for a cell that does not fit is `…`, and at the 80 columns it
    # settles on through a pipe — which is how a report is saved from a script —
    # the saved HTML of Fennec's audit held `com.google.android.gms.ads.identifi…`
    # and nowhere the string `ads.identifier`. The package is the finding.
    if result.trackers:
        t = Table(title=f"🔴 Trackers ({result.tracker_count})", box=box.ROUNDED)
        t.add_column("Tracker", style="red")
        t.add_column("Package", style="dim", overflow="fold")
        for tracker in result.trackers:
            t.add_row(tracker.name, tracker.package)
        console.print(t)
    else:
        console.print("[green]✅ No trackers detected[/green]")

    if result.sensitive_permissions:
        t = Table(title=f"⚠️  Sensitive Permissions ({result.sensitive_permission_count})", box=box.ROUNDED)
        t.add_column("Permission", style="yellow", overflow="fold")
        t.add_column("GDPR Concern", style="dim")
        for perm in result.sensitive_permissions:
            t.add_row(perm.permission.split(".")[-1], perm.description)
        console.print(t)
    else:
        console.print("[green]✅ No sensitive permissions[/green]")

    if result.extra_eu_transfers:
        t = Table(title=f"🌍 Extra-EU Transfers ({len(result.extra_eu_transfers)})", box=box.ROUNDED)
        t.add_column("Entity", style="magenta")
        t.add_column("Package Prefix", style="dim", overflow="fold")
        for transfer in result.extra_eu_transfers:
            t.add_row(transfer.entity, transfer.package_prefix)
        console.print(t)
    else:
        console.print("[green]✅ No extra-EU transfers detected[/green]")

    _print_hosts(result)

    console.print()


# How many endpoints the inline list names before it stops. A report is read by a
# person, and past this the list has stopped being evidence: the count above it
# is the finding, and `result.dex_hosts` holds all of them for a library caller.
HOSTS_SHOWN = 40


def _print_hosts(result) -> None:
    """The hosts the DEX carries — what the code can reach, not what it contacts.

    Printed as a count and a list rather than scored. `apkradar.hosts` has the
    argument in full: an app offering fifty weather providers carries fifty
    endpoints and talks to the one that is configured, so deducting a point per
    host would penalise choice. The one subset worth its own table is the hosts
    belonging to vendors the Extra-EU Transfers check above already names, which
    is where an app with no SDK and a dozen foreign endpoints shows up.
    """
    endpoints = result.dex_endpoints
    references = result.dex_references
    if not endpoints and not references:
        return

    counts = f"{len(endpoints)} endpoint{'s' if len(endpoints) != 1 else ''}"
    if references:
        counts += f", {len(references)} reference{'s' if len(references) != 1 else ''}"
    if result.dex_hosts_truncated:
        counts += f", stopped at {len(result.dex_hosts)}"
    console.print(f"\n[bold]🌐 Hosts in the code ({counts})[/bold]")
    console.print("[dim]Carried in the DEX — reachable by the code, not observed in traffic.[/dim]")

    vendors = result.dex_vendor_hosts
    if vendors:
        t = Table(
            title=f"🌍 Of those, under a vendor this tool reports on ({len(vendors)})",
            box=box.ROUNDED,
        )
        t.add_column("Host", style="magenta", overflow="fold")   # see _print_result: never `…`
        t.add_column("Entity", style="dim")
        for found in vendors:
            t.add_row(Text(found.host), Text(found.entity))
        console.print(t)

    if endpoints:
        shown = [found.host for found in endpoints[:HOSTS_SHOWN]]
        rest = len(endpoints) - len(shown)
        line = ", ".join(shown) + (f" … and {rest} more" if rest else "")
        console.print(Text(line, style="dim"))
    if references:
        console.print(Text("references: " + ", ".join(references), style="dim"))


# OpenSSL X509_V_ERR_* codes → SSL status
_SSL_VERIFY_STATUS = {
    10: "expired",            # CERT_HAS_EXPIRED
    62: "hostname_mismatch",  # HOSTNAME_MISMATCH
    18: "self_signed",        # DEPTH_ZERO_SELF_SIGNED_CERT
    19: "self_signed",        # SELF_SIGNED_CERT_IN_CHAIN
    2: "unknown_ca",          # UNABLE_TO_GET_ISSUER_CERT
    20: "unknown_ca",         # UNABLE_TO_GET_ISSUER_CERT_LOCALLY
    21: "unknown_ca",         # UNABLE_TO_VERIFY_LEAF_SIGNATURE
}

_SSL_STATUS_TEXT = {
    "expired": "[red]EXPIRED[/red]",
    "hostname_mismatch": "[yellow]hostname mismatch[/yellow]",
    "self_signed": "[red]self-signed certificate[/red]",
    "unknown_ca": "[red]unknown certificate authority[/red]",
    "invalid": "[yellow]certificate verification failed[/yellow]",
    "timeout": "[dim]timeout[/dim]",
    "error": "[dim]check failed[/dim]",
}


_DEFAULT_PROXY_PORT = 3128

# What may stand where CONNECT expects a host: no spaces, no CR/LF, no colon.
_TUNNEL_HOST = re.compile(r"[A-Za-z0-9.\-]+")


def _proxy_for_https(domain: str | None = None) -> tuple[str, int] | None:
    """(host, port) of the proxy to use for `domain`, or None to go direct.

    Reads the same variables the rest of the toolchain honours — httpx does it
    by default, which is why only this check was affected. HTTPS_PROXY first,
    then ALL_PROXY, then HTTP_PROXY: a site that sets only the last still means
    "do not go out directly".

    A malformed value is ignored rather than raised on: a typo in an
    environment variable should not end an audit.
    """
    import os
    from urllib.parse import urlparse

    if domain:
        exempt = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
        for entry in (e.strip().lstrip(".").lower() for e in exempt.split(",")):
            # `*` is "no proxy for any host" to curl, requests and httpx alike.
            if entry == "*":
                return None
            if entry and (domain.lower() == entry or domain.lower().endswith("." + entry)):
                return None

    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
                 "HTTP_PROXY", "http_proxy"):
        value = os.environ.get(name)
        if not value:
            continue
        try:
            # `//host:port` and not `http://host:port`: urlparse needs only a
            # netloc to find the hostname, and prepending a scheme would assert
            # one the variable never stated — `ALL_PROXY` is as likely to be
            # socks5. Verified identical on every shape this loop sees, including
            # a bare `proxy.corp:8080`, an IP with a port, and a value that is
            # not a URL at all.
            parsed = urlparse(value if "://" in value else f"//{value}")
        except ValueError:
            continue
        host = parsed.hostname
        # urlparse takes "not a url at all" as a hostname once there is a netloc
        # to read, so the shape is checked rather than assumed: a host has no
        # whitespace in it.
        if host and not any(ch.isspace() for ch in host):
            try:
                port = parsed.port or _DEFAULT_PROXY_PORT
            except ValueError:      # a port that is not a number
                continue
            return host, port
    return None


def _open_tunnel(proxy: tuple[str, int], domain: str, timeout: int):
    """A TCP socket to `domain`:443 through an HTTP proxy, via CONNECT.

    The certificate has to be inspected end to end, so the proxy is asked for
    a tunnel rather than for the page: what comes back through it is the
    server's own TLS handshake, which is the thing being checked.

    `domain` is written into the request line, and it can come from an APK's
    manifest: anything but a hostname is refused before the proxy is reached,
    or a CR/LF in it would add headers of the APK's choosing.
    """
    if not _TUNNEL_HOST.fullmatch(domain):
        raise ValueError(f"not a hostname: {domain!r}")
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        request = (
            f"CONNECT {domain}:443 HTTP/1.1\r\n"
            f"Host: {domain}:443\r\n"
            "\r\n"
        )
        sock.sendall(request.encode("ascii"))
        response = sock.recv(4096)
        status = response.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        if " 200 " not in f" {status} ":
            # Not a certificate problem: the proxy never let us see one.
            raise OSError(f"proxy refused the tunnel: {status}")
        return sock
    except Exception:
        sock.close()
        raise


def _check_ssl(domain: str) -> tuple[str, str | None]:
    """
    Check SSL certificate validity.
    Enforces TLS 1.2 minimum.

    Returns:
        Tuple of (status, expiry_date_str). Status is one of:
        valid, expired, hostname_mismatch, self_signed, unknown_ca,
        invalid, timeout, error. Expiry date is only set when valid.
    """
    try:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        proxy = _proxy_for_https(domain)
        raw = (
            _open_tunnel(proxy, domain, timeout=5)
            if proxy
            else socket.create_connection((domain, 443), timeout=5)
        )
        with raw as sock, context.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert()
            if not cert or not cert.get("notAfter"):
                return "error", None
            expire_date = datetime.strptime(
                str(cert["notAfter"]), "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=UTC)
            return "valid", expire_date.strftime("%d/%m/%Y")
    except ssl.SSLCertVerificationError as e:
        code = getattr(e, "verify_code", None)
        return (_SSL_VERIFY_STATUS.get(code, "invalid") if isinstance(code, int) else "invalid"), None
    except TimeoutError:
        return "timeout", None
    except Exception:
        return "error", None


def _ssl_status_text(status: str, expiry: str | None) -> str:
    """Rich-formatted description of an SSL status."""
    if status == "valid":
        return f"[green]valid{f' until {expiry}' if expiry else ''}[/green]"
    return _SSL_STATUS_TEXT.get(status, "[dim]check failed[/dim]")


def _check_mailradar(domain: str) -> tuple[int | None, str | None]:
    """
    Run MailRadar analysis on domain.

    Asks first whether the domain exists, as MailRadar's own `check` does: a name
    with no DNS answers NXDOMAIN to every lookup, and graded anyway it came out
    as "0/100 — CRITICAL" — a claim about the email security of a holder who
    does not exist, which `send --publisher-domain` with a typo put in a letter.

    Returns:
        (score, grade) when MailRadar graded the domain; (None, reason) when
        there was nothing to grade; (None, None) when MailRadar itself failed.
    """
    try:
        from mailradar.checker import DNSLookupError, analyze_domain, domain_exists
    except ImportError:
        return None, "MailRadar not installed"
    try:
        if not domain_exists(domain):
            return None, "domain not found in DNS"
    except DNSLookupError:
        return None, "DNS lookup failed, existence not established"
    try:
        mail_result = analyze_domain(domain)
    except Exception:
        return None, None
    if mail_result.total_score is None:
        return None, "not graded: some DNS lookups got no answer"
    return mail_result.total_score, mail_result.grade


def _mail_grade_colour(grade: str | None) -> str:
    """The colour of a grade, following MailRadar's grades rather than score
    thresholds of its own. MailRadar shows POOR in orange; here it is red."""
    if grade in ("EXCELLENT", "GOOD"):
        return "green"
    if grade == "MODERATE":
        return "yellow"
    return "red"


def _report_cookieradar(cookie_result, outcome) -> bool:
    """Print CookieRadar's verdict on a result; True when it is a VIOLATION.

    The verdict is CookieRadar's own (`scanner.verdict`), passed in as `outcome`.
    Deciding it here, as "trackers seen both before consent and after
    rejection", printed a green "none persist" for a tracker new after
    rejection, a tracking cookie stored before any choice, a refusal that could
    not be clicked and an error page.
    """
    from cookieradar.scanner import (
        Verdict,
        bot_challenge,
        find_violations,
        not_served,
        stored_before_choice,
    )

    if outcome is Verdict.VIOLATION:
        violations = find_violations(cookie_result)
        stored = stored_before_choice(cookie_result)
        console.print("  🍪 CookieRadar: [red]VIOLATION[/red]")
        for cookie in stored:
            console.print(f"       → {escape(cookie)} [dim](stored before any choice)[/dim]")
        for d in sorted(violations.persistent):
            console.print(f"       → {escape(d)} [dim](persists from pre-consent)[/dim]")
        for d in sorted(violations.new):
            console.print(f"       → {escape(d)} [dim](new after rejection)[/dim]")
        return True
    if outcome is Verdict.UNVERIFIED:
        console.print("  🍪 CookieRadar: [yellow]UNVERIFIED — no refusal could be applied, "
                      "so nothing is known about what a refusal does[/yellow]")
    elif outcome is Verdict.ERROR:
        refused = not_served(cookie_result)
        why = (f"HTTP {refused[1]} in the {refused[0]} session" if refused
               else bot_challenge(cookie_result).describe())
        console.print(f"  🍪 CookieRadar: [yellow]ERROR — the site was not seen ({escape(why)}); "
                      "not audited[/yellow]")
    else:
        pre = {t.domain for t in cookie_result.pre_consent.trackers}
        console.print(f"  🍪 CookieRadar: [green]OK — {len(pre)} pre-consent trackers, "
                      "none loaded after rejection[/green]")
    return False


def _domains_to_analyse(result):
    """(publisher resolution, its candidates, the other domains) for one APK.

    One place, because `audit --full` and `batch --full` were each deciding it
    and only one of them would have learned anything. The other domains are
    everything the APK points at that the publisher resolution did not set
    aside — without that subtraction, a domain dropped for being on sale came
    back as an SDK domain.
    """
    from apkradar import publisher
    from apkradar.utils import get_all_domains

    pub = publisher.without_parked(publisher.from_result(result))
    candidates = pub.candidates
    others = sorted(
        set(get_all_domains(result)) - {d for d, _ in candidates} - pub.set_aside
    )
    return pub, candidates, others


def _note_deep_links(result, out=None) -> None:
    """Say how many deep-link hosts were not analysed, when there were too many.

    A count and the reason, not the list: the hosts are other people's domains —
    OsmAnd's 427 are Google's, Baidu's, Yandex's and Apple's — and printing them
    under a heading about this app is what the cap exists to avoid. They are in
    `result.manifest_domains` for a reader who asks.
    """
    from apkradar.utils import deep_links_set_aside

    set_aside = deep_links_set_aside(result.manifest_domains)
    if not set_aside:
        return
    (out or console).print(
        f"[dim]{len(set_aside)} deep-link hosts declared in the manifest — not "
        "analysed: an app that opens links from this many sites is a client of "
        "them, not their publisher.[/dim]"
    )


def _full_stack_domain(domain: str, verbose: bool = False, note: str = "") -> bool:
    """
    Run full stack analysis on a single domain.

    Args:
        domain: the host to check
        verbose: narrate each downstream call
        note: where this domain came from, printed beside it. A guessed publisher
            domain and a domain read out of the APK are different kinds of claim,
            and they used to be printed identically.

    Returns:
        True if CookieRadar found trackers that persist after rejection.
    """
    heading = f"🔗 {escape(domain)}"
    if note:
        heading += f" [dim]({escape(note)})[/dim]"
    console.print(f"\n[bold cyan]{heading}[/bold cyan]")

    # MailRadar
    if verbose:
        console.print("  [dim]→ Running MailRadar...[/dim]")
    mail_score, mail_grade = _check_mailradar(domain)
    if mail_score is not None:
        grade_color = _mail_grade_colour(mail_grade)
        console.print(f"  📡 MailRadar: [{grade_color}]{mail_score}/100 — {escape(str(mail_grade))}[/{grade_color}]")
    else:
        reason = f" — {escape(mail_grade)}" if mail_grade else ""
        console.print(f"  📡 MailRadar: [dim]unavailable{reason}[/dim]")

    # SSL
    if verbose:
        console.print("  [dim]→ Checking SSL...[/dim]")
    ssl_status, ssl_expiry = _check_ssl(domain)
    console.print(f"  🔒 SSL: {_ssl_status_text(ssl_status, ssl_expiry)}")

    # CookieRadar
    if verbose:
        console.print("  [dim]→ Running CookieRadar...[/dim]")
    try:
        # `verdict` with `scan`, before the browser starts: a CookieRadar too old
        # to have it is named at once, not after a three-session run.
        from cookieradar.scanner import scan as cookie_scan
        from cookieradar.scanner import verdict
        url = f"https://{domain}"
        cookie_result = asyncio.run(cookie_scan(url))
        return _report_cookieradar(cookie_result, verdict(cookie_result))
    except ModuleNotFoundError:
        console.print("  🍪 CookieRadar: [dim]not installed[/dim]")
    except ImportError:
        # Installed, but older than `scanner.verdict`: not the same advice.
        console.print("  🍪 CookieRadar: [yellow]installed version too old for --full — "
                      "update cookieradar[/yellow]")
    except Exception as e:
        console.print(f"  🍪 CookieRadar: [dim]error: {escape(str(e))}[/dim]")
    return False


def _law_check(subject, out=None, **context):
    """Run the law check; any failure is reported and never fails the command."""
    from apkradar import law_checker

    try:
        return law_checker.check(subject, **context)
    except Exception as e:
        (out or console).print(f"[yellow]⚠️  Law check failed: {escape(str(e))}[/yellow]\n")
        return None


def _print_law_check(law, out=None) -> None:
    """Cite the provisions applied to the findings, with their SHA-256."""
    from apkradar.law_checker import FINDING_TITLES, format_citation

    out = out or console
    if law is None or not (law.citations or law.notes):
        return

    out.print("[bold]⚖️  Provisions applied[/bold]")
    for status in law.acts:
        act = status.act
        name = escape(act.name)
        # Which source was tried, and whether it was unreachable or answered
        # without the text cited: "EUR-Lex unreachable" whatever happened was
        # how a reached page with a moved point used to be reported
        reason = escape(status.reason or "")
        if status.source == "verified":
            origin = escape(status.origin or act.source)
            out.print(f"[dim]{name}: verified against {origin} ({act.id_label} {escape(act.celex)})[/dim]")
        elif status.source == "cache":
            out.print(
                f"[yellow]{name}: {reason}, "
                "text from the cached copy, not re-verified[/yellow]"
            )
        else:
            # The missing SHA-256 below is the consequence of this line, and
            # the two used to sit apart: a reader who saw the gap went looking
            # for a bug in the hashing. There is no verified text to hash, and
            # printing one anyway would assert a verification never made.
            out.print(
                f"[yellow]{name}: {reason} and nothing cached, "
                "text not verifiable: the citations below have no SHA-256[/yellow]"
            )
        if act.note:
            out.print(f"[dim]  {escape(act.note)}[/dim]")
        if status.error:
            out.print(f"[dim]  {escape(status.error)}[/dim]")
    for provision, previous in law.changed.items():
        out.print(f"[yellow]⚠️  Il testo di {escape(provision)} è cambiato dall'ultimo audit[/yellow]")
        out.print(f"[dim]   precedente: {previous}[/dim]")
    for note in law.notes:
        out.print(f"[yellow]⚠️  {escape(note)}[/yellow]")

    out.print()
    finding = None
    for citation in law.citations:
        if citation.finding != finding:
            finding = citation.finding
            out.print(f"[bold]{escape(FINDING_TITLES[finding])}[/bold]")
            if law.evidence.get(finding):
                out.print(f"[dim]{escape(', '.join(law.evidence[finding]))}[/dim]")
        out.print(format_citation(citation), markup=False, highlight=False)
        out.print()


@app.command()
def audit(
    apk: str = typer.Argument(..., help="Path to APK/XAPK/APKM file"),
    output: str = typer.Option(None, "--output", "-o", help="Save report to file"),
    lang: str = typer.Option("it", "--lang", "-l", help="Report language (it/en)"),
    full: bool = typer.Option(
        False, "--full", "-f",
        help="Full stack analysis: APK + MailRadar + CookieRadar on all SDK domains",
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v",
        help="Show debug output, including androguard's own log",
    ),
    offline: bool = typer.Option(
        False, "--offline",
        help="Do not ask Google Play who publishes the app",
    ),
):
    """
    Audit an APK for GDPR compliance.
    Supports .apk, .xapk (APKPure) and .apkm (APKMirror) formats.
    Use --full for complete stack analysis on publisher and all SDK domains.
    Use --verbose to see what is happening during analysis.
    """
    from apkradar import publisher as publisher_domain
    from apkradar.scanner import scan, set_library_logging

    # --verbose is what asks for this much detail. Without it androguard's log
    # was 98.7% to 99.5% of the output, measured on six real APKs, and the flag
    # had no effect on it either way.
    set_library_logging(verbose)

    # Checked first: the two things that can be wrong with the target are
    # knowable before the APK is opened, and refusing it afterwards would
    # throw away the analysis.
    chosen = None
    if output:
        try:
            chosen = _check_report_target(output)
        except ValueError as exc:
            console.print(f"[red]{escape(str(exc))}[/red]")
            raise typer.Exit(2) from exc
        console.record = True

    console.print(f"\n[dim]Auditing [bold]{escape(apk)}[/bold]...[/dim]")

    # The Play listing is only worth fetching when the publisher domain is going
    # to be printed, and --full is already a networked command.
    with _status("[cyan]Analyzing APK...[/cyan]"):
        result = scan(apk, lookup_publisher=full and not offline)

    _print_result(result)

    if result.error:
        raise typer.Exit(1)

    # The publisher's domains with trackers kept after rejection: what GDPR
    # art. 7 is cited for. An SDK vendor's own website is analysed and shown,
    # but its cookie banner is the vendor's, not the app's.
    consent_domains: list[str] = []
    if full and result.package_name:
        # Asked before anything is analysed: a domain on sale has no holder, and
        # a finding against it would belong to whoever buys it next.
        pub, candidates, others = _domains_to_analyse(result)
        domains = [domain for domain, _ in candidates] + others

        # Outside the `if domains` below: when the only candidate was set aside
        # there is nothing to analyse and that is exactly when the reason has to
        # be given, or the output is indistinguishable from an app that points
        # nowhere.
        if pub.overridden_by_play:
            # Named only under --verbose: it is the domain of whoever built
            # the app, and an audit that prints it invites a reader to treat
            # it as a subject of the audit.
            console.print(
                "[yellow]⚠️  The publisher's domain comes from the Google "
                "Play listing and is not verified. The package name "
                "suggested a different domain, which was not analysed: it is "
                "the reverse-DNS of whoever built the app.[/yellow]"
            )
            if verbose:
                console.print(
                    f"[dim]   set aside: {escape(pub.overridden_by_play)}[/dim]"
                )
        if pub.parked:
            console.print(
                "[yellow]⚠️  A candidate domain answers with a "
                "domain-for-sale page and was not analysed: it has no holder "
                "to attribute a finding to, and anyone may buy it.[/yellow]"
            )
        if pub.rejected_play or pub.rejected_package:
            rejected = pub.rejected_play or pub.rejected_package
            console.print(
                f"[dim]Not analysed: {escape(str(rejected))} — a helpdesk, "
                "site builder or social page, not the publisher's own domain.[/dim]"
            )
        _note_deep_links(result)
        console.print()

        # The candidates are analysed once, below. An identical loop also sat
        # before this block: the publisher's domain received two complete
        # analyses — two DNS interrogations, two TLS handshakes and two browser
        # sessions against a third party's site — and the report printed the same
        # panel twice, with no way of telling whether it was a second measurement
        # or the same one repeated. `domains` already contains the candidates, so
        # removing the first pass loses no domain.
        if domains:
            console.print(
                f"\n[bold]🔗 Full stack analysis — {len(domains)} domains[/bold]\n"
            )
            for domain, source in candidates:
                if _full_stack_domain(
                    domain, verbose=verbose,
                    note=publisher_domain.PROVENANCE_LABELS[source],
                ):
                    consent_domains.append(domain)

            for domain in others:
                _full_stack_domain(
                    domain, verbose=verbose,
                    note="SDK or deep-link domain found in the APK",
                )

        console.print()

    _print_law_check(_law_check(result, consent_domains=consent_domains))

    # Written last, so the file holds the whole report — the law citations
    # included. A scan that errored has already left through Exit(1) above:
    # a report of an analysis that did not happen is worse than no file.
    if output and chosen:
        _save_report(output, chosen)
        console.print(f"[green]{chosen} report written to {escape(output)}[/green]")


def _print_runtime(result, captured) -> None:
    """What the app contacted while it ran, set against what its code carries.

    The other half of `_print_hosts`: that list is reachable, this one is observed.
    Names only — the capture is not decrypted — and nothing here contacts anything.
    """
    from apkradar import observe as runtime
    from apkradar.hosts import vendor_of

    comparison = runtime.compare(result.dex_hosts, captured)
    in_code = set(comparison.in_code)
    console.print(
        f"\n[bold]🛰️  Hosts contacted at runtime ({len(captured.hosts)}, "
        f"capture of {captured.duration:.0f} s)[/bold]"
    )
    console.print(
        "[dim]Named by the TLS server name, the HTTP Host header or the DNS answer — "
        "observed in the capture, not decrypted.[/dim]"
    )
    if not captured.hosts:
        console.print("[dim]No connection in the capture.[/dim]")
    else:
        t = Table(box=box.ROUNDED)
        t.add_column("Host", style="magenta", overflow="fold")   # see _print_result: never `…`
        t.add_column("First contact", justify="right")
        t.add_column("Bytes", justify="right")
        t.add_column("In the code")
        t.add_column("Entity", style="dim", overflow="fold")
        for host in captured.hosts:
            notes = [n for n in (vendor_of(host.host), runtime.consent_platform(host.host)) if n]
            if host.cleartext:
                notes.append("plain HTTP")
            t.add_row(
                Text(host.host), f"{host.first_seen:.1f} s", f"{host.bytes:,}",
                "yes" if host.host in in_code else "no — at runtime only",
                Text(", ".join(notes)),
            )
        console.print(t)
    if result.dex_hosts_truncated:
        console.print(
            f"[dim]The code's host list stopped at {len(result.dex_hosts)}: "
            "\"no\" above may be a host past that limit.[/dim]"
        )
    first = {h.host: h.first_seen for h in captured.hosts}
    for host, platform in comparison.consent_contacted:
        console.print(f"[green]Consent platform contacted: {platform} ({escape(host)}) at {first[host]:.1f} s[/green]")
    for host, platform in comparison.consent_not_contacted:
        console.print(
            f"[yellow]⚠️  {platform} ({escape(host)}) is in the code and was never contacted "
            "during the capture.[/yellow]"
        )


def _print_ad_requests(requests) -> None:
    """The ad requests of the Google Mobile Ads SDK in decrypted traffic, documented parameters only."""
    console.print(f"\n[bold]📨 Ad requests in the decrypted traffic ({len(requests)})[/bold]")
    console.print(
        "[dim]Google Mobile Ads requests (googleads.g.doubleclick.net/mads/gma). Only parameters "
        "Google documents are shown; the advertising ID is reported as sent or not, never printed.[/dim]"
    )
    if not requests:
        console.print("[dim]No Google Mobile Ads request in the decrypted traffic.[/dim]")
        return
    t = Table(box=box.ROUNDED)
    for name in ("At", "Format", "tfcd", "tfua", "npa", "Advertising ID", "Consent string", "Max rating"):
        # The format is an identifier: kept whole, the way hosts are never cut to `…`.
        t.add_column(name, no_wrap=(name == "Format"), overflow="fold")
    for r in requests:
        t.add_row(
            f"{r.at:.1f} s", Text(r.format or "—"), r.child_directed or "—", r.under_age or "—",
            r.non_personalized or "—", "sent" if r.advertising_id else "not sent",
            "yes" if r.consent_string else "no", Text(r.max_content_rating or "—"),
        )
    console.print(t)
    console.print(
        "[dim]tfcd: tagged for child-directed treatment; tfua: users under the age of consent; "
        "npa: non-personalised ads.[/dim]"
    )
    if any(r.test_request for r in requests):
        console.print(
            "[yellow]⚠️  adtest=on: these are test requests — the SDK treats an emulator or a registered "
            "test device as such, and what a phone is served may differ.[/yellow]"
        )


@app.command()
def observe(
    apk: str = typer.Argument(..., help="Path to APK/XAPK/APKM file"),
    capture: str = typer.Option(
        None, "--capture", "-c",
        help="Network capture taken while the app ran: classic pcap, e.g. from PCAPdroid",
    ),
    decrypted: str = typer.Option(
        None, "--decrypted", "-d",
        help="Decrypted traffic of the same run, exported as HAR (mitmproxy, HTTP Toolkit, a browser)",
    ),
    output: str = typer.Option(None, "--output", "-o", help="Save report to file"),
):
    """
    Compare what an app did at runtime with what its code carries.
    Reads a capture and/or decrypted traffic already on disk, and contacts nothing.
    """
    from apkradar import observe as runtime
    from apkradar.scanner import scan, set_library_logging

    set_library_logging(False)
    if not capture and not decrypted:
        console.print("[red]Give --capture (a pcap), --decrypted (a HAR), or both.[/red]")
        raise typer.Exit(2)
    # Read before the APK is opened, as `audit` checks its report target: an input
    # that cannot be read would otherwise throw the scan away.
    captured = requests = None
    try:
        if capture:
            captured = runtime.read_capture(capture)
        if decrypted:
            requests = runtime.ad_requests(runtime.read_har(decrypted))
    except (runtime.CaptureError, OSError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(2) from exc
    chosen = None
    if output:
        try:
            chosen = _check_report_target(output)
        except ValueError as exc:
            console.print(f"[red]{escape(str(exc))}[/red]")
            raise typer.Exit(2) from exc
        console.record = True

    sources = " and ".join(escape(s) for s in (capture, decrypted) if s)
    console.print(f"\n[dim]Auditing [bold]{escape(apk)}[/bold] against {sources}...[/dim]")
    with _status("[cyan]Analyzing APK...[/cyan]"):
        result = scan(apk)
    _print_result(result)
    if result.error:
        raise typer.Exit(1)
    if captured is not None:
        _print_runtime(result, captured)
    if requests is not None:
        _print_ad_requests(requests)

    if output and chosen:
        _save_report(output, chosen)
        console.print(f"[green]{chosen} report written to {escape(output)}[/green]")


@app.command(name="observe-device")
def observe_device(
    package: str = typer.Argument(..., help="Package name of the app, installed on the device"),
    out: str = typer.Option(..., "--out", help="Directory for the app's APKs, the capture and the screenshot"),
    seconds: int = typer.Option(60, "--seconds", help="How long the app runs while it is captured"),
    clear_data: bool = typer.Option(
        False, "--clear-data",
        help="Clear the app's data on the device first (pm clear), so the run is a first launch",
    ),
    serial: str = typer.Option(None, "--serial", help="adb serial of the device, when more than one is connected"),
    wait: int = typer.Option(
        60, "--wait", help="Seconds to wait for the capture to be allowed on the phone, and again for its stop",
    ),
    adb: str = typer.Option("adb", "--adb", help="The adb program"),
    output: str = typer.Option(None, "--output", "-o", help="Save report to file"),
):
    """
    Run an app on a device over adb while PCAPdroid captures it, then report as observe does.
    Needs adb and, on the device, PCAPdroid; nothing on the phone is tapped for you.
    """
    from apkradar import device
    from apkradar import observe as runtime
    from apkradar.scanner import scan, set_library_logging

    set_library_logging(False)
    target = Path(out).expanduser()
    if target.exists() and not target.is_dir():
        console.print(f"[red]{escape(out)} is a file, not a directory to write into[/red]")
        raise typer.Exit(2)
    chosen = None
    if output:
        # The report may go beside the capture, into the directory the run makes.
        target.mkdir(parents=True, exist_ok=True)
        try:
            chosen = _check_report_target(output)
        except ValueError as exc:
            console.print(f"[red]{escape(str(exc))}[/red]")
            raise typer.Exit(2) from exc

    try:
        run = device.observe_app(
            device.Device([adb], serial=serial), package, target, seconds=seconds, clear_data=clear_data,
            confirm_timeout=wait, say=lambda line: console.print(f"[cyan]{escape(line)}[/cyan]"),
        )
        captured = runtime.read_capture(run.capture)
    except (device.DeviceError, runtime.CaptureError, OSError) as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1) from exc
    brought = ", ".join(escape(str(p)) for p in (*run.apks, run.capture, run.screenshot))
    console.print(f"[dim]Brought back: {brought}[/dim]")
    if output:
        console.record = True

    audited, against = escape(str(run.apks[0])), escape(str(run.capture))
    console.print(f"\n[dim]Auditing [bold]{audited}[/bold] against {against}...[/dim]")
    with _status("[cyan]Analyzing APK...[/cyan]"):
        result = scan(str(run.apks[0]))
    _print_result(result)
    if result.error:
        raise typer.Exit(1)
    _print_runtime(result, captured)

    if output and chosen:
        _save_report(output, chosen)
        console.print(f"[green]{chosen} report written to {escape(output)}[/green]")


_BATCH_STATUS = {
    "CRITICAL": "🔴 CRITICAL",
    "POOR": "🟠 POOR",
    "MODERATE": "🟡 MODERATE",
    "GOOD": "🟢 GOOD",
    "SKIPPED": "⚪ SKIPPED",
    "N/A": "⚪ N/A",
}


def _batch_line(result, out=None) -> None:
    """One line per APK in a batch run.

    Extracted from the loop so it can be tested: the version built inline
    printed "0/100 — 0 trackers, 0 sensitive permissions" for a file that was
    never opened, in the same column as measured results.
    """
    out = out or console
    status = _BATCH_STATUS.get(result.score_label, "⚪ " + result.score_label)
    if result.score is None:
        # Nothing was counted, so nothing is claimed.
        out.print(f"  {status} — not analysed")
        return
    out.print(
        f"  {status} — {result.score}/100 — {result.tracker_count} trackers, "
        f"{result.sensitive_permission_count} sensitive permissions"
    )


def _check_report_dir(output: str) -> pathlib.Path:
    """The directory to write batch reports into, created if need be.

    Checked before the first APK is opened: a target that cannot be written is
    knowable up front, and discovering it after twenty scans wastes them.
    """
    target = pathlib.Path(output).expanduser()
    if target.exists() and not target.is_dir():
        raise ValueError(f"not a directory: {target}")
    target.mkdir(parents=True, exist_ok=True)
    return target


def _report_name(apk_path: str, used: set[str]) -> str:
    """A filename per APK, distinct even when two share a basename.

    `one/app.apk` and `two/app.apk` are two results. Writing both to `app.txt`
    would lose one of them without saying so — the same collision cookieradar's
    batch already guards against.

    Compared casefolded: `App.txt` and `app.txt` are one file on Windows and
    macOS, so `one/App.apk` and `two/app.apk` collided there all the same.
    """
    stem = pathlib.Path(apk_path).stem or "report"
    name = f"{stem}.txt"
    n = 2
    while name.casefold() in used:
        name = f"{stem}-{n}.txt"
        n += 1
    used.add(name.casefold())
    return name


def _read_list(path: str) -> list[str]:
    """Non-empty lines of the file, skipping comments (also indented ones).

    utf-8-sig, not utf-8: it consumes a Windows byte order mark if there is one
    and behaves identically when there is not. The strip happens before the "#"
    test so an indented comment is a comment.
    """
    with open(path, encoding="utf-8-sig") as f:
        lines = [line.strip() for line in f]
    return [line for line in lines if line and not line.startswith("#")]


@app.command()
def batch(
    file: str = typer.Argument(..., help="File with APK paths (one per line)"),
    output: str = typer.Option(None, "--output", "-o", help="Save reports to directory"),
    full: bool = typer.Option(False, "--full", "-f", help="Full stack analysis for each APK"),
):
    """
    Audit multiple APKs from a file.
    Supports .apk, .xapk and .apkm formats.
    Use --output to save one report per APK, --full for the three-way analysis.
    """
    from apkradar import publisher as publisher_mod
    from apkradar.scanner import scan

    # Before anything is scanned, for the same reason audit checks its filename
    # first: the work would be thrown away otherwise.
    reports = None
    if output:
        try:
            reports = _check_report_dir(output)
        except OSError as exc:
            console.print(f"[red]❌ Cannot write into {escape(output)}: {escape(str(exc))}[/red]")
            raise typer.Exit(2) from exc
        except ValueError as exc:
            console.print(f"[red]❌ {escape(str(exc))}[/red]")
            raise typer.Exit(2) from exc

    try:
        paths = _read_list(file)
    except FileNotFoundError:
        console.print(f"[red]❌ File not found: {escape(file)}[/red]")
        raise typer.Exit(1) from None
    except UnicodeDecodeError:
        console.print(f"[red]❌ Cannot read {escape(file)}: not valid UTF-8[/red]")
        raise typer.Exit(1) from None
    except OSError as e:
        console.print(f"[red]❌ Cannot read {escape(file)}: {escape(e.strerror or str(e))}[/red]")
        raise typer.Exit(1) from None

    console.print(f"\n[dim]Loaded {len(paths)} APKs from {escape(file)}[/dim]\n")

    failed = 0
    used_names: set[str] = set()
    # Remembered across the whole batch: --full costs three network checks per
    # domain, and two apps embedding the same SDK share domains.
    analysed_domains: set[str] = set()

    for path in paths:
        if reports is not None:
            console.record = True
            # Each report starts empty. A failed scan saves nothing, and turning
            # recording off does not clear Rich's buffer: what it printed used
            # to open the next APK's report.
            console.export_text(clear=True)
        console.print(f"[cyan]Auditing {escape(path)}...[/cyan]")
        result = scan(path)
        _batch_line(result)
        if result.error:
            failed += 1
            console.print(f"  [red]❌ {escape(result.error)}[/red]")

        if full and not result.error and result.package_name:
            # Through the same helper as `audit`: batch used to take every domain
            # get_all_domains returned, which included the ones set aside.
            pub, candidates, others = _domains_to_analyse(result)
            _note_deep_links(result)
            for domain, source in candidates:
                if domain not in analysed_domains:
                    analysed_domains.add(domain)
                    _full_stack_domain(
                        domain, note=publisher_mod.PROVENANCE_LABELS[source]
                    )
            for domain in others:
                if domain not in analysed_domains:
                    analysed_domains.add(domain)
                    _full_stack_domain(
                        domain, note="SDK or deep-link domain found in the APK"
                    )

        # Only for a scan that produced something: a report of an analysis that
        # did not happen is worse than no file.
        if reports is not None:
            if result.error:
                console.record = False
            else:
                name = _report_name(path, used_names)
                console.save_text(str(reports / name))
                console.record = False
                console.print(f"  [green]report → {escape(str(reports / name))}[/green]")
        console.print()

    if failed:
        console.print(f"[red]❌ {failed}/{len(paths)} scans failed[/red]")
        raise typer.Exit(1)


def _print_changes(title: str, added: list[str], removed: list[str], out=None) -> None:
    """One section of the diff: what the new release adds, then what it drops."""
    out = out or console
    if not added and not removed:
        return
    out.print(f"\n[bold]{escape(title)}[/bold]")
    for item in added:
        out.print(f"  [green]+ {escape(item)}[/green]")
    for item in removed:
        out.print(f"  [red]- {escape(item)}[/red]")


def _print_diff(d, out=None) -> None:
    from apkradar.diff import ScanDiff

    assert isinstance(d, ScanDiff)
    out = out or console
    old, new = d.old, d.new
    if not d.same_package:
        out.print(
            f"\n[yellow]⚠ different packages: {escape(old.package_name)} and "
            f"{escape(new.package_name)}. These are two apps, not two releases of one.[/yellow]"
        )
    else:
        out.print(f"\n[bold]{escape(new.package_name)}[/bold]")

    def arrow(label: str, values: tuple) -> None:
        a, b = (v if v not in (None, "") else "—" for v in values)
        mark = "" if a == b else " [yellow](changed)[/yellow]"
        out.print(f"  {label:<12} {escape(str(a))} → {escape(str(b))}{mark}")

    arrow("Version", d.version_name)
    arrow("Version code", d.version_code)
    arrow("minSdk", d.min_sdk)
    arrow("targetSdk", d.target_sdk)
    arrow("Score", d.score)

    if d.permissions_added or d.permissions_removed:
        out.print("\n[bold]Permissions[/bold]")
        for p in d.permissions_added:
            note = " [red](sensitive)[/red]" if p.gdpr_relevant else ""
            out.print(f"  [green]+ {escape(p.permission)}[/green]{note}")
        for p in d.permissions_removed:
            out.print(f"  [red]- {escape(p.permission)}[/red]")

    _print_changes("Trackers", d.trackers_added, d.trackers_removed, out)
    _print_changes("Extra-EU transfers", d.transfers_added, d.transfers_removed, out)
    _print_changes("Deep-link hosts (manifest)", d.domains_added, d.domains_removed, out)
    _print_changes("Hosts in the code", d.hosts_added, d.hosts_removed, out)

    if d.abis_added or d.abis_removed:
        out.print("\n[bold]Native code (ABIs)[/bold]")
        out.print(
            f"  {escape(', '.join(old.native_abis) or 'none')} → "
            f"{escape(', '.join(new.native_abis) or 'none (runs on any ABI)')}"
        )
        for abi in d.abis_added:
            out.print(f"  [green]+ {escape(abi)}[/green]")
        for abi in d.abis_removed:
            out.print(f"  [red]- {escape(abi)}[/red]")
        if d.abis_left_behind:
            out.print(
                f"  [yellow]⚠ a device that runs only {escape(', '.join(d.abis_left_behind))} "
                "is no longer offered this release[/yellow]"
            )

    if not d.has_changes:
        out.print("\n[dim]No difference in what APKRadar reads.[/dim]")


@app.command()
def diff(
    old: str = typer.Argument(..., help="The earlier release: APK/XAPK/APKM file"),
    new: str = typer.Argument(..., help="The later release: APK/XAPK/APKM file"),
    json_output: bool = typer.Option(False, "--json", help="Print the comparison as JSON, and nothing else"),
    verbose: bool = typer.Option(
        False, "--verbose", "-v",
        help="Show debug output, including androguard's own log",
    ),
):
    """
    Compare two releases of an app: version and SDK levels, permissions, trackers,
    extra-EU transfers, hosts, and the ABIs its native code is built for.
    Contacts nothing: both files are read on this machine.
    """
    import json

    from apkradar.diff import diff as compare
    from apkradar.scanner import scan, set_library_logging

    set_library_logging(verbose)

    results = []
    for path in (old, new):
        if json_output:
            result = scan(path)
        else:
            with _status(f"[cyan]Analyzing {escape(path)}...[/cyan]"):
                result = scan(path)
        if result.error:
            message = f"{path}: {result.error}"
            if json_output:
                typer.echo(message, err=True)
            else:
                console.print(f"[red]{escape(message)}[/red]")
            raise typer.Exit(1)
        results.append(result)

    d = compare(*results)
    if json_output:
        typer.echo(json.dumps(d.to_dict(), indent=2, ensure_ascii=False))
    else:
        _print_diff(d)


@app.command()
def search(
    query: str = typer.Argument(..., help="Package name (e.g. com.moonactive.coinmaster) or app name"),
    audit_app: bool = typer.Option(False, "--audit", "-a", help="Audit the app after lookup"),
    country: str = typer.Option(
        DEFAULT_COUNTRY, "--country", "-c",
        help="Play store to ask, as a country code. An app absent from one is often on sale in another.",
    ),
    lang: str = typer.Option(DEFAULT_LANG, "--lang", "-l", help="Listing language to ask for."),
):
    """
    Lookup app info by package name on Google Play Store.

    A package the store has no listing for is reported as that, naming the store
    it was asked of, and separately from a store that did not answer at all.

    Examples:
        apkradar search com.moonactive.coinmaster
        apkradar search com.moonactive.coinmaster --country it
        apkradar search "Coin Master"
    """
    from apkradar.search_cmd import lookup

    if "." in query and " " not in query:
        # Package name lookup
        console.print(f"\n[dim]Looking up [bold]{escape(query)}[/bold]...[/dim]")

        with _status(f"[cyan]Querying the Google Play store for {escape(country)}...[/cyan]"):
            result = lookup(query, lang=lang, country=country)

        if result.available:
            console.print(f"\n[bold]📱 {escape(str(result.title))}[/bold]")
            console.print(f"[dim]Package:   {escape(result.package_name)}[/dim]")
            console.print(f"[dim]Developer: {escape(str(result.developer))}[/dim]")
            console.print(f"[dim]Category:  {escape(str(result.category))}[/dim]")
            console.print(f"[dim]Installs:  {escape(str(result.installs))}[/dim]")
            console.print(f"[dim]Rating:    {result.score:.1f}/5.0[/dim]")
            if result.description:
                console.print(f"\n[dim]{escape(result.description)}...[/dim]")
            console.print()
        elif result.not_listed:
            # The store answered, about one store. An app can be absent from the
            # United States and on sale in Italy, and that is not a removal.
            console.print(
                f"\n[red]⚠️  Not listed in the Google Play store for "
                f"{escape(result.country)} ({escape(result.lang)})[/red]"
            )
            console.print(f"[dim]Package: {escape(query)}[/dim]")
            if result.removal_hint:
                console.print("\n[yellow]A web search says, unverified:[/yellow]")
                console.print(f"[dim]{escape(result.removal_hint)}[/dim]")
            else:
                console.print(
                    "[dim]No reason established. It may have been removed, never published, "
                    "or published in other countries only — try --country.[/dim]"
                )
        else:
            # Nothing was established. Printing "not found" here is how a working
            # app came to be described as taken down.
            console.print("\n[yellow]⚠️  Could not tell whether the app is listed[/yellow]")
            console.print(f"[dim]Package: {escape(query)}[/dim]")
            console.print(f"[dim]The store did not answer: {escape(result.error or 'no reason given')}[/dim]")
            console.print("[dim]This says nothing about the app.[/dim]")
    else:
        # Name search — guide user
        query_url = query.replace(" ", "+")
        console.print("\n[yellow]⚠️  Searching by name is not yet supported.[/yellow]")
        console.print("\n[dim]To find the package name:[/dim]")
        console.print(f"  1. Open: [link]https://play.google.com/store/search?q={escape(query_url)}[/link]")
        console.print("  2. Open the app page")
        console.print("  3. Copy the 'id=' parameter from the URL")
        console.print("  4. Run: [bold]apkradar search <package_name>[/bold]")
        console.print()


@app.command()
def send(
    apk: str = typer.Argument(..., help="Path to APK/XAPK/APKM file"),
    to: str = typer.Option(..., "--to", help="DPO email address"),
    publisher: str = typer.Option(..., "--publisher", help="Publisher name"),
    publisher_domain: str = typer.Option(
        None, "--publisher-domain",
        help="The publisher's own domain, if you have established it",
    ),
    from_email: str = typer.Option(..., "--from", help="Sender email"),
    smtp_host: str = typer.Option(..., "--smtp-host", help="SMTP host"),
    smtp_port: int = typer.Option(465, "--smtp-port", help="SMTP port"),
    smtp_user: str = typer.Option(..., "--smtp-user", help="SMTP username"),
    name: str = typer.Option(..., "--name", help="Sender full name"),
    org: str = typer.Option("", "--org", help="Sender organization"),
    lang: str = typer.Option(
        "it", "--lang",
        help="Letter language. Only Italian (it) exists so far; any other value falls back to it.",
    ),
    tlp: str = typer.Option(
        None, "--tlp",
        help="Mark the letter with a FIRST TLP 2.0 label: clear, green, amber, "
             "amber+strict, red. Omitted, the letter goes out unmarked.",
    ),
    noyb: bool = typer.Option(False, "--noyb", help="Include NOYB reference in escalation"),
    noyb_id: str = typer.Option(None, "--noyb-id", help="NOYB supporter ID (e.g. 7645)"),
    offline: bool = typer.Option(
        False, "--offline",
        help="Do not ask Google Play who publishes the app",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print letter without sending"),
):
    """
    Audit an APK and send a GDPR DPO letter to the publisher.
    Includes MailRadar score and SSL certificate status.

    Examples:
        apkradar send app.apk --to dpo@example.com --publisher "Example Inc" ...
        apkradar send app.apk --to dpo@example.com --noyb ...
        apkradar send app.apk --to dpo@example.com --noyb-id 7645 ...
    """
    from apkradar import publisher as publisher_mod
    from apkradar import tlp as tlp_mod
    from apkradar.scanner import scan
    from apkradar.sender import render_letter, send_letter

    # Before the APK is opened and before anything reaches the network: a label
    # the standard does not define is answerable on its own, and doing the work
    # first would mean failing after the scan over a typo.
    try:
        tlp_label = tlp_mod.parse_optional(tlp)
    except tlp_mod.TlpError as error:
        console.print(f"[red]ERROR {escape(str(error))}[/red]")
        raise typer.Exit(2) from None

    console.print(f"\n[dim]Auditing [bold]{escape(apk)}[/bold]...[/dim]")

    with _status("[cyan]Analyzing APK...[/cyan]"):
        result = scan(apk, lookup_publisher=not offline)

    _print_result(result)

    if result.error:
        console.print(
            "[red]❌ Scan failed — DPO letter not sent. "
            "A letter can only be based on a successful audit.[/red]"
        )
        raise typer.Exit(1)

    # Whose domain is it? The package name is a guess, the Play listing is free
    # text, and a letter under art. 32 names a legal entity. So the two are
    # weighed against each other, and the sender can settle it with
    # --publisher-domain.
    pub = publisher_mod.without_parked(
        publisher_mod.from_result(result, stated=publisher_domain)
    )
    if pub.parked:
        console.print(
            "[yellow]⚠️  A candidate domain is for sale and was not analysed. "
            "A letter cannot attribute a technical failing to a domain with no "
            "holder.[/yellow]"
        )
    domain = pub.best or ""

    mail_score = None
    mail_grade = None
    ssl_status = None
    ssl_expiry = None

    if domain:
        console.print(f"[dim]Publisher domain: {escape(pub.describe(domain))}[/dim]")
        console.print(f"[dim]Running MailRadar on {escape(domain)}...[/dim]")
        mail_score, mail_grade = _check_mailradar(domain)
        if mail_score is not None:
            console.print(f"📡 MailRadar — {escape(domain)}: {mail_score}/100 — {escape(str(mail_grade))}")
        else:
            # Not a grade: the letter must not carry it as one.
            if mail_grade:
                console.print(f"[yellow]📡 MailRadar — {escape(domain)}: {escape(mail_grade)}[/yellow]")
            mail_grade = None

        console.print(f"[dim]Checking SSL on {escape(domain)}...[/dim]")
        ssl_status, ssl_expiry = _check_ssl(domain)
        console.print(f"🔒 SSL {_ssl_status_text(ssl_status, ssl_expiry)}")
    else:
        for candidate, source in pub.candidates:
            console.print(
                f"[dim]Candidate: {escape(candidate)} "
                f"({escape(publisher_mod.PROVENANCE_LABELS[source])})[/dim]"
            )

    if not pub.verified:
        # pub.note never names a domain that was set aside — see publisher.note.
        console.print(
            "[yellow]⚠️  The publisher's domain has not been established"
            f"{' — ' + escape(pub.note) if pub.note else ''}.\n"
            "   Section 4 of the letter will state that no art. 32 finding is "
            "made rather than attribute one.\n"
            "   Pass [bold]--publisher-domain[/bold] if you have established "
            "it yourself.[/yellow]"
        )

    if noyb_id:
        noyb = True

    letter = render_letter(
        result=result,
        publisher=publisher,
        # Only an established domain reaches the letter: naming a third party's
        # domain in a formal allegation is the defect this fixes.
        publisher_domain=domain if pub.verified else "",
        publisher_domain_verified=pub.verified,
        sender_name=name,
        sender_org=org,
        sender_email=from_email,
        mail_score=mail_score,
        mail_grade=mail_grade,
        ssl_status=ssl_status,
        noyb_id=noyb_id,
        noyb=noyb,
        lang=lang,
        tlp_label=tlp_label,
    )

    if dry_run:
        console.print("\n[bold]--- DPO Letter Preview ---[/bold]\n")
        console.print(letter, markup=False, emoji=False, highlight=False)
        return

    console.print(f"\n[dim]Sending DPO letter to [bold]{escape(to)}[/bold]...[/dim]")
    subject = f"Esercizio diritti GDPR — {result.app_name or result.package_name}"
    if tlp_label is not None:
        # FIRST's guidance for email: the label in the subject as well as the
        # body, so it is read before the message is opened.
        subject = tlp_mod.subject(subject, tlp_label)

    try:
        send_letter(
            letter=letter,
            subject=subject,
            to_email=to,
            from_email=from_email,
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            smtp_user=smtp_user,
        )
        console.print(f"[green]✅ Letter sent to {escape(to)}[/green]")
    except Exception as e:
        console.print(f"[red]❌ Error: {escape(str(e))}[/red]")
        raise typer.Exit(1) from None


@app.command(name="batch-excel")
def batch_excel(
    file: str = typer.Argument(..., help="Excel file with APK paths or package names (.xlsx)"),
    output: str = typer.Option(None, "--output", "-o", help="Output Excel file path"),
    augment: bool = typer.Option(False, "--augment", "-a", help="Add results columns to input file"),
):
    """
    Audit APKs from an Excel file and write results back to Excel.

    The Excel file must have columns:
    - 'Package Name' or 'APK Path' (required)
    - 'App Name' (optional)
    - 'Platform Type', 'Platform' or 'OS' (optional)

    Examples:
        apkradar batch-excel registro.xlsx
        apkradar batch-excel registro.xlsx --output report.xlsx
        apkradar batch-excel registro.xlsx --augment
    """
    from apkradar.excel import read_apk_list, write_results
    from apkradar.scanner import ScanResult, scan

    console.print(f"\n[dim]Reading [bold]{escape(file)}[/bold]...[/dim]")

    try:
        rows = read_apk_list(file)
    except Exception as e:
        console.print(f"[red]❌ Error reading Excel: {escape(str(e))}[/red]")
        raise typer.Exit(1) from None

    if not rows:
        console.print("[yellow]⚠️  No APKs found in Excel file[/yellow]")
        raise typer.Exit(0)

    console.print(f"[dim]Found {len(rows)} apps to audit[/dim]\n")

    results = []
    has_non_android = any(row.non_android for row in rows)
    skip_counts: Counter[str] = Counter()
    for row in rows:
        path = row.apk_path or row.package_name
        console.print(f"[cyan]Auditing {escape(row.app_name or path)}...[/cyan]")

        reason = row.skip_reason
        if reason:
            result = ScanResult(
                apk_path=path,
                package_name=row.package_name,
                app_name=row.app_name,
                skipped=True,
                skip_reason=reason if has_non_android else "",
            )
            skip_counts[reason] += 1
            console.print(f"  [dim]⏭️  SKIPPED — {reason}[/dim]")
        else:
            result = scan(row.apk_path)
            if result.error:
                # A file that could not be opened yields a result that knows
                # neither name nor package, and the report row built from it
                # came out as `None | None | … | N/A`: the one line a reader most
                # needs to identify, unidentifiable. The registry knows both.
                result.app_name = result.app_name or row.app_name
                result.package_name = result.package_name or row.package_name
            # The same line as `batch`. The chain of ifs built here fell through
            # to "🟢 GOOD" for any other label, N/A included: a file that was
            # never opened came out GOOD, with 0 trackers.
            _batch_line(result)
        if result.error:
            console.print(f"  [red]❌ {escape(result.error)}[/red]")

        results.append(result)

    # Write output
    in_path = Path(file)
    out_path = output or str(in_path.with_name(f"{in_path.stem}_report.xlsx"))
    if augment:
        out_path = output or file

    console.print(f"\n[dim]Writing results to [bold]{escape(out_path)}[/bold]...[/dim]")

    try:
        write_results(
            results=results,
            output_path=out_path,
            input_path=file if augment else None,
            rows=[row.row_number for row in rows],
        )
        console.print(f"[green]✅ Report saved to {escape(out_path)}[/green]")
    except Exception as e:
        console.print(f"[red]❌ Error writing Excel: {escape(str(e))}[/red]")
        raise typer.Exit(1) from None

    for reason, count in skip_counts.items():
        console.print(f"[dim]⏭️  {count}/{len(results)} skipped — {reason}[/dim]")

    failed = sum(1 for r in results if r.error)
    if failed:
        console.print(f"[red]❌ {failed}/{len(results)} apps could not be audited[/red]")
        raise typer.Exit(1)


# Last, after every command is registered: placed before batch-excel, it ran
# the app with that command not yet defined, so `python -m apkradar.cli
# batch-excel` answered "No such command".
if __name__ == "__main__":
    app()
