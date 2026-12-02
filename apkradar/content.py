"""
APKRadar — asking the artifact whether it names a domain.

The third witness on who publishes an app, and the most constrained one. It
answers a single question about a single host — *does this package mention it,
and does the mention look deliberate* — and it cannot answer with a domain. That
is deliberate: a function that returns hosts would be a way to introduce a new
target to audit, and this exists only to corroborate a candidate that another
source already named.

Measured on 112 Where ARE U (SHA-256 af0db3dc…b751): the base APK names
`where.areu.lombardia.it` nine times, including the URL of its privacy notice,
and `beta80group.it` — the software house that built it — not once. The app knows
who publishes it. On abc 123 Tracing neither candidate appears at all, which is
the honest outcome for an app that says nothing about itself: no corroboration,
nothing established.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

# A mention is deliberate if the app points at a page of this kind, or if it
# names the host repeatedly. One bare occurrence is a coincidence until something
# else says otherwise: a string in a resource, a changelog, a comment.
POLICY_PAGES = (
    "privacy",
    "privacy-policy",
    "informativa",
    "terms",
    "termini",
    "legal",
    "tos",
)

# A policy page is a whole segment of the URL's path: the word itself, the word
# with more words after a hyphen or an underscore (terms-of-service,
# privacy_policy), and a file extension (privacy.html). The words used to be
# matched anywhere in the URL, so `/tostring.js`, `/legalese` and `?next=/privacy`
# were policy links: one unrelated URL made the Play domain verified, and the
# letter's art. 32 statements with it.
_POLICY_SEGMENT = re.compile(
    rf"(?:{'|'.join(map(re.escape, POLICY_PAGES))})(?:[-_][a-z0-9_-]*)?(?:\.[a-z0-9]+)?"
)

REPEATED_IS_DELIBERATE = 3

# Enough of a URL to report back, and no further: whatever follows a quote, a
# NUL or whitespace in a binary is not part of it.
_URL_TAIL = r"[^\s\x00\"'<>`\\]*"

# A domain ends where the host ends. Without this, `gameitech.in` matches inside
# `gameitech.info` and corroborates a host nobody named — and a dot followed by
# another label is not the end either: `example.com.br` is somebody else's
# domain, and `example.com.attacker.net/privacy` somebody else's policy. A dot
# with no label after it is the end of a sentence, and still counts.
_NOT_A_LABEL_CHAR = r"(?![a-z0-9\-]|\.[a-z0-9])"
_NOT_A_LABEL_CHAR_BEFORE = r"(?<![a-z0-9\-.])"

# Inside a URL the host is followed by a port, a path, a query, a fragment, or
# by nothing. Not by `@`: in `https://example.com@attacker.net/` the host is
# attacker.net, and example.com is only a user name.
_URL_HOST_END = r"(?=[:/?#\s\x00\"'<>`\\]|$)"

# The one prefix taken as the same host. `publisher.normalise_site` drops it
# from the site Play declares, so `https://www.example.com/privacy` in the APK
# is the very host the listing named — and was refused for the dot before it.
# Any other subdomain is still a different host.
_WWW = r"(?:www\.)?"


@dataclass(frozen=True)
class Mention:
    """What the package says about one host.

    `readable` is the difference between "the app does not mention it" and "the
    file could not be opened". Only the first is evidence.
    """

    count: int = 0
    policy_url: str | None = None
    readable: bool = True

    @property
    def deliberate(self) -> bool:
        if not self.readable:
            return False
        return bool(self.policy_url) or self.count >= REPEATED_IS_DELIBERATE


def mentions_of(domain: str, apk_path: str | Path) -> Mention:
    """How often `apk_path` names `domain`, and whether it points at a policy page.

    Reads the file as bytes. The compressed entries of an APK hide most of their
    strings, so this undercounts by design — it never overcounts, and one
    deliberate mention is all the question needs.
    """
    if not domain:
        return Mention()

    try:
        data = Path(apk_path).read_bytes()
    except OSError:
        return Mention(readable=False)

    name = domain.strip().lower()
    host = re.escape(name)
    text = data.decode("latin-1").lower()

    occurrences = re.findall(f"{_NOT_A_LABEL_CHAR_BEFORE}{_WWW}{host}{_NOT_A_LABEL_CHAR}", text)

    policy = None
    for match in re.finditer(
        f"https?://{_WWW}{host}{_URL_HOST_END}{_URL_TAIL}", text
    ):
        url = match.group()
        if _host_of(url) in (name, f"www.{name}") and _is_policy_page(url):
            policy = _as_written(data, match.start(), len(url))
            break

    return Mention(count=len(occurrences), policy_url=policy)


def _host_of(url: str) -> str | None:
    """The host the URL names, as a client reads it, or None when it cannot be read.

    The pattern finds the domain right after `https://`, and that is not
    enough: in `https://example.com:x@attacker.net/privacy` it is a user name
    and a password (RFC 3986 §3.2.1), and the `:` passed for a port (#159).
    urlsplit raises on some strings (`https://example.com:]`), which is an
    answer too: a URL nobody can open is no one's policy page, and the next
    one is still read.
    """
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _is_policy_page(url: str) -> bool:
    """Whether a segment of the URL's path, not its query or fragment, names a policy page."""
    return any(_POLICY_SEGMENT.fullmatch(segment) for segment in urlsplit(url).path.split("/"))


def _as_written(data: bytes, start: int, length: int) -> str:
    """The URL with its original capitalisation, since the search was lowercased."""
    return data[start : start + length].decode("latin-1")
