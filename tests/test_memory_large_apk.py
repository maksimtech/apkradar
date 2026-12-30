"""An APK of hundreds of megabytes must not cost many times its size in memory.

`mentions_of` turned the file into text and then lowercased the text. str.lower()
works on a copy with four bytes for each character, and reserves three times that
in case the text grows: the process used seven times the file, and tracemalloc,
which counts what is reserved, says fifteen. Lowercasing the bytes first brings
both to three. The digest needed the whole file in memory, and is now taken a
piece at a time.

Lowercasing bytes leaves the accented capitals of latin-1 (0xC0 to 0xDE) as they
are, where str.lower() changed them. No part of the search depends on them, and
the second half of this file holds the answers to that: it passes on the code from
before the change too.
"""
from __future__ import annotations

import hashlib
import tracemalloc
from collections.abc import Callable
from pathlib import Path

import pytest

from apkradar import extractor
from apkradar.content import Mention, mentions_of
from apkradar.scanner import scan

SIZE = 8 * 2**20
ACCENTED_CAPITALS = bytes(range(0xC0, 0xDF))


@pytest.fixture
def large(tmp_path) -> Path:
    path = tmp_path / "large.apk"
    path.write_bytes(bytes(range(256)) * (SIZE // 256))
    return path


def peak_in_files(call: Callable[[], object]) -> float:
    """The most memory Python held during `call`, as a multiple of the file's size."""
    tracemalloc.start()
    try:
        call()
        return tracemalloc.get_traced_memory()[1] / SIZE
    finally:
        tracemalloc.stop()


# ── how much memory ─────────────────────────────────────────────────────────


def test_looking_for_a_domain_stays_near_three_times_the_file(large):
    assert peak_in_files(lambda: mentions_of("example.com", large)) < 4


def test_the_digest_is_taken_without_loading_the_file(large, monkeypatch):
    """Stops at the step after the digest: androguard then loads the whole file."""

    def stop(_path):
        raise RuntimeError("the digest is done")

    monkeypatch.setattr(extractor, "abis_in_apk", stop)
    results = []

    assert peak_in_files(lambda: results.append(scan(str(large)))) < 0.5
    assert results[0].error == "the digest is done"
    assert results[0].sha256 == hashlib.sha256(large.read_bytes()).hexdigest()


# ── the same answers as before ──────────────────────────────────────────────


@pytest.mark.parametrize("byte", ACCENTED_CAPITALS, ids=hex)
def test_an_accented_capital_beside_the_domain_changes_nothing(tmp_path, byte):
    accent = bytes([byte])
    path = tmp_path / "app.apk"
    path.write_bytes(
        accent + b"Example.COM" + accent + b"\0"  # counted: neither neighbour belongs to a name
        b"not" + accent + b"-example.com\0"  # not counted: another name
        b"HTTPS://www.Example.com/" + accent + b"/Privacy" + accent + b"\0"  # counted, but no policy page
        b"HTTPS://Example.COM/" + accent + b"t" + accent + b"/Privacy\0"  # counted, and the policy page
    )

    assert mentions_of("example.com", path) == Mention(
        count=3, policy_url=f"HTTPS://Example.COM/{chr(byte)}t{chr(byte)}/Privacy"
    )


def test_the_policy_page_is_found_after_text_in_other_alphabets(tmp_path):
    """The page is cut out of the original bytes at the place found in the lowercased text."""
    path = tmp_path / "app.apk"
    path.write_bytes(
        ACCENTED_CAPITALS + "ÀÉÎÕÜ İstanbul ẞ Ωmega".encode() + b"\0https://Example.com/it/Privacy-Policy?Lang=IT\0"
    )

    assert mentions_of("EXAMPLE.com", path) == Mention(
        count=1, policy_url="https://Example.com/it/Privacy-Policy?Lang=IT"
    )
