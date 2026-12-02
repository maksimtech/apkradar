"""A ClientHello is read from the client's byte stream, not from one segment.

A ClientHello is one handshake message, which TLS may carry in several records
(RFC 8446 §5.1), and TCP cuts the stream into segments wherever it likes (RFC
9293). `_server_name` read the first segment on its own: cut inside the name it
returned a prefix, `ads.stra` for `ads.straddle.example`, and cut before the
extension it returned nothing and the flow was named by DNS or by its address.

PCAPdroid's VPN interface has an MTU near 10,000 and hid this. tcpdump on an
emulator, or any network with a 1,500-byte MTU, does not: 67 of the 172
ClientHellos in six real captures are longer than 1,460 bytes because of the
X25519MLKEM768 key share, and cut at that MSS, 27 names were lost and 2 were
truncated. The ClientHello here carries 1,600 bytes of key share, the 1,216 of
X25519MLKEM768 and room for the other extensions of a real one. At 1,691 bytes
it is as long as those 67 are, which run up to 1,841.
"""

from __future__ import annotations

import pytest

from apkradar import observe
from tests.capture_files import client_hello, dns_response, ip, tcp, udp, write_capture

PHONE = "10.215.173.1"
SERVER = "203.0.113.10"
DNS = "10.215.173.2"
NAME = "ads.straddle.example"
HELLO = client_hello(NAME, key_share=1600)


def segments(data: bytes, cuts: list[int], isn: int = 1000) -> list[tuple[int, bytes]]:
    """`data` cut at the given offsets, each piece with its sequence number."""
    edges = [0, *cuts, len(data)]
    return [((isn + a) % 2**32, data[a:b]) for a, b in zip(edges, edges[1:], strict=False)]


def names(tmp_path, pieces: list[tuple[int, bytes]], dns_name: str | None = None) -> dict[str, frozenset]:
    packets = []
    if dns_name:
        packets.append((99.0, ip(DNS, PHONE, udp(53, 50000, dns_response(dns_name, SERVER)))))
    packets += [(100.0 + i / 10, ip(PHONE, SERVER, tcp(40001, 443, data, seq=seq)))
                for i, (seq, data) in enumerate(pieces)]
    capture = observe.read_capture(write_capture(tmp_path / "c.pcap", packets))
    return {h.host: h.how for h in capture.hosts}


def test_the_hello_is_longer_than_one_segment():
    assert len(HELLO) > 1460


def test_a_cut_inside_the_name_gives_the_whole_name(tmp_path):
    inside = HELLO.index(NAME.encode()) + 8
    assert names(tmp_path, segments(HELLO, [inside])) == {NAME: frozenset({"tls"})}


def test_a_cut_before_the_extension_still_gives_the_tls_name(tmp_path):
    """Read from the first segment alone this was no name, and the DNS answer
    for the address named the flow."""
    found = names(tmp_path, segments(HELLO, [1460]), dns_name="other.example")
    assert found == {NAME: frozenset({"tls"})}


def test_segments_out_of_order_are_put_back_in_order(tmp_path):
    first, second = segments(HELLO, [1460])
    assert names(tmp_path, [second, first]) == {NAME: frozenset({"tls"})}


def test_a_retransmitted_segment_changes_nothing(tmp_path):
    first, second = segments(HELLO, [1460])
    assert names(tmp_path, [first, first, second, second]) == {NAME: frozenset({"tls"})}


def test_a_hello_over_several_records_is_read_whole(tmp_path):
    hello = client_hello(NAME, key_share=1600, record_size=300)
    assert hello.count(b"\x16\x03\x01") >= 5
    assert names(tmp_path, segments(hello, [500, 1000, 1400])) == {NAME: frozenset({"tls"})}


def test_the_sequence_number_may_wrap(tmp_path):
    assert names(tmp_path, segments(HELLO, [1460], isn=2**32 - 700)) == {NAME: frozenset({"tls"})}


def test_a_hello_whose_rest_never_came_gives_no_name_rather_than_a_prefix(tmp_path):
    """The capture stops, or the segment was lost: there is no name, and the flow
    is named the way one without TLS is. A prefix is a host that does not exist."""
    inside = HELLO.index(NAME.encode()) + 8
    first = segments(HELLO, [inside])[0]
    assert names(tmp_path, [first], dns_name="other.example") == {"other.example": frozenset({"dns"})}


def test_a_gap_is_not_read_across(tmp_path):
    """The first and the third pieces arrived, the second did not: the name in
    the third is not read as if it followed the first."""
    pieces = segments(HELLO, [600, 1200])
    assert names(tmp_path, [pieces[0], pieces[2]], dns_name="other.example") == {
        "other.example": frozenset({"dns"})}


def test_a_short_hello_in_one_segment_is_read_as_before(tmp_path):
    assert names(tmp_path, segments(client_hello("a.example"), [])) == {"a.example": frozenset({"tls"})}


# A malformed ClientHello gives no name, and a field that runs past its end is
# not read as a shorter one. These are derived from a valid hello, byte by byte:
# no capture held one.
SHORT = observe._handshake(client_hello("ads.example"))
BODY = SHORT[4:]
# Offsets in BODY: 34 session id length, 35 cipher suites length, 39 compression
# methods length, 41 extensions length, 45 server_name extension length,
# 49 the first entry's kind, 50 its length.


def record(handshake: bytes) -> bytes:
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def changed(at: int, value: bytes) -> bytes:
    return BODY[:at] + value + BODY[at + len(value):]


def plus_one(at: int) -> bytes:
    return changed(at, (int.from_bytes(BODY[at:at + 2], "big") + 1).to_bytes(2, "big"))


@pytest.mark.parametrize(("stream", "expected"), [
    (record(b"\x01\x00"), (False, None)),                                  # not 4 bytes of header yet
    (record(b"\x02" + SHORT[1:]), (True, None)),                           # a ServerHello, not a ClientHello
    (record(b"\x01" + (observe._HELLO_LIMIT + 1).to_bytes(3, "big")), (True, None)),  # longer than any
    (record(SHORT), (True, "ads.example")),
], ids=["header-cut", "not-a-client-hello", "over-the-limit", "valid"])
def test_the_handshake_header_is_checked_before_the_body(stream, expected):
    assert observe._server_name(stream) == expected


@pytest.mark.parametrize("hello", [
    BODY[:34],                  # cut before the session id
    BODY[:35],                  # cut before the cipher suites
    BODY[:37],                  # cipher suites cut
    BODY[:40],                  # compression methods cut
    changed(41, b"\xff\xff"),   # extensions longer than the body
    plus_one(45),               # server_name extension longer than the extensions
    plus_one(50),               # its entry longer than the extension
    changed(49, b"\x01"),       # its only entry is not a host_name
    BODY[:41] + b"\x00\x00",    # no extensions, so no server_name
], ids=["session-id", "cipher-suites", "cipher-suites-cut", "compression", "extensions",
        "extension", "entry", "not-host-name", "no-extensions"])
def test_a_malformed_hello_gives_no_name(hello):
    assert observe._name_in(BODY) == "ads.example", "the body they are derived from has one"
    assert observe._name_in(hello) is None
