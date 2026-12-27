import struct

import pytest

from pysniff.decode import decode
from pysniff.output import format_line
from pysniff.protocols.dns import DNSMessage, read_name
from tests.helpers import build_query, build_response, encode_name, udp_frame


def test_read_plain_name():
    data = encode_name("www.example.com")
    assert read_name(data, 0) == ("www.example.com", len(data))


def test_parse_query():
    msg = DNSMessage.parse(build_query("github.com", qtype=28))
    assert not msg.is_response
    assert msg.questions[0].name == "github.com"
    assert msg.summary() == "query AAAA github.com"


def test_parse_response_with_compression():
    msg = DNSMessage.parse(build_response())
    assert msg.is_response and msg.rcode_name == "NOERROR"
    assert msg.answers[0].name == "github.com"
    assert msg.answers[0].value == "140.82.112.4"
    assert msg.answers[0].ttl == 60
    assert msg.summary() == "response A github.com -> 140.82.112.4"


def test_nxdomain():
    data = bytearray(build_query("nope.invalid"))
    data[2:4] = struct.pack("!H", 0x8183)
    assert DNSMessage.parse(bytes(data)).summary() == "response A nope.invalid -> NXDOMAIN"


def test_pointer_loop_is_rejected():
    with pytest.raises(ValueError):
        read_name(b"\xc0\x00", 0)


def test_line_shows_dns_summary():
    line = format_line(decode(udp_frame(payload=build_query()), 0))
    assert "UDP/dns" in line and "query A github.com" in line
