import struct

from pysniff.cli import describe
from pysniff.protocols.dns import DNSMessage, read_name
from tests.test_parsers import build_ipv4
from tests.test_transport import build_udp, eth


def encode_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def build_query(name="github.com", qtype=1, msg_id=0x1234):
    return struct.pack("!HHHHHH", msg_id, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", qtype, 1)


def build_response(name="github.com", ip=bytes([140, 82, 112, 4])):
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = encode_name(name) + struct.pack("!HH", 1, 1)
    # answer name is a compression pointer back to offset 12 (the question name)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip
    return header + question + answer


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
    import pytest
    with pytest.raises(ValueError):
        read_name(b"\xc0\x00", 0)


def test_describe_shows_dns_summary():
    line = describe(eth(build_ipv4(proto=17, payload=build_udp(payload=build_query()))))
    assert "UDP/dns" in line and "query A github.com" in line
