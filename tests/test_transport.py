import struct

from pysniff.cli import describe
from pysniff.protocols.ports import service
from pysniff.protocols.tcp import TCPSegment
from pysniff.protocols.udp import UDPDatagram
from tests.test_parsers import build_ipv4


def build_tcp(src=51000, dst=443, seq=1000, ack=0, flags=0x02, payload=b""):
    return struct.pack("!HHIIBBHHH", src, dst, seq, ack, 5 << 4, flags, 64240, 0, 0) + payload


def build_udp(src=53000, dst=53, payload=b"query"):
    return struct.pack("!HHHH", src, dst, 8 + len(payload), 0) + payload


def eth(ip_packet):
    return b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + ip_packet


def test_tcp_syn():
    seg = TCPSegment.parse(build_tcp())
    assert (seg.src_port, seg.dst_port) == (51000, 443)
    assert seg.flag_names == ["SYN"]
    assert seg.seq == 1000 and seg.window == 64240


def test_tcp_syn_ack_with_payload():
    seg = TCPSegment.parse(build_tcp(flags=0x12, ack=1001, payload=b"hi"))
    assert seg.flags_str == "SYN,ACK"
    assert seg.ack == 1001 and seg.payload == b"hi"


def test_udp_parse():
    dgram = UDPDatagram.parse(build_udp())
    assert (dgram.src_port, dgram.dst_port, dgram.length) == (53000, 53, 13)
    assert dgram.payload == b"query"


def test_service_lookup():
    assert service(51000, 443) == "https"
    assert service(53000, 53) == "dns"
    assert service(40000, 40001) is None


def test_describe_tcp_line():
    line = describe(eth(build_ipv4(proto=6, payload=build_tcp())))
    assert "192.168.1.10:51000" in line and "8.8.8.8:443" in line
    assert "TCP/https" in line and "[SYN]" in line


def test_describe_udp_line():
    line = describe(eth(build_ipv4(proto=17, payload=build_udp())))
    assert "UDP/dns" in line
