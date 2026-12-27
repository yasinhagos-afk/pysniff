from pysniff.decode import decode
from pysniff.output import format_line
from pysniff.protocols.ports import service
from pysniff.protocols.tcp import TCPSegment
from pysniff.protocols.udp import UDPDatagram
from tests.helpers import build_tcp, build_udp, tcp_frame, udp_frame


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


def test_format_tcp_line():
    line = format_line(decode(tcp_frame(), 0))
    assert "192.168.1.10:51000" in line and "140.82.112.4:443" in line
    assert "TCP/https" in line and "[SYN]" in line


def test_format_udp_line():
    assert "UDP/dns" in format_line(decode(udp_frame(), 0))


def test_malformed_packet_does_not_crash():
    pkt = decode(udp_frame(payload=b"\x00\x01"), 0)  # 2 bytes is not a DNS message
    assert pkt.error
    assert "malformed" in format_line(pkt)
