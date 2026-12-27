from pysniff.protocols.ethernet import EthernetFrame
from pysniff.protocols.ipv4 import IPv4Packet
from tests.helpers import build_ipv4


def test_ethernet_parse():
    frame = bytes.fromhex("ffffffffffff") + bytes.fromhex("001122334455") + b"\x08\x00" + b"data"
    eth = EthernetFrame.parse(frame)
    assert eth.dst_mac == "ff:ff:ff:ff:ff:ff"
    assert eth.src_mac == "00:11:22:33:44:55"
    assert eth.proto_name == "IPv4"
    assert eth.payload == b"data"


def test_ipv4_parse():
    ip = IPv4Packet.parse(build_ipv4())
    assert ip.version == 4
    assert ip.header_length == 20
    assert ip.ttl == 64
    assert ip.proto_name == "UDP"
    assert (ip.src, ip.dst) == ("192.168.1.10", "8.8.8.8")
    assert ip.payload == b"hello"


def test_ipv4_ignores_ethernet_padding():
    ip = IPv4Packet.parse(build_ipv4(payload=b"hi") + b"\x00" * 10)
    assert ip.payload == b"hi"
