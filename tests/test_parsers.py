import socket
import struct

from pysniff.protocols.ethernet import EthernetFrame
from pysniff.protocols.ipv4 import IPv4Packet


def build_ipv4(src="192.168.1.10", dst="8.8.8.8", proto=17, payload=b"hello"):
    total = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + payload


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
