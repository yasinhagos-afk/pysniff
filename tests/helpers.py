"""Build fake packets byte by byte, so tests don't need root or a network."""
import socket
import struct


def encode_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def build_ipv4(src="192.168.1.10", dst="8.8.8.8", proto=17, payload=b"hello", ttl=64):
    total = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, ttl, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + payload


def build_tcp(src=51000, dst=443, seq=1000, ack=0, flags=0x02, payload=b"", window=64240):
    return struct.pack("!HHIIBBHHH", src, dst, seq, ack, 5 << 4, flags, window, 0, 0) + payload


def build_udp(src=53000, dst=53, payload=b"query"):
    return struct.pack("!HHHH", src, dst, 8 + len(payload), 0) + payload


def build_query(name="github.com", qtype=1, msg_id=0x1234):
    return (struct.pack("!HHHHHH", msg_id, 0x0100, 1, 0, 0, 0)
            + encode_name(name) + struct.pack("!HH", qtype, 1))


def build_response(name="github.com", ip=bytes([140, 82, 112, 4]), msg_id=0x1234):
    header = struct.pack("!HHHHHH", msg_id, 0x8180, 1, 1, 0, 0)
    question = encode_name(name) + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip  # 0xc00c = pointer to offset 12
    return header + question + answer


def eth(ip_packet: bytes, src_mac=b"\xbb" * 6, dst_mac=b"\xaa" * 6) -> bytes:
    return dst_mac + src_mac + b"\x08\x00" + ip_packet


def tcp_frame(src="192.168.1.10", dst="140.82.112.4", sport=51000, dport=443, **kw) -> bytes:
    return eth(build_ipv4(src, dst, proto=6, payload=build_tcp(sport, dport, **kw)))


def udp_frame(src="192.168.1.10", dst="8.8.8.8", sport=53000, dport=53, payload=b"x") -> bytes:
    return eth(build_ipv4(src, dst, proto=17, payload=build_udp(sport, dport, payload)))
