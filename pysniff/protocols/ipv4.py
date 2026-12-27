"""IPv4 header parsing (layer 3)."""
import socket
import struct
from dataclasses import dataclass

IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


@dataclass
class IPv4Packet:
    version: int
    header_length: int  # bytes
    ttl: int
    protocol: int
    src: str
    dst: str
    total_length: int
    payload: bytes

    @property
    def proto_name(self) -> str:
        return IP_PROTOCOLS.get(self.protocol, str(self.protocol))

    @classmethod
    def parse(cls, data: bytes) -> "IPv4Packet":
        if len(data) < 20:
            raise ValueError("packet too short for an IPv4 header")
        version_ihl = data[0]
        version = version_ihl >> 4
        header_length = (version_ihl & 0x0F) * 4
        total_length, = struct.unpack("!H", data[2:4])
        ttl, protocol = data[8], data[9]
        src = socket.inet_ntoa(data[12:16])
        dst = socket.inet_ntoa(data[16:20])
        return cls(version, header_length, ttl, protocol, src, dst,
                   total_length, data[header_length:total_length or None])
