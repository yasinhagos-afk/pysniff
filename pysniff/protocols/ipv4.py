"""IPv4 header parsing (layer 3: getting across the internet).

IP is the addressing layer. Routers read the destination address and forward the
packet hop by hop toward it. IP is "best effort": packets can be dropped,
duplicated or reordered, and IP itself does nothing about it (TCP does).

IPv4 header, 20 bytes minimum (each row is 4 bytes):

     0       4       8              16      19            31
    +-------+-------+---------------+-------+--------------+
    |version|  IHL  |  DSCP / ECN   |      total length    |
    +-------+-------+---------------+-------+--------------+
    |        identification         | flags | frag offset  |
    +---------------+---------------+-------+--------------+
    |      TTL      |   protocol    |    header checksum   |
    +---------------+---------------+----------------------+
    |                    source address                    |
    +------------------------------------------------------+
    |                  destination address                 |
    +------------------------------------------------------+
    |               options (if IHL > 5) ...               |

* IHL (Internet Header Length) counts 4-byte words, so 5 means 20 bytes.
* TTL (Time To Live) drops by 1 at every router; at 0 the packet is discarded.
  That stops packets looping forever, and it's how traceroute works.
* protocol says what's inside: 1 = ICMP (ping), 6 = TCP, 17 = UDP.
"""
import socket
import struct
from dataclasses import dataclass

IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


@dataclass
class IPv4Packet:
    version: int
    header_length: int  # in bytes (IHL * 4)
    ttl: int
    protocol: int
    src: str
    dst: str
    total_length: int   # header + payload, in bytes
    payload: bytes

    @property
    def proto_name(self) -> str:
        return IP_PROTOCOLS.get(self.protocol, str(self.protocol))

    @classmethod
    def parse(cls, data: bytes) -> "IPv4Packet":
        if len(data) < 20:
            raise ValueError("packet too short for an IPv4 header")
        # The first byte packs two 4-bit fields. Shift right to get the top half,
        # mask with 0x0F (binary 00001111) to get the bottom half.
        version_ihl = data[0]
        version = version_ihl >> 4
        header_length = (version_ihl & 0x0F) * 4
        if header_length < 20:
            raise ValueError("bad IPv4 header length")
        (total_length,) = struct.unpack("!H", data[2:4])
        ttl, protocol = data[8], data[9]
        # inet_ntoa turns 4 raw bytes into dotted-quad text like "192.168.1.10".
        src = socket.inet_ntoa(data[12:16])
        dst = socket.inet_ntoa(data[16:20])
        # Ethernet pads tiny frames to 60 bytes, so trust total_length, not len(data),
        # to know where the real payload ends.
        return cls(version, header_length, ttl, protocol, src, dst,
                   total_length, data[header_length:total_length or None])
