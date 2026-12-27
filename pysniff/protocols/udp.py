"""UDP datagram parsing (layer 4: fast and fire-and-forget).

UDP adds just two things on top of IP: ports (so the right app gets the data)
and an optional checksum. No handshake, no sequence numbers, no resends. If a
datagram is lost, it's gone, and the app decides whether it cares.

That makes it ideal when speed beats perfection: DNS lookups (one question, one
answer), games, voice and video calls, and VPNs like WireGuard.

UDP header, always 8 bytes:

     0                   16                  31
    +--------------------+--------------------+
    |    source port     |  destination port  |
    +--------------------+--------------------+
    |      length        |      checksum      |
    +--------------------+--------------------+

* length covers the header plus the data, so data = length - 8 bytes.
"""
import struct
from dataclasses import dataclass


@dataclass
class UDPDatagram:
    src_port: int
    dst_port: int
    length: int
    checksum: int
    payload: bytes

    @classmethod
    def parse(cls, data: bytes) -> "UDPDatagram":
        if len(data) < 8:
            raise ValueError("datagram too short for a UDP header")
        src, dst, length, checksum = struct.unpack("!HHHH", data[:8])
        return cls(src, dst, length, checksum, data[8:length or None])
