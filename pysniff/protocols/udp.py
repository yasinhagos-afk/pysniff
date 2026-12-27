"""UDP datagram parsing (layer 4, connectionless)."""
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
