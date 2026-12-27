"""TCP segment parsing (layer 4, reliable stream)."""
import struct
from dataclasses import dataclass

FLAG_NAMES = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
              (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]


@dataclass
class TCPSegment:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    header_length: int  # bytes
    flags: int
    window: int
    payload: bytes

    @property
    def flag_names(self) -> list[str]:
        return [name for bit, name in FLAG_NAMES if self.flags & bit]

    @property
    def flags_str(self) -> str:
        return ",".join(self.flag_names) or "-"

    @classmethod
    def parse(cls, data: bytes) -> "TCPSegment":
        if len(data) < 20:
            raise ValueError("segment too short for a TCP header")
        src, dst, seq, ack, offset_reserved, flags, window = struct.unpack("!HHIIBBH", data[:16])
        header_length = (offset_reserved >> 4) * 4
        if header_length < 20 or header_length > len(data):
            raise ValueError("bad TCP data offset")
        return cls(src, dst, seq, ack, header_length, flags, window, data[header_length:])
