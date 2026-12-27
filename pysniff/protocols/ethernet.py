"""Ethernet II frame parsing (layer 2)."""
import struct
from dataclasses import dataclass

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}


def mac_to_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


@dataclass
class EthernetFrame:
    dst_mac: str
    src_mac: str
    ethertype: int
    payload: bytes

    @property
    def proto_name(self) -> str:
        return ETHERTYPES.get(self.ethertype, hex(self.ethertype))

    @classmethod
    def parse(cls, data: bytes) -> "EthernetFrame":
        if len(data) < 14:
            raise ValueError("frame too short for an Ethernet header")
        dst, src, ethertype = struct.unpack("!6s6sH", data[:14])
        return cls(mac_to_str(dst), mac_to_str(src), ethertype, data[14:])
