"""Ethernet II frame parsing (layer 2: the local network).

Ethernet moves a frame from one network card to another on the *same* local
network (your laptop -> your Wi-Fi router). It knows nothing about the internet;
that is IP's job, one layer up.

Ethernet II header, 14 bytes:

     0                   6                   12      14
    +-------------------+-------------------+-------+------------------
    |  destination MAC  |    source MAC     | type  |  payload ...
    +-------------------+-------------------+-------+------------------

* MAC address: 6 bytes burned into (or assigned to) a network card.
* EtherType: 2 bytes saying what is inside the payload (0x0800 means IPv4).
"""
import struct
from dataclasses import dataclass

# The EtherType values we care about. The full list is maintained by the IEEE.
ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}


def mac_to_str(raw: bytes) -> str:
    """Turn 6 raw bytes into the familiar aa:bb:cc:dd:ee:ff form."""
    return ":".join(f"{b:02x}" for b in raw)


@dataclass
class EthernetFrame:
    dst_mac: str
    src_mac: str
    ethertype: int
    payload: bytes  # everything after the 14-byte header (usually an IP packet)

    @property
    def proto_name(self) -> str:
        return ETHERTYPES.get(self.ethertype, hex(self.ethertype))

    @classmethod
    def parse(cls, data: bytes) -> "EthernetFrame":
        if len(data) < 14:
            raise ValueError("frame too short for an Ethernet header")
        # struct format "!6s6sH":
        #   !   network byte order (big-endian), which every internet protocol uses
        #   6s  6 raw bytes (destination MAC)
        #   6s  6 raw bytes (source MAC)
        #   H   unsigned 16-bit integer (EtherType)
        dst, src, ethertype = struct.unpack("!6s6sH", data[:14])
        return cls(mac_to_str(dst), mac_to_str(src), ethertype, data[14:])
