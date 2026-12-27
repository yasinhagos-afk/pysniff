"""Decode one raw frame into every layer we understand.

This is the heart of the analyzer: it peels the "nested envelopes" in order
(Ethernet -> IPv4 -> TCP/UDP -> DNS) and keeps each layer it found on a single
Packet object. Everything else (printing, filters, streams, stats) reads Packets
instead of re-parsing bytes.
"""
import struct
from dataclasses import dataclass

from .protocols.dns import DNSMessage
from .protocols.ethernet import EthernetFrame
from .protocols.ipv4 import IPv4Packet
from .protocols.ports import service
from .protocols.tcp import TCPSegment
from .protocols.udp import UDPDatagram

ETHERTYPE_IPV4 = 0x0800
PROTO_TCP, PROTO_UDP = 6, 17


@dataclass
class Packet:
    timestamp: float               # seconds since the epoch, when it was captured
    raw: bytes                     # the untouched frame (kept so we can save pcaps)
    eth: EthernetFrame
    ip: IPv4Packet | None = None
    tcp: TCPSegment | None = None
    udp: UDPDatagram | None = None
    dns: DNSMessage | None = None
    app: str | None = None         # best guess at the application ("https", "dns")
    error: str | None = None       # set when a layer was malformed

    # Convenience accessors so filters and stats don't care whether it's TCP or UDP.
    @property
    def transport(self):
        return self.tcp or self.udp

    @property
    def src_port(self) -> int | None:
        return self.transport.src_port if self.transport else None

    @property
    def dst_port(self) -> int | None:
        return self.transport.dst_port if self.transport else None

    @property
    def length(self) -> int:
        return len(self.raw)


def decode(frame: bytes, timestamp: float) -> Packet:
    """Parse as many layers as possible. Never raises on bad input: a malformed
    packet comes back with .error set so the caller can still show it."""
    pkt = Packet(timestamp, frame, EthernetFrame.parse(frame))
    if pkt.eth.ethertype != ETHERTYPE_IPV4:
        return pkt  # ARP, IPv6, etc: we stop at layer 2 for now
    try:
        pkt.ip = IPv4Packet.parse(pkt.eth.payload)
        if pkt.ip.protocol == PROTO_TCP:
            pkt.tcp = TCPSegment.parse(pkt.ip.payload)
        elif pkt.ip.protocol == PROTO_UDP:
            pkt.udp = UDPDatagram.parse(pkt.ip.payload)
        if pkt.transport:
            pkt.app = service(pkt.src_port, pkt.dst_port)
        # DNS usually rides on UDP port 53 (mDNS, used for local discovery, on 5353).
        if pkt.udp and pkt.app in ("dns", "mdns"):
            pkt.dns = DNSMessage.parse(pkt.udp.payload)
    except (ValueError, struct.error, IndexError) as err:
        pkt.error = str(err) or type(err).__name__
    return pkt
