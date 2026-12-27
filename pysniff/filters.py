"""Packet filters: show only the traffic you care about.

Real tools like tcpdump compile filter expressions ("tcp port 443") into
bytecode that runs in the kernel. We keep it simple and readable: a Filter is a
set of optional conditions, and a packet must match *all* of them.
"""
from dataclasses import dataclass

from .decode import Packet


@dataclass
class Filter:
    proto: str | None = None   # "tcp", "udp", "icmp", "dns", "arp"
    port: int | None = None    # matches source OR destination port
    host: str | None = None    # matches source OR destination IP

    def matches(self, pkt: Packet) -> bool:
        if self.proto and not self._proto_matches(pkt):
            return False
        if self.port is not None and self.port not in (pkt.src_port, pkt.dst_port):
            return False
        if self.host and (pkt.ip is None or self.host not in (pkt.ip.src, pkt.ip.dst)):
            return False
        return True

    def _proto_matches(self, pkt: Packet) -> bool:
        p = self.proto.lower()
        if p == "arp":
            return pkt.eth.proto_name == "ARP"
        if p == "dns":
            return pkt.dns is not None
        # tcp / udp / icmp: compare against the IP header's protocol field.
        return pkt.ip is not None and pkt.ip.proto_name.lower() == p
