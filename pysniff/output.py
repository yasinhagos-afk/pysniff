"""Turn a decoded Packet into one human-readable line."""
from datetime import datetime

from .decode import Packet


def format_line(pkt: Packet) -> str:
    ts = datetime.fromtimestamp(pkt.timestamp).strftime("%H:%M:%S.%f")[:-3]

    # Not IPv4 (ARP, IPv6...): all we know are the MAC addresses.
    if pkt.ip is None:
        return f"{ts}  {pkt.eth.src_mac} -> {pkt.eth.dst_mac}  {pkt.eth.proto_name}"

    ip = pkt.ip
    src, dst = ip.src, ip.dst
    detail = f"ttl={ip.ttl} len={ip.total_length}"

    if pkt.transport:
        # Show ip:port pairs, since the port tells you which app is talking.
        src, dst = f"{ip.src}:{pkt.src_port}", f"{ip.dst}:{pkt.dst_port}"
    if pkt.tcp:
        t = pkt.tcp
        detail = f"[{t.flags_str}] seq={t.seq} ack={t.ack} win={t.window} len={len(t.payload)}"
    elif pkt.udp:
        detail = pkt.dns.summary() if pkt.dns else f"len={len(pkt.udp.payload)}"
    if pkt.error:
        detail += f"  (malformed: {pkt.error})"

    label = ip.proto_name + (f"/{pkt.app}" if pkt.app else "")
    return f"{ts}  {src:>21} -> {dst:<21}  {label:<12} {detail}"
