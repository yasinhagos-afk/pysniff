"""Command line entry point: sudo python -m pysniff [-i eth0] [-c 10]"""
import argparse
import struct
from datetime import datetime

from .capture import packets
from .protocols.dns import DNSMessage
from .protocols.ethernet import EthernetFrame
from .protocols.ipv4 import IPv4Packet
from .protocols.ports import service
from .protocols.tcp import TCPSegment
from .protocols.udp import UDPDatagram


def describe(frame: bytes) -> str:
    eth = EthernetFrame.parse(frame)
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    if eth.ethertype != 0x0800:
        return f"{ts}  {eth.src_mac} -> {eth.dst_mac}  {eth.proto_name}"

    ip = IPv4Packet.parse(eth.payload)
    src, dst, detail = ip.src, ip.dst, f"ttl={ip.ttl} len={ip.total_length}"

    if ip.protocol == 6:
        tcp = TCPSegment.parse(ip.payload)
        src, dst = f"{ip.src}:{tcp.src_port}", f"{ip.dst}:{tcp.dst_port}"
        detail = f"[{tcp.flags_str}] seq={tcp.seq} ack={tcp.ack} win={tcp.window} len={len(tcp.payload)}"
        app = service(tcp.src_port, tcp.dst_port)
    elif ip.protocol == 17:
        udp = UDPDatagram.parse(ip.payload)
        src, dst = f"{ip.src}:{udp.src_port}", f"{ip.dst}:{udp.dst_port}"
        detail = f"len={len(udp.payload)}"
        app = service(udp.src_port, udp.dst_port)
        if app in ("dns", "mdns"):
            try:
                detail = DNSMessage.parse(udp.payload).summary()
            except (ValueError, struct.error):
                detail += " (undecodable DNS)"
    else:
        app = None

    label = ip.proto_name + (f"/{app}" if app else "")
    return f"{ts}  {src:>21} -> {dst:<21}  {label:<12} {detail}"


def main() -> None:
    parser = argparse.ArgumentParser(description="pysniff packet analyzer")
    parser.add_argument("-i", "--interface", help="interface to capture on (default: all)")
    parser.add_argument("-c", "--count", type=int, default=0, help="stop after N packets")
    args = parser.parse_args()

    for n, frame in enumerate(packets(args.interface), start=1):
        try:
            print(describe(frame))
        except ValueError as err:
            print(f"malformed frame: {err}")
        if args.count and n >= args.count:
            break


if __name__ == "__main__":
    main()
