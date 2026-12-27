"""Command line entry point: sudo python -m pysniff [-i eth0] [-c 10]"""
import argparse
from datetime import datetime

from .capture import packets
from .protocols.ethernet import EthernetFrame
from .protocols.ipv4 import IPv4Packet


def describe(frame: bytes) -> str:
    eth = EthernetFrame.parse(frame)
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    if eth.ethertype == 0x0800:
        ip = IPv4Packet.parse(eth.payload)
        return f"{ts}  {ip.src:>15} -> {ip.dst:<15}  {ip.proto_name:<5} ttl={ip.ttl} len={ip.total_length}"
    return f"{ts}  {eth.src_mac} -> {eth.dst_mac}  {eth.proto_name}"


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
