"""Command line entry point.

    sudo python3 -m pysniff                      # everything, all interfaces
    sudo python3 -m pysniff -i eth0 -c 20        # 20 packets from eth0
    sudo python3 -m pysniff --proto tcp --port 443
    sudo python3 -m pysniff --host 8.8.8.8
"""
import argparse
import time

from .capture import packets
from .decode import decode
from .filters import Filter
from .output import format_line


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pysniff", description="A packet analyzer built from scratch.")
    parser.add_argument("-i", "--interface", help="interface to capture on (default: all)")
    parser.add_argument("-c", "--count", type=int, default=0, help="stop after N matching packets")
    f = parser.add_argument_group("filters (all must match)")
    f.add_argument("--proto", choices=["tcp", "udp", "icmp", "dns", "arp"], help="protocol")
    f.add_argument("--port", type=int, help="source or destination port")
    f.add_argument("--host", help="source or destination IPv4 address")
    return parser


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    flt = Filter(args.proto, args.port, args.host)
    shown = 0
    try:
        for frame in packets(args.interface):
            pkt = decode(frame, time.time())
            if not flt.matches(pkt):
                continue
            print(format_line(pkt))
            shown += 1
            if args.count and shown >= args.count:
                break
    except KeyboardInterrupt:
        pass  # Ctrl+C is the normal way to stop a capture
    except PermissionError:
        raise SystemExit("Raw sockets need root. Try: sudo python3 -m pysniff")


if __name__ == "__main__":
    main()
