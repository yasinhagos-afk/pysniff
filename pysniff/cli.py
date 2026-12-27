"""Command line entry point.

    sudo python3 -m pysniff                      # everything, all interfaces
    sudo python3 -m pysniff -i eth0 -c 20        # 20 packets from eth0
    sudo python3 -m pysniff --proto tcp --port 443
    sudo python3 -m pysniff --host 8.8.8.8
    sudo python3 -m pysniff --port 80 --streams      # list TCP conversations at the end
    sudo python3 -m pysniff --port 80 --follow 0     # print what stream 0 said, both ways
    sudo python3 -m pysniff -w capture.pcap          # save to a file (opens in Wireshark)
    python3 -m pysniff -r examples/sample.pcap       # read a file: no root needed
    sudo python3 -m pysniff --stats                  # live dashboard: top talkers, protocols, DNS
"""
import argparse
import time
from typing import Iterator

from .capture import packets
from .decode import decode
from .filters import Filter
from .output import format_line
from .pcap import PcapWriter, read_pcap
from .stats import LiveDashboard, TrafficStats, render
from .streams import StreamTracker, format_follow, format_stream_table


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pysniff", description="A packet analyzer built from scratch.")
    parser.add_argument("-i", "--interface", help="interface to capture on (default: all)")
    parser.add_argument("-c", "--count", type=int, default=0, help="stop after N matching packets")
    parser.add_argument("-r", "--read", metavar="FILE", help="read packets from a .pcap file instead of the network")
    parser.add_argument("-w", "--write", metavar="FILE", help="also save matching packets to a .pcap file")
    parser.add_argument("--stats", action="store_true", help="show a live dashboard instead of one line per packet")
    f = parser.add_argument_group("filters (all must match)")
    f.add_argument("--proto", choices=["tcp", "udp", "icmp", "dns", "arp"], help="protocol")
    f.add_argument("--port", type=int, help="source or destination port")
    f.add_argument("--host", help="source or destination IPv4 address")
    s = parser.add_argument_group("TCP streams (shown when the capture ends: Ctrl+C or -c)")
    s.add_argument("--streams", action="store_true", help="list every TCP conversation")
    s.add_argument("--follow", metavar="N|IP:PORT",
                   help="reassemble one stream's data, like Wireshark's Follow TCP Stream")
    return parser


def source(args) -> Iterator[tuple[float, bytes]]:
    """Where packets come from: a saved file, or the live network."""
    if args.read:
        yield from read_pcap(args.read)
    else:
        for frame in packets(args.interface):
            yield time.time(), frame


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    flt = Filter(args.proto, args.port, args.host)
    tracker = StreamTracker()
    writer = PcapWriter(args.write) if args.write else None
    stats = TrafficStats()
    dashboard = LiveDashboard(stats) if args.stats and not args.read else None
    shown = 0
    try:
        for timestamp, frame in source(args):
            pkt = decode(frame, timestamp)
            if not flt.matches(pkt):
                continue
            if writer:
                writer.write(timestamp, frame)
            tracker.add(pkt)
            stats.add(pkt)
            if dashboard:
                dashboard.maybe_draw()
            elif not (args.follow or args.stats):  # those modes print a report at the end
                print(format_line(pkt))
            shown += 1
            if args.count and shown >= args.count:
                break
    except KeyboardInterrupt:
        pass  # Ctrl+C is the normal way to stop a capture
    except PermissionError:
        raise SystemExit("Raw sockets need root. Try: sudo python3 -m pysniff")
    except (FileNotFoundError, ValueError) as err:
        raise SystemExit(f"Can't read capture: {err}")
    finally:
        if writer:
            writer.close()
    if args.stats:
        print(("\x1b[2J\x1b[H" if dashboard else "") + render(stats))
    report_streams(tracker, args)


def report_streams(tracker: StreamTracker, args) -> None:
    if args.streams:
        print("\n" + format_stream_table(tracker))
    if args.follow:
        stream = tracker.find(args.follow)
        print(format_follow(stream) if stream else f"No TCP stream matches {args.follow!r}.")


if __name__ == "__main__":
    main()
