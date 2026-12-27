"""Live traffic statistics: who is talking, how much, and over what.

This is the "big picture" view. Instead of one line per packet, we keep running
counters and redraw a small dashboard once a second, the way `top` does for
processes. Counter (from the standard library) is a dict that counts things.
"""
import time
from collections import Counter

from .decode import Packet

BAR_WIDTH = 24


class TrafficStats:
    def __init__(self) -> None:
        self.started = None
        self.last_ts = None
        self.packets = 0
        self.bytes = 0
        self.protocols: Counter[str] = Counter()     # "TCP/https" -> packets
        self.talkers: Counter[str] = Counter()       # IP -> bytes sent + received
        self.conversations: Counter[tuple] = Counter()
        self.dns_names: Counter[str] = Counter()     # domain -> times looked up
        self.malformed = 0

    def add(self, pkt: Packet) -> None:
        self.started = self.started or pkt.timestamp
        self.last_ts = pkt.timestamp
        self.packets += 1
        self.bytes += pkt.length
        if pkt.error:
            self.malformed += 1
        if pkt.ip is None:
            self.protocols[pkt.eth.proto_name] += 1
            return
        label = pkt.ip.proto_name + (f"/{pkt.app}" if pkt.app else "")
        self.protocols[label] += 1
        # A "talker" gets credit for bytes in both directions.
        self.talkers[pkt.ip.src] += pkt.length
        self.talkers[pkt.ip.dst] += pkt.length
        self.conversations[tuple(sorted((pkt.ip.src, pkt.ip.dst)))] += pkt.length
        if pkt.dns and not pkt.dns.is_response:
            for q in pkt.dns.questions:
                self.dns_names[q.name] += 1

    @property
    def duration(self) -> float:
        if self.started is None:
            return 0.0
        return max(self.last_ts - self.started, 0.001)


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def bar(value: float, biggest: float) -> str:
    filled = int(BAR_WIDTH * value / biggest) if biggest else 0
    return "#" * filled + "." * (BAR_WIDTH - filled)


def render(stats: TrafficStats, top: int = 5) -> str:
    d = stats.duration or 1.0  # avoid dividing by zero before the first packet
    lines = [
        "pysniff dashboard" + (f"   (malformed: {stats.malformed})" if stats.malformed else ""),
        f"packets {stats.packets}   bytes {human_bytes(stats.bytes)}   "
        f"rate {stats.packets / d:.1f} pkt/s, {human_bytes(stats.bytes / d)}/s   over {d:.1f}s",
        "",
        "PROTOCOLS",
    ]
    most = stats.protocols.most_common(top)
    for name, count in most:
        lines.append(f"  {name:<14} {bar(count, most[0][1])} {count}")
    lines += ["", "TOP TALKERS (bytes in + out)"]
    most = stats.talkers.most_common(top)
    for ip, b in most:
        lines.append(f"  {ip:<15}  {bar(b, most[0][1])} {human_bytes(b)}")
    lines += ["", "TOP CONVERSATIONS"]
    for (a, b), n in stats.conversations.most_common(top):
        lines.append(f"  {a} <-> {b}  {human_bytes(n)}")
    if stats.dns_names:
        lines += ["", "DNS LOOKUPS"]
        for name, n in stats.dns_names.most_common(top):
            lines.append(f"  {name}  x{n}")
    return "\n".join(lines)


class LiveDashboard:
    """Redraws the dashboard at most once per `interval` seconds of wall time."""
    CLEAR = "\x1b[2J\x1b[H"  # ANSI escape codes: clear screen, move cursor to top-left

    def __init__(self, stats: TrafficStats, interval: float = 1.0) -> None:
        self.stats, self.interval, self._last = stats, interval, 0.0

    def maybe_draw(self) -> None:
        now = time.monotonic()
        if now - self._last >= self.interval:
            self._last = now
            print(self.CLEAR + render(self.stats), flush=True)
