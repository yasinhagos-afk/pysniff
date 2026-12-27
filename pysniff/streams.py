"""Group TCP packets into conversations and reassemble the bytes.

A TCP connection is identified by four numbers, the "4-tuple":
    (client IP, client port, server IP, server port)
Packets flow both ways, so A->B and B->A belong to the same stream. We sort the
two endpoints to get one key for both directions.

TCP numbers every byte it sends with a *sequence number*. Packets can arrive out
of order, or twice (a retransmission), so to rebuild the original data we:
  1. store each segment's payload under its sequence number,
  2. sort by sequence number,
  3. skip any bytes we've already placed (duplicates/overlaps).
This is exactly what your OS does before handing data to an app.
"""
from dataclasses import dataclass, field

from .decode import Packet

Endpoint = tuple[str, int]  # ("192.168.1.10", 51000)


def stream_key(pkt: Packet) -> tuple[Endpoint, Endpoint]:
    a = (pkt.ip.src, pkt.tcp.src_port)
    b = (pkt.ip.dst, pkt.tcp.dst_port)
    return (a, b) if a <= b else (b, a)


@dataclass
class Direction:
    """One side's data. ISN = Initial Sequence Number, chosen randomly in the SYN."""
    isn: int | None = None
    segments: dict[int, bytes] = field(default_factory=dict)

    def add(self, seq: int, payload: bytes, syn: bool) -> None:
        if syn:
            self.isn = seq  # the SYN itself uses up one sequence number
        if payload:
            # Keep the longest payload seen for this seq (a retransmit may carry more).
            if len(payload) > len(self.segments.get(seq, b"")):
                self.segments[seq] = payload

    def reassemble(self) -> bytes:
        out = bytearray()
        next_seq = None
        for seq in sorted(self.segments):
            data = self.segments[seq]
            if next_seq is None:
                next_seq = seq
            if seq + len(data) <= next_seq:
                continue                      # entirely duplicate: already have it
            if seq < next_seq:
                data = data[next_seq - seq:]  # partial overlap: keep only the new part
            # (If seq > next_seq there's a gap: a lost packet. We just carry on.)
            out += data
            next_seq = max(next_seq, seq) + len(data)
        return bytes(out)


@dataclass
class Stream:
    index: int
    client: Endpoint                  # whoever sent the first packet we saw
    server: Endpoint
    packets: int = 0
    bytes: int = 0
    flags_seen: set[str] = field(default_factory=set)
    directions: dict[Endpoint, Direction] = field(default_factory=dict)

    @property
    def state(self) -> str:
        if "RST" in self.flags_seen:
            return "reset"
        if "FIN" in self.flags_seen:
            return "closed"
        if "SYN" in self.flags_seen:
            return "open"
        return "mid-stream"           # we started capturing after the handshake

    def data_from(self, endpoint: Endpoint) -> bytes:
        d = self.directions.get(endpoint)
        return d.reassemble() if d else b""


class StreamTracker:
    def __init__(self) -> None:
        self.streams: dict[tuple[Endpoint, Endpoint], Stream] = {}

    def add(self, pkt: Packet) -> Stream | None:
        if pkt.tcp is None or pkt.ip is None:
            return None
        key = stream_key(pkt)
        src = (pkt.ip.src, pkt.tcp.src_port)
        dst = (pkt.ip.dst, pkt.tcp.dst_port)
        stream = self.streams.get(key)
        if stream is None:
            stream = Stream(len(self.streams), client=src, server=dst)
            self.streams[key] = stream
        stream.packets += 1
        stream.bytes += len(pkt.tcp.payload)
        stream.flags_seen.update(pkt.tcp.flag_names)
        direction = stream.directions.setdefault(src, Direction())
        direction.add(pkt.tcp.seq, pkt.tcp.payload, "SYN" in pkt.tcp.flag_names)
        return stream

    def find(self, spec: str) -> Stream | None:
        """Find a stream by index ("3") or by either endpoint ("10.0.0.5:51000")."""
        for s in self.streams.values():
            if spec.isdigit() and s.index == int(spec):
                return s
            if spec in (f"{s.client[0]}:{s.client[1]}", f"{s.server[0]}:{s.server[1]}"):
                return s
        return None


def printable(data: bytes, limit: int = 4000) -> str:
    """Show text as text and binary (like TLS) as dots, the way Wireshark does."""
    text = "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data[:limit])
    return text + (f"\n... ({len(data) - limit} more bytes)" if len(data) > limit else "")


def format_stream_table(tracker: StreamTracker) -> str:
    lines = [f"{'#':>3}  {'client':<21}  {'server':<21}  {'pkts':>5}  {'bytes':>8}  state"]
    for s in tracker.streams.values():
        c, v = f"{s.client[0]}:{s.client[1]}", f"{s.server[0]}:{s.server[1]}"
        lines.append(f"{s.index:>3}  {c:<21}  {v:<21}  {s.packets:>5}  {s.bytes:>8}  {s.state}")
    return "\n".join(lines)


def format_follow(stream: Stream) -> str:
    c, v = stream.client, stream.server
    out = [f"=== stream {stream.index}: {c[0]}:{c[1]} <-> {v[0]}:{v[1]} ({stream.state}) ===",
           f"--- {c[0]}:{c[1]} -> {v[0]}:{v[1]} ---", printable(stream.data_from(c)),
           f"--- {v[0]}:{v[1]} -> {c[0]}:{c[1]} ---", printable(stream.data_from(v))]
    return "\n".join(out)
