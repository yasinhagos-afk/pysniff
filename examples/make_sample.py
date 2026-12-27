"""Generate examples/sample.pcap: a tiny, realistic browsing session.

It contains one DNS lookup, then a full HTTP conversation over TCP:
handshake -> request -> response -> close. Every byte is built by hand with
struct, which is a great way to see exactly what's on the wire.

    python3 examples/make_sample.py
    python3 -m pysniff -r examples/sample.pcap
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pysniff.pcap import PcapWriter  # noqa: E402
from tests.helpers import build_query, build_response, tcp_frame, udp_frame  # noqa: E402

ME, DNS_SERVER, WEB = "192.168.1.23", "1.1.1.1", "93.184.216.34"
SYN, ACK, PSH_ACK, FIN_ACK = 0x02, 0x10, 0x18, 0x11

REQUEST = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: pysniff-demo\r\n\r\n"
BODY = b"<html><body><h1>Hello from the wire</h1></body></html>"
RESPONSE = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            b"Content-Length: " + str(len(BODY)).encode() + b"\r\n\r\n" + BODY)


def frames():
    ip = bytes([93, 184, 216, 34])
    yield udp_frame(ME, DNS_SERVER, 53530, 53, build_query("example.com", msg_id=0xBEEF))
    yield udp_frame(DNS_SERVER, ME, 53, 53530, build_response("example.com", ip, msg_id=0xBEEF))

    def out(**kw):
        return tcp_frame(ME, WEB, 51544, 80, **kw)

    def back(**kw):
        return tcp_frame(WEB, ME, 80, 51544, **kw)

    c, s = 1000, 7000                                                # initial sequence numbers
    yield out(seq=c, flags=SYN)                                      # 1. "Can we talk?"
    yield back(seq=s, ack=c + 1, flags=SYN | ACK)                    # 2. "Sure. Can we?"
    yield out(seq=c + 1, ack=s + 1, flags=ACK)                       # 3. "Yes." Connected.
    yield out(seq=c + 1, ack=s + 1, flags=PSH_ACK, payload=REQUEST)  # the HTTP request
    c += 1 + len(REQUEST)
    yield back(seq=s + 1, ack=c, flags=ACK)                          # "got it"
    yield back(seq=s + 1, ack=c, flags=PSH_ACK, payload=RESPONSE)    # the web page
    s += 1 + len(RESPONSE)
    yield out(seq=c, ack=s, flags=FIN_ACK)                           # "I'm done"
    yield back(seq=s, ack=c + 1, flags=FIN_ACK)                      # "me too"
    yield out(seq=c + 1, ack=s + 1, flags=ACK)                       # closed


if __name__ == "__main__":
    path = os.path.join(os.path.dirname(__file__), "sample.pcap")
    with PcapWriter(path) as w:
        t = 1767225600.0  # 2026-01-01 00:00:00 UTC
        for i, frame in enumerate(frames()):
            w.write(t + i * 0.012, frame)
    print(f"wrote {path}")
