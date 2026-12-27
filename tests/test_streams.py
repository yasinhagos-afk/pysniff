from pysniff.decode import decode
from pysniff.streams import StreamTracker, format_follow, format_stream_table
from tests.helpers import tcp_frame

C, S = ("10.0.0.5", 51000), ("93.184.216.34", 80)
SYN, ACK, PSH_ACK, FIN_ACK = 0x02, 0x10, 0x18, 0x11


def out(**kw):   # client -> server
    return decode(tcp_frame(src=C[0], dst=S[0], sport=C[1], dport=S[1], **kw), 0)


def back(**kw):  # server -> client
    return decode(tcp_frame(src=S[0], dst=C[0], sport=S[1], dport=C[1], **kw), 0)


def handshake(t):
    t.add(out(seq=100, flags=SYN))
    t.add(back(seq=500, ack=101, flags=SYN | ACK))
    t.add(out(seq=101, ack=501, flags=ACK))


def test_both_directions_are_one_stream():
    t = StreamTracker()
    handshake(t)
    assert len(t.streams) == 1
    s = next(iter(t.streams.values()))
    assert s.client == C and s.server == S and s.packets == 3 and s.state == "open"


def test_reassembles_out_of_order_and_duplicates():
    t = StreamTracker()
    handshake(t)
    t.add(out(seq=107, ack=501, flags=PSH_ACK, payload=b"/ HTTP/1.1\r\n"))   # arrives first
    t.add(out(seq=101, ack=501, flags=PSH_ACK, payload=b"GET /x"[:6]))       # "GET /x"
    t.add(out(seq=101, ack=501, flags=PSH_ACK, payload=b"GET /x"[:6]))       # retransmit
    t.add(back(seq=501, ack=119, flags=PSH_ACK, payload=b"HTTP/1.1 200 OK"))
    t.add(out(seq=119, ack=516, flags=FIN_ACK))
    s = t.find("0")
    assert s.data_from(C) == b"GET /x/ HTTP/1.1\r\n"
    assert s.data_from(S) == b"HTTP/1.1 200 OK"
    assert s.state == "closed"


def test_overlapping_retransmit_keeps_only_new_bytes():
    t = StreamTracker()
    t.add(out(seq=1, flags=PSH_ACK, payload=b"abc"))
    t.add(out(seq=2, flags=PSH_ACK, payload=b"bcdef"))
    assert t.find("10.0.0.5:51000").data_from(C) == b"abcdef"


def test_tables_render():
    t = StreamTracker()
    handshake(t)
    t.add(out(seq=101, flags=PSH_ACK, payload=b"hello\x00\x01"))
    assert "10.0.0.5:51000" in format_stream_table(t)
    assert "hello.." in format_follow(t.find("0"))
