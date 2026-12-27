import os

from pysniff.cli import main
from pysniff.decode import decode
from pysniff.stats import TrafficStats, human_bytes, render
from tests.helpers import build_query, tcp_frame, udp_frame

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "sample.pcap")


def test_counts():
    s = TrafficStats()
    s.add(decode(tcp_frame(dst="1.2.3.4"), 10.0))
    s.add(decode(tcp_frame(dst="1.2.3.4"), 11.0))
    s.add(decode(udp_frame(dst="8.8.8.8", payload=build_query("a.com")), 12.0))
    assert s.packets == 3 and s.duration == 2.0
    assert s.protocols["TCP/https"] == 2 and s.protocols["UDP/dns"] == 1
    assert s.talkers.most_common(1)[0][0] == "192.168.1.10"  # in every packet
    assert s.dns_names["a.com"] == 1


def test_human_bytes():
    assert human_bytes(512) == "512 B"
    assert human_bytes(2048) == "2.0 KB"
    assert human_bytes(5 * 1024 ** 2) == "5.0 MB"


def test_render_empty_does_not_crash():
    assert "packets 0" in render(TrafficStats())


def test_cli_stats_on_sample(capsys):
    main(["-r", SAMPLE, "--stats"])
    out = capsys.readouterr().out
    assert "TOP TALKERS" in out and "93.184.216.34" in out and "example.com" in out
