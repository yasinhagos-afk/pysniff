import os
import struct

import pytest

from pysniff.cli import main
from pysniff.pcap import PcapWriter, read_pcap
from tests.helpers import tcp_frame, udp_frame

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "sample.pcap")


def test_round_trip(tmp_path):
    path = tmp_path / "t.pcap"
    frames = [(1700000000.25, tcp_frame()), (1700000001.5, udp_frame())]
    with PcapWriter(str(path)) as w:
        for ts, f in frames:
            w.write(ts, f)
    got = list(read_pcap(str(path)))
    assert [f for _, f in got] == [f for _, f in frames]
    assert got[0][0] == pytest.approx(1700000000.25)


def test_big_endian_file(tmp_path):
    path = tmp_path / "be.pcap"
    frame = udp_frame()
    path.write_bytes(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                     + struct.pack(">IIII", 10, 0, len(frame), len(frame)) + frame)
    assert list(read_pcap(str(path))) == [(10.0, frame)]


def test_rejects_non_pcap(tmp_path):
    path = tmp_path / "x.pcap"
    path.write_bytes(b"definitely not a capture file")
    with pytest.raises(ValueError):
        list(read_pcap(str(path)))


def test_cli_reads_sample(capsys):
    main(["-r", SAMPLE])
    out = capsys.readouterr().out
    assert "query A example.com" in out
    assert "[SYN]" in out and "[SYN,ACK]" in out


def test_cli_follow_on_sample(capsys):
    main(["-r", SAMPLE, "--follow", "0"])
    out = capsys.readouterr().out
    assert "GET / HTTP/1.1" in out and "Hello from the wire" in out


def test_cli_filter_and_write(tmp_path, capsys):
    path = tmp_path / "dns.pcap"
    main(["-r", SAMPLE, "--proto", "dns", "-w", str(path)])
    assert len(list(read_pcap(str(path)))) == 2
