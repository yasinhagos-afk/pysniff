# pysniff

[![tests](https://github.com/yasinhagos-afk/pysniff/actions/workflows/tests.yml/badge.svg)](https://github.com/yasinhagos-afk/pysniff/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

**A packet analyzer built from scratch in Python.** No Scapy, no libpcap wrappers: pysniff reads raw bytes off the wire with a Linux raw socket and decodes Ethernet, IPv4, TCP, UDP and DNS by hand.

It's also a course. **[Read the tutorial](docs/TUTORIAL.md)** to learn how each protocol works while you read the code that parses it.

```
$ python3 -m pysniff -r examples/sample.pcap
00:00:00.000     192.168.1.23:53530 -> 1.1.1.1:53             UDP/dns      query A example.com
00:00:00.012             1.1.1.1:53 -> 192.168.1.23:53530     UDP/dns      response A example.com -> 93.184.216.34
00:00:00.024     192.168.1.23:51544 -> 93.184.216.34:80       TCP/http     [SYN] seq=1000 ack=0 win=64240 len=0
00:00:00.036       93.184.216.34:80 -> 192.168.1.23:51544     TCP/http     [SYN,ACK] seq=7000 ack=1001 win=64240 len=0
00:00:00.048     192.168.1.23:51544 -> 93.184.216.34:80       TCP/http     [ACK] seq=1001 ack=7001 win=64240 len=0
00:00:00.060     192.168.1.23:51544 -> 93.184.216.34:80       TCP/http     [PSH,ACK] seq=1001 ack=7001 win=64240 len=63
...
```

## Features

- **Live capture** on Linux with `AF_PACKET` raw sockets
- **Hand-written decoders** for Ethernet, IPv4, TCP (flags, seq/ack, window), UDP and DNS (including name compression and NXDOMAIN)
- **Filters** by protocol, port and host
- **Follow TCP Stream:** reassembles conversations, handling out-of-order and retransmitted segments
- **pcap read/write**, compatible with Wireshark and tcpdump
- **Live dashboard:** protocols, top talkers, conversations and DNS lookups
- **Robust:** malformed packets are flagged, never fatal
- Zero dependencies, 35 tests, CI on Python 3.10 to 3.13

## Quick start (no root needed)

```bash
git clone https://github.com/yasinhagos-afk/pysniff.git && cd pysniff
python3 -m pysniff -r examples/sample.pcap              # every packet
python3 -m pysniff -r examples/sample.pcap --follow 0   # rebuild the HTTP conversation
python3 -m pysniff -r examples/sample.pcap --stats      # dashboard
```

## Live capture (Linux)

```bash
sudo python3 -m pysniff                              # everything
sudo python3 -m pysniff -i eth0 -c 20                # 20 packets from eth0
sudo python3 -m pysniff --proto tcp --port 443       # filters combine with AND
sudo python3 -m pysniff --proto dns                  # watch every DNS lookup
sudo python3 -m pysniff --port 80 --streams          # list conversations when you hit Ctrl+C
sudo python3 -m pysniff --port 80 --follow 0         # rebuild what stream 0 said, both ways
sudo python3 -m pysniff -w capture.pcap              # save it, then open in Wireshark
sudo python3 -m pysniff --stats                      # live dashboard, refreshes every second
```

Or install it as a command: `pip install -e .` then `sudo pysniff --stats`.

## How it works

```
raw bytes --> Ethernet --> IPv4 --> TCP / UDP --> DNS
                                        |
              decode.py builds one Packet with every layer
                                        |
        output.py   filters.py   streams.py   stats.py   pcap.py
        (lines)     (--proto)    (--follow)   (--stats)  (-r / -w)
```

| File | What it does |
|------|--------------|
| `pysniff/capture.py` | Opens the raw socket and yields frames |
| `pysniff/protocols/` | One small parser per protocol: bytes in, dataclass out |
| `pysniff/decode.py` | Peels the layers into a single `Packet` |
| `pysniff/filters.py` | Protocol, port and host matching |
| `pysniff/streams.py` | TCP conversation tracking and reassembly |
| `pysniff/pcap.py` | pcap reader and writer |
| `pysniff/stats.py` | Counters and the live dashboard |
| `examples/make_sample.py` | Builds `sample.pcap` byte by byte |

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

Tests build packets byte by byte (`tests/helpers.py`), so they run anywhere without root or a network.

## Roadmap

- [x] v0.1 Live capture + Ethernet and IPv4
- [x] v0.2 TCP and UDP
- [x] v0.3 DNS with name compression
- [x] v0.4 Filters
- [x] v0.5 Follow TCP stream
- [x] v0.6 pcap files + sample capture
- [x] v0.7 Live dashboard
- [x] v1.0 Tutorial, CI, packaging
- [ ] ICMP and ARP decoding
- [ ] IPv6
- [ ] TLS SNI (which site an HTTPS stream is for)
- [ ] Port scan detection

## License

MIT
