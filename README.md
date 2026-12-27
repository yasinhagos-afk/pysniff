# pysniff

A packet analyzer built from scratch in Python — no Scapy, no libpcap wrappers. It reads raw bytes off the wire with a Linux raw socket and decodes each protocol layer by hand.

## Roadmap

- [x] **v0.1** Live capture (AF_PACKET) + Ethernet and IPv4 decoding
- [x] **v0.2** TCP and UDP decoding (ports, flags, sequence numbers, service names)
- [x] **v0.3** DNS decoding (queries, answers, name compression, NXDOMAIN)
- [x] **v0.4** Filters (`--proto tcp --port 443 --host 8.8.8.8`)
- [x] **v0.5** Follow a TCP stream (out-of-order + retransmit reassembly)
- [x] **v0.6** Save and read `.pcap` files (opens in Wireshark) + a sample capture
- [x] **v0.7** Live terminal dashboard: protocols, top talkers, conversations, DNS lookups
- [ ] **v1.0** Tests in CI, demo GIF, write-up

## Try it in 10 seconds (no root needed)

```bash
python3 -m pysniff -r examples/sample.pcap
python3 -m pysniff -r examples/sample.pcap --follow 0
python3 -m pysniff -r examples/sample.pcap --stats
```

## Run it live (Linux)

```bash
sudo python3 -m pysniff            # all interfaces
sudo python3 -m pysniff -i eth0 -c 20
sudo python3 -m pysniff --proto tcp --port 443   # filters combine with AND
sudo python3 -m pysniff --proto dns
sudo python3 -m pysniff --port 80 --streams        # list conversations when you hit Ctrl+C
sudo python3 -m pysniff --port 80 --follow 0       # rebuild what stream 0 said, both ways
sudo python3 -m pysniff -w capture.pcap             # save it, then open in Wireshark
sudo python3 -m pysniff --stats                     # live dashboard, refreshes every second
```

Example output:

```
16:05:11.402     192.168.1.10:53000 -> 8.8.8.8:53             UDP/dns      query A github.com
16:05:11.419           8.8.8.8:53 -> 192.168.1.10:53000     UDP/dns      response A github.com -> 140.82.112.4
16:05:11.431     192.168.1.10:51000 -> 140.82.112.4:443       TCP/https    [SYN] seq=1000 ack=0 win=64240 len=0
16:05:11.447     140.82.112.4:443 -> 192.168.1.10:51000     TCP/https    [SYN,ACK] seq=88211 ack=1001 win=65535 len=0
```

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest
```

## How it works

Every packet is nested layers. pysniff peels them one at a time:

`Ethernet (MACs, EtherType)` → `IPv4 (addresses, TTL, protocol)` → `TCP / UDP` → `DNS / HTTP`

Each layer lives in `pysniff/protocols/` as a small parser that takes bytes and returns a dataclass.
