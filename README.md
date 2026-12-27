# pysniff

A packet analyzer built from scratch in Python — no Scapy, no libpcap wrappers. It reads raw bytes off the wire with a Linux raw socket and decodes each protocol layer by hand.

## Roadmap

- [x] **v0.1** Live capture (AF_PACKET) + Ethernet and IPv4 decoding
- [ ] **v0.2** TCP and UDP decoding (ports, flags, sequence numbers)
- [ ] **v0.3** DNS decoding (queries, answers, name compression)
- [ ] **v0.4** Filters (`--proto tcp --port 443 --host 8.8.8.8`)
- [ ] **v0.5** Follow a TCP stream
- [ ] **v0.6** Save and read `.pcap` files
- [ ] **v0.7** Live terminal dashboard with top talkers
- [ ] **v1.0** Tests in CI, demo GIF, write-up

## Run it (Linux)

```bash
sudo python3 -m pysniff            # all interfaces
sudo python3 -m pysniff -i eth0 -c 20
```

Example output:

```
15:59:02.114    192.168.1.10 -> 8.8.8.8          UDP   ttl=64 len=60
15:59:02.131         8.8.8.8 -> 192.168.1.10     UDP   ttl=117 len=76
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
