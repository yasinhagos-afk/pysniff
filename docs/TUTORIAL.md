# Build a Packet Analyzer: The pysniff Tutorial

This tutorial walks through every file in pysniff and the networking ideas behind it. By the end you'll be able to read raw network traffic byte by byte and explain what IP, TCP, UDP and DNS are actually doing.

**How to use it:** read a chapter, open the file it names, then run the **Lab** commands. Labs marked *(no root)* use the sample capture and work on any OS. Labs marked *(Linux, root)* capture live traffic.

| # | Chapter | File |
|---|---------|------|
| 0 | [Setup](#0-setup) | |
| 1 | [Packets are nested envelopes](#1-packets-are-nested-envelopes) | |
| 2 | [Reading bytes with `struct`](#2-reading-bytes-with-struct) | |
| 3 | [Ethernet: the local hop](#3-ethernet-the-local-hop) | `protocols/ethernet.py` |
| 4 | [IPv4: crossing the internet](#4-ipv4-crossing-the-internet) | `protocols/ipv4.py` |
| 5 | [TCP: reliable conversations](#5-tcp-reliable-conversations) | `protocols/tcp.py` |
| 6 | [UDP: fire and forget](#6-udp-fire-and-forget) | `protocols/udp.py` |
| 7 | [DNS: the internet's phonebook](#7-dns-the-internets-phonebook) | `protocols/dns.py` |
| 8 | [Capturing live traffic](#8-capturing-live-traffic) | `capture.py` |
| 9 | [The decode pipeline](#9-the-decode-pipeline) | `decode.py`, `output.py` |
| 10 | [Filters](#10-filters) | `filters.py` |
| 11 | [Following a TCP stream](#11-following-a-tcp-stream) | `streams.py` |
| 12 | [pcap files and Wireshark](#12-pcap-files-and-wireshark) | `pcap.py` |
| 13 | [The live dashboard](#13-the-live-dashboard) | `stats.py` |
| 14 | [Challenges](#14-challenges) | |

---

## 0. Setup

```bash
git clone https://github.com/yasinhagos-afk/pysniff.git
cd pysniff
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q            # every test should pass
```

pysniff uses **only the Python standard library**. Every protocol is parsed by hand, so nothing is hidden from you.

---

## 1. Packets are nested envelopes

When your browser loads `example.com`, the data is wrapped layer by layer, like letters inside envelopes:

```
+-------------------------------------------------------------------+
| Ethernet header | IP header | TCP header |  HTTP data ("GET / ...")   |
+-------------------------------------------------------------------+
   layer 2           layer 3     layer 4      layer 7 (application)
   "which device    "which       "which app,
    on this LAN"     computer     and in what
                     on Earth"    order"
```

Each layer only reads its own header, then hands the rest (the **payload**) to the next layer up. A packet analyzer does the same thing: peel, read, hand off, repeat.

> **Key idea:** every header has a field saying what's inside it. Ethernet's *EtherType* says "IPv4 inside". IP's *protocol* field says "TCP inside". TCP's *port* hints "HTTP inside". Following those pointers is the whole job.

**Lab (no root):**
```bash
python3 -m pysniff -r examples/sample.pcap
```
Each line is one packet. Look at the third column: `UDP/dns` and `TCP/http` are layer 4 plus the guessed app.

---

## 2. Reading bytes with `struct`

Network headers are fixed layouts of numbers. Python's `struct` module converts raw bytes to numbers using a format string:

```python
import struct
struct.unpack("!HH", b"\x01\xbb\xc7\x38")   # -> (443, 51000)
```

| Code | Meaning | Size |
|------|---------|------|
| `!`  | **network byte order** (big-endian). Always use this for protocol headers | - |
| `B`  | unsigned byte | 1 |
| `H`  | unsigned short | 2 |
| `I`  | unsigned int | 4 |
| `6s` | 6 raw bytes | 6 |

**Big-endian** means the most significant byte comes first: `0x01BB` is sent as `01 BB`, which is 443. Your x86 or ARM CPU stores numbers the other way round (little-endian), which is why the `!` matters.

**Bit fields.** Some fields are smaller than a byte. To pull them out you shift and mask:

```python
byte = 0x45              # binary 0100 0101
byte >> 4                # 0100 -> 4  (top 4 bits)
byte & 0x0F              # 0101 -> 5  (bottom 4 bits)
flags & 0x02             # is the SYN bit set?
```

**Try it:** open a Python shell and unpack `b"\x00\x35"` with `"!H"`. What port is it? *(53, DNS)*

---

## 3. Ethernet: the local hop

**File:** `pysniff/protocols/ethernet.py`

Ethernet delivers a frame between two network cards on the same local network. Its header is 14 bytes: destination MAC (6), source MAC (6) and EtherType (2).

```python
dst, src, ethertype = struct.unpack("!6s6sH", data[:14])
```

* A **MAC address** identifies a network card (`aa:bb:cc:dd:ee:ff`). `ff:ff:ff:ff:ff:ff` is broadcast, meaning "everyone on this LAN".
* **EtherType** `0x0800` = IPv4, `0x86DD` = IPv6, `0x0806` = ARP. ARP is how a machine finds the MAC address for an IP on its LAN.

MAC addresses never leave your local network. At each router hop, the Ethernet header is stripped and rebuilt, while the IP header travels end to end.

**Lab (Linux, root):** `sudo python3 -m pysniff --proto arp`, then in another terminal run `ping` against a LAN device you haven't contacted lately. You'll see ARP asking "who has 192.168.1.x?"

---

## 4. IPv4: crossing the internet

**File:** `pysniff/protocols/ipv4.py` (the header diagram is in the docstring)

Fields pysniff reads:

| Field | Where | Why it matters |
|-------|-------|----------------|
| version + IHL | byte 0 (two 4-bit halves) | IHL × 4 = header length in bytes |
| total length | bytes 2-3 | where the packet really ends (Ethernet pads short frames) |
| TTL | byte 8 | decremented at every router; at 0 the packet dies |
| protocol | byte 9 | 1 = ICMP, 6 = TCP, 17 = UDP |
| source / destination | bytes 12-19 | the addresses |

**Why TTL is interesting:** a common starting TTL is 64 (Linux and macOS) or 128 (Windows). If a reply shows `ttl=117`, it probably started at 128 and crossed 11 routers. `traceroute` works by sending packets with TTL 1, 2, 3... and watching which router reports each one expiring.

**IP is best effort.** It doesn't guarantee delivery, ordering or uniqueness. Keep that in mind, because TCP exists to fix it.

**Lab (Linux, root):**
```bash
sudo python3 -m pysniff --host 1.1.1.1 &
ping -c 3 1.1.1.1
```
Compare the TTL going out with the TTL coming back.

---

## 5. TCP: reliable conversations

**File:** `pysniff/protocols/tcp.py`

TCP builds a reliable, ordered byte stream on top of IP.

**Ports** pick the app: the server listens on a well-known port (80 HTTP, 443 HTTPS, 22 SSH), and the client's OS picks a random **ephemeral** port such as 51544. The pair `(client IP, client port, server IP, server port)` uniquely identifies a connection.

**The three-way handshake** (look at the sample capture):

```
client                                   server
  |  [SYN]      seq=1000                    |   "Can we talk? I'll start numbering at 1000."
  | --------------------------------------> |
  |  [SYN,ACK]  seq=7000 ack=1001           |   "Yes. I start at 7000. Next I expect your byte 1001."
  | <-------------------------------------- |
  |  [ACK]      seq=1001 ack=7001           |   "Great. Next I expect your byte 7001."
  | --------------------------------------> |
```

**Sequence and acknowledgement numbers:**
* `seq` = the number of the first byte in this segment.
* `ack` = "I've received everything before this byte number."
* SYN and FIN each consume one sequence number, which is why `ack=1001` follows `seq=1000`.

In the sample, the client sends a 63-byte HTTP request at `seq=1001`, and the server replies `ack=1064` (1001 + 63). Check it yourself!

**Flags** are single bits: `SYN` opens, `ACK` acknowledges, `PSH` says "hand this to the app now", `FIN` closes politely, and `RST` slams the door (often a firewall or a closed port).

**Window** is flow control: "I have room for this many more bytes."

**Lab (no root):** run the sample and follow the numbers line by line:
```bash
python3 -m pysniff -r examples/sample.pcap --proto tcp
```
**Lab (Linux, root):** `sudo python3 -m pysniff --port 80 -c 20` while running `curl http://example.com`.

---

## 6. UDP: fire and forget

**File:** `pysniff/protocols/udp.py`

UDP's header is only 8 bytes: two ports, a length and a checksum. No handshake, no ordering and no retransmission. It's used when an answer arriving fast matters more than it arriving at all, or when the app handles reliability itself (games, video calls, DNS, WireGuard, QUIC/HTTP3).

Compare the sample capture: the DNS lookup is **2 UDP packets**. The HTTP fetch needs **9 TCP packets**, 7 of which carry no data at all (handshake, ACKs, close). That overhead is the price of reliability.

---

## 7. DNS: the internet's phonebook

**File:** `pysniff/protocols/dns.py`

A DNS message has a 12-byte header (ID, flags, four counts) followed by questions and answers.

* **ID** links a response to its query. Find it in the sample: both packets use `0xBEEF`.
* **QR bit** (top bit of flags): 0 = query, 1 = response.
* **RCODE** (low 4 bits): 0 = OK, 3 = `NXDOMAIN`, meaning the name doesn't exist.
* **Record types:** `A` (IPv4 address), `AAAA` (IPv6), `CNAME` (alias), `MX` (mail server), `TXT`, `NS`.
* **TTL** on an answer: how many seconds it may be cached.

**How names are encoded.** `www.example.com` is stored as length-prefixed labels:
```
03 'w' 'w' 'w'  07 'e' 'x' 'a' 'm' 'p' 'l' 'e'  03 'c' 'o' 'm'  00
```

**Name compression** is the clever part. A name usually repeats (the question and every answer all say `example.com`), so DNS replaces a repeat with a **pointer**: two bytes whose top two bits are `11`, and whose remaining 14 bits are an offset to jump back to. `C0 0C` means "the name at byte 12", which is where the question name starts. Read `read_name()` closely: it follows pointers recursively and refuses to follow more than 10, so a malicious packet can't trap it in a loop.

**Lab (Linux, root):**
```bash
sudo python3 -m pysniff --proto dns &
dig github.com AAAA
dig doesnotexist.invalid      # watch for NXDOMAIN
```

---

## 8. Capturing live traffic

**File:** `pysniff/capture.py`

A normal socket gives your program one connection's payload. An `AF_PACKET` + `SOCK_RAW` socket gives you **every frame the network card sees**, headers included, before the kernel's TCP/IP stack processes it. That's why it needs root: it can see all traffic on the machine.

```python
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
frame, _ = sock.recvfrom(65535)
```

`0x0003` (`ETH_P_ALL`) means all protocols. `AF_PACKET` is Linux-only. Real tools like tcpdump use **libpcap**, which wraps the equivalent on each OS and adds kernel-level filtering (BPF).

**Ethics note:** only capture on networks you own or have permission to monitor.

---

## 9. The decode pipeline

**Files:** `pysniff/decode.py`, `pysniff/output.py`

`decode()` is where the layers come together. It peels Ethernet, then IPv4, then TCP or UDP, then DNS, storing each result on one `Packet` object. Two design choices worth noticing:

1. **Decode once, use many times.** Printing, filters, streams and stats all read the same `Packet`, so nothing parses bytes twice.
2. **Never crash on bad input.** Networks carry garbage, and attackers send it on purpose. A malformed layer sets `pkt.error` instead of raising, so the capture keeps running. `tests/test_transport.py::test_malformed_packet_does_not_crash` proves it.

---

## 10. Filters

**File:** `pysniff/filters.py`

```bash
python3 -m pysniff -r examples/sample.pcap --proto dns
python3 -m pysniff -r examples/sample.pcap --port 80 --host 93.184.216.34
```

Every condition must match (logical AND). `--port` and `--host` match either direction, because you usually care about a conversation, not just one side of it.

*Real-world comparison:* tcpdump compiles `tcp port 443` into BPF bytecode that runs **inside the kernel**, so unwanted packets never reach userspace. Our filter runs in Python after the copy, which is simpler but slower.

---

## 11. Following a TCP stream

**File:** `pysniff/streams.py`

```bash
python3 -m pysniff -r examples/sample.pcap --streams
python3 -m pysniff -r examples/sample.pcap --follow 0
```

You'll see the HTTP request and the HTML response rebuilt from the individual packets. How it works:

1. **Group** packets by their 4-tuple, with the endpoints sorted so both directions share one key.
2. **Store** each segment's payload under its sequence number, separately for each direction.
3. **Reassemble** by sorting on sequence number, skipping bytes already placed (retransmissions) and trimming partial overlaps.

That's a simplified version of what your OS kernel does before data reaches an app. `tests/test_streams.py` feeds packets out of order and duplicated to prove it.

*Why HTTPS looks like dots:* following a port-443 stream shows mostly `.` characters because TLS encrypts the payload. You can still see the handshake, but the content is protected. That's the point.

---

## 12. pcap files and Wireshark

**File:** `pysniff/pcap.py`

The classic pcap format is a 24-byte global header, then a 16-byte record header plus the raw bytes for each packet. The magic number `0xA1B2C3D4` also reveals the file's byte order.

```bash
sudo python3 -m pysniff -c 200 -w mytraffic.pcap
python3 -m pysniff -r mytraffic.pcap --stats
```

**Check your work against the pros:** open `mytraffic.pcap` in [Wireshark](https://www.wireshark.org/) and compare its decoding with pysniff's. If they disagree, one of you has a bug!

`examples/make_sample.py` builds `sample.pcap` by hand. Reading it is a great way to see every byte of a handshake being constructed.

---

## 13. The live dashboard

**File:** `pysniff/stats.py`

```bash
python3 -m pysniff -r examples/sample.pcap --stats
sudo python3 -m pysniff --stats          # live, redraws every second
```

It keeps running counters (`collections.Counter`) of protocols, bytes per IP ("top talkers"), conversations and DNS names looked up, then redraws using ANSI escape codes (`\x1b[2J` clears the screen). Leave it running while you browse and watch which domains your machine contacts. It's often surprising.

---

## 14. Challenges

Ready to extend it? Each challenge makes a good pull request:

1. **ICMP decoding.** Parse type and code so `ping` shows as `echo request` / `echo reply`. *(Easy)*
2. **ARP decoding.** Show "who has 192.168.1.1? tell 192.168.1.23". *(Easy)*
3. **Checksum verification.** Compute the IPv4 header checksum and flag bad packets. *(Medium)*
4. **IPv6 support.** A 40-byte fixed header, with `next header` instead of `protocol`. *(Medium)*
5. **TLS SNI extraction.** Read the server name from a TLS ClientHello, so HTTPS streams show which site they're for. *(Medium-hard)*
6. **Relative sequence numbers.** Show `seq=1` instead of `seq=3841927112`, like Wireshark does. *(Medium)*
7. **Detect a port scan.** Flag one source sending SYNs to many ports with no handshakes completing. *(Hard)*
8. **HTTP parsing.** Pull the method, path and status code out of followed streams. *(Medium)*

---

### Glossary

| Term | Meaning |
|------|---------|
| Frame / packet / segment / datagram | The unit of data at layer 2 / 3 / 4 (TCP) / 4 (UDP) |
| Payload | Everything after a header |
| MAC address | Hardware address of a network card (layer 2) |
| Port | 16-bit number that picks the app on a machine (layer 4) |
| 4-tuple | src IP, src port, dst IP, dst port, which identifies a connection |
| Ephemeral port | Random high port the client's OS picks |
| Big-endian / network byte order | Most significant byte first |
| TTL | IP: hop limit. DNS: cache lifetime in seconds |
| ISN | Initial Sequence Number, chosen randomly in the SYN |
| pcap | The standard capture file format |
