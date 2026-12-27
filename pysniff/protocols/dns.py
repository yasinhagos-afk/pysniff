"""DNS message parsing (application layer, RFC 1035), including name compression.

DNS turns names (github.com) into addresses (140.82.112.4). A client sends a
query, usually over UDP port 53, and a resolver sends back a response with the
same ID and the answers.

DNS message layout:

    +------------------+  12-byte header:
    |      header      |    ID (matches query to response) | flags | 4 counts
    +------------------+
    |    questions     |  name + type (A, AAAA, MX...) + class
    +------------------+
    |     answers      |  name + type + class + TTL + data length + data
    +------------------+
    | authority / extra|  (we skip these)
    +------------------+

Flags we use: the top bit (QR) is 0 for a query and 1 for a response, and the
bottom 4 bits are the response code (0 = OK, 3 = NXDOMAIN "no such name").
"""
import socket
import struct
from dataclasses import dataclass, field

RECORD_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
                16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def read_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Read a domain name starting at offset. Returns (name, offset after the name).

    Labels are length-prefixed ("\\x06github\\x03com\\x00"). A length byte whose top two
    bits are set (0xC0) is a pointer: the next 14 bits are an offset to jump to, so a
    name repeated in the message is only stored once.
    """
    if depth > 10:
        raise ValueError("DNS name pointer loop")
    labels = []
    while True:
        if offset >= len(data):
            raise ValueError("DNS name runs past end of message")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            rest, _ = read_name(data, pointer, depth + 1)
            labels.append(rest)
            return ".".join(label for label in labels if label), offset + 2
        if length == 0:
            return ".".join(labels), offset + 1
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
        offset += length


@dataclass
class DNSQuestion:
    name: str
    qtype: int

    @property
    def type_name(self) -> str:
        return RECORD_TYPES.get(self.qtype, str(self.qtype))


@dataclass
class DNSRecord:
    name: str
    rtype: int
    ttl: int
    value: str

    @property
    def type_name(self) -> str:
        return RECORD_TYPES.get(self.rtype, str(self.rtype))


@dataclass
class DNSMessage:
    id: int
    is_response: bool
    rcode: int
    questions: list[DNSQuestion] = field(default_factory=list)
    answers: list[DNSRecord] = field(default_factory=list)

    @property
    def rcode_name(self) -> str:
        return RCODES.get(self.rcode, str(self.rcode))

    def summary(self) -> str:
        q = self.questions[0] if self.questions else None
        asked = f"{q.type_name} {q.name}" if q else "?"
        if not self.is_response:
            return f"query {asked}"
        if self.rcode:
            return f"response {asked} -> {self.rcode_name}"
        values = ", ".join(a.value for a in self.answers) or "(no answers)"
        return f"response {asked} -> {values}"

    @classmethod
    def parse(cls, data: bytes) -> "DNSMessage":
        if len(data) < 12:
            raise ValueError("message too short for a DNS header")
        # qd/an/ns/ar = how many questions, answers, authority and additional records follow
        msg_id, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
        # 0x8000 = binary 1000 0000 0000 0000: the QR bit. 0x000F = the low 4 bits: RCODE.
        msg = cls(msg_id, bool(flags & 0x8000), flags & 0x000F)
        offset = 12
        for _ in range(qd):
            name, offset = read_name(data, offset)
            qtype, _qclass = struct.unpack("!HH", data[offset:offset + 4])
            offset += 4
            msg.questions.append(DNSQuestion(name, qtype))
        for _ in range(an):
            name, offset = read_name(data, offset)
            # TTL = seconds the answer may be cached. rdlength = size of the data that follows.
            rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            rdata = data[offset:offset + rdlength]
            msg.answers.append(DNSRecord(name, rtype, ttl, _rdata_to_str(data, offset, rtype, rdata)))
            offset += rdlength
        return msg


def _rdata_to_str(message: bytes, offset: int, rtype: int, rdata: bytes) -> str:
    if rtype == 1 and len(rdata) == 4:
        return socket.inet_ntoa(rdata)
    if rtype == 28 and len(rdata) == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12):  # NS, CNAME, PTR hold a (possibly compressed) name
        return read_name(message, offset)[0]
    if rtype == 15:  # MX: preference then name
        return f"{struct.unpack('!H', rdata[:2])[0]} {read_name(message, offset + 2)[0]}"
    return rdata.hex()
