"""TCP segment parsing (layer 4: reliable, ordered conversations).

TCP turns IP's unreliable packets into a reliable stream of bytes. It does that
with three ideas:
  * a handshake to start (SYN, SYN-ACK, ACK) so both sides agree to talk,
  * sequence numbers on every byte so the receiver can put data back in order,
  * acknowledgements (ACKs) so the sender knows what arrived and resends the rest.

TCP header, 20 bytes minimum (each row is 4 bytes):

     0                   16                  31
    +--------------------+--------------------+
    |    source port     |  destination port  |
    +--------------------+--------------------+
    |             sequence number             |
    +-----------------------------------------+
    |          acknowledgement number         |
    +-------+-----+------+--------------------+
    |offset | rsv |flags |    window size     |
    +-------+-----+------+--------------------+
    |     checksum       |   urgent pointer   |
    +--------------------+--------------------+
    |          options (if offset > 5) ...     |

* Ports pick the app on each machine (443 = HTTPS). The OS gives the client a
  random high "ephemeral" port like 51000.
* seq = the number of the first byte in this segment.
* ack = "I've received everything up to (but not including) this byte."
* window = how many more bytes the receiver can buffer (flow control).
"""
import struct
from dataclasses import dataclass

# Each flag is one bit in the flags byte. A packet can have several set at once.
#   SYN start a connection     ACK the ack field is valid   FIN "I'm done sending"
#   RST abort right now        PSH deliver to the app now   URG/ECE/CWR rarely matter
FLAG_NAMES = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
              (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]


@dataclass
class TCPSegment:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    header_length: int  # bytes
    flags: int
    window: int
    payload: bytes

    @property
    def flag_names(self) -> list[str]:
        return [name for bit, name in FLAG_NAMES if self.flags & bit]

    @property
    def flags_str(self) -> str:
        return ",".join(self.flag_names) or "-"

    @classmethod
    def parse(cls, data: bytes) -> "TCPSegment":
        if len(data) < 20:
            raise ValueError("segment too short for a TCP header")
        # !HHIIBBH = two 16-bit ports, two 32-bit numbers, two single bytes, one 16-bit window
        src, dst, seq, ack, offset_reserved, flags, window = struct.unpack("!HHIIBBH", data[:16])
        # The data offset is the top 4 bits, counted in 4-byte words (like IPv4's IHL).
        header_length = (offset_reserved >> 4) * 4
        if header_length < 20 or header_length > len(data):
            raise ValueError("bad TCP data offset")
        return cls(src, dst, seq, ack, header_length, flags, window, data[header_length:])
