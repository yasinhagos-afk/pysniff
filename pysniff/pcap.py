"""Read and write .pcap files: the classic capture format Wireshark and tcpdump use.

Saving captures lets you analyze traffic later, share it, or open it in Wireshark
to check pysniff's output against the real thing.

File layout:

    global header (24 bytes, once)
      magic 0xa1b2c3d4 | version 2.4 | timezone | accuracy | snaplen | link type
    then, for every packet:
      record header (16 bytes): seconds | microseconds | captured length | original length
      the raw frame bytes

The magic number also tells a reader the byte order: if it reads back as
0xd4c3b2a1, the file was written on a machine with the opposite endianness.
"""
import struct
from typing import BinaryIO, Iterator

MAGIC_MICROS = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1   # frames start with an Ethernet header
SNAPLEN = 65535         # the most bytes we keep per packet


class PcapWriter:
    def __init__(self, path: str) -> None:
        self._f: BinaryIO = open(path, "wb")
        # "<" = little-endian, the convention on x86/ARM machines.
        self._f.write(struct.pack("<IHHiIII", MAGIC_MICROS, 2, 4, 0, 0, SNAPLEN, LINKTYPE_ETHERNET))

    def write(self, timestamp: float, frame: bytes) -> None:
        seconds = int(timestamp)
        micros = int(round((timestamp - seconds) * 1_000_000))
        data = frame[:SNAPLEN]
        self._f.write(struct.pack("<IIII", seconds, micros, len(data), len(frame)))
        self._f.write(data)

    def close(self) -> None:
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def read_pcap(path: str) -> Iterator[tuple[float, bytes]]:
    """Yield (timestamp, frame) for every packet in the file."""
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            raise ValueError("not a pcap file (too short)")
        magic_le = struct.unpack("<I", header[:4])[0]
        if magic_le == MAGIC_MICROS:
            endian = "<"
        elif magic_le == 0xD4C3B2A1:
            endian = ">"
        else:
            raise ValueError("not a classic pcap file (pcapng isn't supported yet)")
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        if linktype != LINKTYPE_ETHERNET:
            raise ValueError(f"unsupported link type {linktype}; only Ethernet captures work")
        while True:
            record = f.read(16)
            if len(record) < 16:
                return  # clean end of file
            seconds, micros, caplen, _origlen = struct.unpack(endian + "IIII", record)
            yield seconds + micros / 1_000_000, f.read(caplen)
