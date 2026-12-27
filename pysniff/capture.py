"""Live capture with a Linux raw socket.

A normal socket hands your program the *payload* of one connection. A raw
AF_PACKET socket hands you every frame the network card sees, headers and all,
before the kernel's TCP/IP stack touches it. That is why it needs root: you can
see everyone's traffic on this machine.

(macOS and Windows don't have AF_PACKET; there you'd use libpcap/Npcap. Reading
saved .pcap files works everywhere.)
"""
import socket

# ETH_P_ALL asks for every protocol, not just IPv4. htons/ntohs converts the
# number to network byte order, which the kernel expects here.
ETH_P_ALL = 0x0003


def open_socket(interface: str | None = None) -> socket.socket:
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    if interface:
        sock.bind((interface, 0))  # only listen on one interface, e.g. "eth0"
    return sock


def packets(interface: str | None = None):
    """Yield raw frames (bytes) forever. Each recvfrom() returns exactly one frame."""
    sock = open_socket(interface)
    try:
        while True:
            frame, _addr = sock.recvfrom(65535)  # 65535 = the largest possible frame
            yield frame
    finally:
        sock.close()
