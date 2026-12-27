"""Live capture with a Linux raw socket (AF_PACKET). Needs root."""
import socket

ETH_P_ALL = 0x0003


def open_socket(interface: str | None = None) -> socket.socket:
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    if interface:
        sock.bind((interface, 0))
    return sock


def packets(interface: str | None = None):
    """Yield raw frames forever."""
    sock = open_socket(interface)
    try:
        while True:
            frame, _ = sock.recvfrom(65535)
            yield frame
    finally:
        sock.close()
