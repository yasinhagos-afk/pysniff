"""Well-known port names for friendlier output.

Servers listen on agreed-upon port numbers (registered with IANA), so seeing
port 443 on one side is a strong hint the traffic is HTTPS. It's only a hint:
nothing stops someone running SSH on port 443. Deep packet inspection tools look
at the payload itself to be sure.
"""
WELL_KNOWN = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
              67: "dhcp", 68: "dhcp", 80: "http", 110: "pop3", 123: "ntp", 143: "imap",
              443: "https", 993: "imaps", 3306: "mysql", 5353: "mdns", 5432: "postgres",
              6379: "redis", 8080: "http-alt", 51820: "wireguard"}


def service(src_port: int, dst_port: int) -> str | None:
    """Guess the app protocol from whichever port is well known (lower one wins)."""
    for port in sorted((src_port, dst_port)):
        if port in WELL_KNOWN:
            return WELL_KNOWN[port]
    return None
