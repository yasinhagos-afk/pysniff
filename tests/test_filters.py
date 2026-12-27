from pysniff.decode import decode
from pysniff.filters import Filter
from tests.helpers import build_query, tcp_frame, udp_frame

HTTPS = decode(tcp_frame(dst="140.82.112.4", dport=443), 0)
DNS = decode(udp_frame(dst="8.8.8.8", dport=53, payload=build_query()), 0)
ARP = decode(b"\xff" * 6 + b"\xbb" * 6 + b"\x08\x06" + b"\x00" * 28, 0)


def test_empty_filter_matches_everything():
    assert all(Filter().matches(p) for p in (HTTPS, DNS, ARP))


def test_proto():
    assert Filter(proto="tcp").matches(HTTPS)
    assert not Filter(proto="tcp").matches(DNS)
    assert Filter(proto="dns").matches(DNS)
    assert Filter(proto="arp").matches(ARP) and not Filter(proto="arp").matches(HTTPS)


def test_port_matches_either_direction():
    assert Filter(port=443).matches(HTTPS)
    assert Filter(port=51000).matches(HTTPS)
    assert not Filter(port=443).matches(DNS)
    assert not Filter(port=443).matches(ARP)


def test_host():
    assert Filter(host="8.8.8.8").matches(DNS)
    assert Filter(host="192.168.1.10").matches(HTTPS)
    assert not Filter(host="8.8.8.8").matches(HTTPS)


def test_conditions_combine_with_and():
    assert Filter(proto="tcp", port=443, host="140.82.112.4").matches(HTTPS)
    assert not Filter(proto="tcp", port=53).matches(HTTPS)
