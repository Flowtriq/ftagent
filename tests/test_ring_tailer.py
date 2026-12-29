"""Tests for tcpdump-mode packet statistics: RingTailer parsing, analyser
ingestion and the /proc/net/snmp UDP counters."""
import os
import struct
import socket
import time
from unittest import mock

from ftagent.agent import RingTailer, TrafficAnalyser, PPSMonitor, classify_attack


def _ipv4(proto, src="203.0.113.7", dst="198.51.100.1", payload=b"", ttl=60, frag=0):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, frag, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + payload


def _udp(sport=40000, dport=9, data=b"x" * 32):
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data


def _tcp(sport=40000, dport=443, flags=0x02):
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0)


def _eth(ip):
    return b"\x00" * 12 + b"\x08\x00" + ip


def _write_pcap(path, packets, ts=None):
    ts = int(ts or time.time())
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
        for p in packets:
            f.write(struct.pack("<IIII", ts, 0, len(p), len(p)))
            f.write(p)


def test_parse_udp_tcp_icmp():
    r = RingTailer.parse_packet(_eth(_ipv4(17, payload=_udp())), 1)
    assert r[0] == "203.0.113.7" and r[1] == 17 and r[3] == 9
    r = RingTailer.parse_packet(_eth(_ipv4(6, payload=_tcp(flags=0x02))), 1)
    assert r[1] == 6 and r[3] == 443 and r[4] & 0x02
    r = RingTailer.parse_packet(_eth(_ipv4(1, payload=b"\x08\x00" + b"\x00" * 6)), 1)
    assert r[1] == 1


def test_parse_vlan_and_ipv6():
    ip = _ipv4(17, payload=_udp())
    vlan = b"\x00" * 12 + b"\x81\x00" + b"\x00\x0a" + b"\x08\x00" + ip
    assert RingTailer.parse_packet(vlan, 1)[1] == 17
    v6 = (struct.pack("!IHBB", 6 << 28, 8 + 32, 17, 64)
          + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
          + socket.inet_pton(socket.AF_INET6, "2001:db8::2") + _udp())
    eth6 = b"\x00" * 12 + b"\x86\xdd" + v6
    r = RingTailer.parse_packet(eth6, 1)
    assert r[0] == "2001:db8::1" and r[1] == 17


def test_fragment_flag():
    r = RingTailer.parse_packet(_eth(_ipv4(17, payload=_udp(), frag=0x2000)), 1)
    assert r[7] is True


def _fake_pcap(ring_dir, capturing=False):
    pcap = mock.MagicMock()
    pcap._ring_dir = ring_dir
    pcap.capturing = capturing
    pcap.analyser = TrafficAnalyser()
    pcap.ioc_matcher = None
    return pcap


def test_tailer_window_and_feed(tmp_path):
    pcap = _fake_pcap(str(tmp_path), capturing=True)
    t = RingTailer(pcap)
    pkts = [_eth(_ipv4(17, payload=_udp())) for _ in range(300)]
    pkts += [_eth(_ipv4(6, src="192.0.2.9", payload=_tcp(flags=0x10))) for _ in range(10)]
    _write_pcap(os.path.join(str(tmp_path), "ring_1.pcap"), pkts)
    w = t.window(5)
    assert w["udp"] == 300 and w["tcp"] == 10
    assert max(w["src"], key=w["src"].get) == "203.0.113.7"
    t.reset()
    t._last_fed_ts = time.time() - 30
    assert t.feed_analyser(3100) == 310
    proto = pcap.analyser.protocol_breakdown()
    assert proto["udp"] > 90
    assert pcap.analyser.total_packets == 3100
    assert classify_attack(proto["tcp"], proto["udp"], proto["icmp"]) == "udp_flood"
    # Nothing new written: nothing fed
    assert t.feed_analyser(1000) == 0


def test_tailer_old_packets_outside_window(tmp_path):
    _write_pcap(os.path.join(str(tmp_path), "ring_0.pcap"),
                [_eth(_ipv4(17, payload=_udp())) for _ in range(50)], ts=time.time() - 120)
    t = RingTailer(_fake_pcap(str(tmp_path)))
    assert t.window(5)["udp"] == 0


def test_tailer_resyncs_mid_file(tmp_path, monkeypatch):
    path = os.path.join(str(tmp_path), "ring_2.pcap")
    good = _eth(_ipv4(17, payload=_udp()))
    _write_pcap(path, [good] * 5000)
    monkeypatch.setattr(RingTailer, "TAIL_BYTES", 50000)
    t = RingTailer(_fake_pcap(str(tmp_path)))
    w = t.window(5)
    rec = 16 + len(good)
    assert abs(w["udp"] - 50000 // rec) <= 2


def test_tailer_ignores_partial_last_record(tmp_path):
    path = os.path.join(str(tmp_path), "ring_3.pcap")
    good = _eth(_ipv4(17, payload=_udp()))
    _write_pcap(path, [good, good])
    with open(path, "ab") as f:
        f.write(struct.pack("<IIII", int(time.time()), 0, len(good), len(good)) + good[:10])
    assert RingTailer(_fake_pcap(str(tmp_path))).window(5)["udp"] == 2


def test_snmp_counts_udp_to_closed_ports(tmp_path):
    snmp = ("Tcp: RtoAlgorithm InSegs\nTcp: 1 100\n"
            "Udp: InDatagrams NoPorts InErrors OutDatagrams\nUdp: 10 5000 7 3\n"
            "Icmp: InMsgs\nIcmp: 2\n")
    with mock.patch("builtins.open", mock.mock_open(read_data=snmp)):
        tcp, udp, icmp = PPSMonitor._read_snmp()
    assert (tcp, udp, icmp) == (100, 5017, 2)


def test_ingest_raw_dns_and_weight():
    a = TrafficAnalyser()
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x07example\x03com\x00\x00\x01\x00\x01"
    a.ingest_raw("198.51.100.4", 17, 5353, 53, 0, 80, 64, False, q, weight=3)
    assert a.total_packets == 3
    assert "example.com." in a.dns_queries
    assert a.dst_ports[53] == 3


def test_query_flood_to_port_53_is_not_amplification():
    from ftagent.agent import classify_subtype
    assert classify_subtype("udp_flood", top_ports=[{"port": 53, "count": 900}],
                            src_ports=[{"port": 41000, "count": 3}], avg_pkt_len=60) == "dns_query_flood"
    assert classify_subtype("udp_flood", top_ports=[{"port": 80, "count": 9}],
                            src_ports=[{"port": 53, "count": 900}], avg_pkt_len=900) == "dns_amplification"


def test_even_udp_icmp_split_is_multi_vector():
    assert classify_attack(0, 50, 50) == "multi_vector"
    assert classify_attack(65, 30, 5) != "multi_vector"
    assert classify_attack(2, 97, 1) == "udp_flood"


def test_l7_attack_resolves_when_traffic_stops(tmp_path):
    from ftagent.agent import L7Monitor
    log = tmp_path / "access.log"
    log.write_text("")
    m = L7Monitor(str(log), mock.MagicMock(), {})
    assert m.open()
    m._attack_active = True
    m._attack_start = time.monotonic() - 60
    m._attack_peak_rps = 300
    results = [m.check_attack(m.tick())["type"] for _ in range(3)]
    assert results[-1] == "l7_flood_end"
