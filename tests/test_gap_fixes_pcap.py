"""Capture-level regression tests."""
import socket

import dpkt
import pytest

import api_server
import test_harness as engine


def frame(data, proto, l4):
    ip = dpkt.ip.IP(src=socket.inet_aton('10.0.0.5'), dst=socket.inet_aton('45.33.32.156'), p=proto, data=l4)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b'\x02' * 6, dst=b'\x04' * 6, data=ip))


def tcp(data, port=4444, seq=1):
    return frame(data, 6, dpkt.tcp.TCP(sport=40000, dport=port, flags=dpkt.tcp.TH_ACK, seq=seq, data=data))


def analyse(tmp_path, packets):
    source, events = tmp_path / 'a.pcap', tmp_path / 'a.jsonl'
    with open(source, 'wb') as handle:
        writer = dpkt.pcap.Writer(handle)
        for i, packet in enumerate(packets):
            writer.writepkt(packet, ts=1_800_000_000 + i * 0.001)
    api_server.extract_pcap_to_jsonl(str(source), str(events))
    return {a['detection_type'] for a in engine.evaluate_rules(engine.parse_log(str(events)), threshold=5)}


def test_signature_split_across_packets(tmp_path):
    assert 'malware_beacon' in analyse(tmp_path, [tcp(b'xx STRR'), tcp(b'AT yy', seq=8)])


@pytest.mark.parametrize('port,expected', [(25, False), (4444, True)])
def test_family_name_in_mail_is_ignored(tmp_path, port, expected):
    assert ('malware_beacon' in analyse(tmp_path, [tcp(b'playing Warzone tonight', port)])) is expected


def test_udp_upload_is_counted(tmp_path):
    udp = dpkt.udp.UDP(sport=5000, dport=4000, data=b'a' * 1400, ulen=1408)
    assert 'data_exfiltration' in analyse(tmp_path, [frame(b'', 17, udp)] * 40000)
