"""Every packet here is built by us, so no capture or admin rights needed."""

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6MLReport2, IPv6, IPv6ExtHdrHopByHop, RouterAlert,
)
from scapy.layers.l2 import ARP, LLC, STP, Dot3, Ether
from scapy.packet import Raw

from sniffer.by_hand import parse_ipv4
from sniffer.decoder import decode, describe_layers, matches
from sniffer.display import endpoint, format_payload
from sniffer.explain import explain
from sniffer.stats import Stats

A, B = "192.168.1.10", "192.0.2.20"
# A fixed MAC, so scapy never asks the real network for one.
MAC = "02:00:00:00:00:01"


def received(packet):
    """Turn a packet into bytes and back, as if it came off the network."""
    return Ether(bytes(packet))


def test_tcp_handshake_flags():
    info = decode(received(
        Ether(dst=MAC) / IP(src=A, dst=B) / TCP(sport=51544, dport=443, flags="SA")))
    assert (info.protocol, info.src, info.dst) == ("TCP", A, B)
    assert (info.src_port, info.dst_port) == (51544, 443)
    assert info.info == "SYN ACK"
    assert info.payload == b""


def test_tcp_payload():
    info = decode(received(
        Ether(dst=MAC) / IP(src=A, dst=B) / TCP(dport=80) / Raw(b"GET / HTTP/1.1")))
    assert info.payload == b"GET / HTTP/1.1"


def test_ethernet_padding_is_not_payload():
    frame = bytes(Ether(dst=MAC) / IP(src=A, dst=B) / TCP(flags="A")) + b"\x00" * 6
    assert decode(Ether(frame)).payload == b""
    frame = bytes(Ether(dst=MAC) / IP(src=A, dst=B) / UDP(sport=9999, dport=9999)
                  / Raw(b"hi")) + b"\x00" * 16
    assert decode(Ether(frame)).payload == b"hi"


def test_dns_query():
    info = decode(received(
        Ether(dst=MAC) / IP(src=A, dst=B) / UDP(sport=53211, dport=53)
        / DNS(qd=DNSQR(qname="example.com"))))
    assert info.protocol == "DNS"
    assert info.info == "Query example.com (A)"


def test_dns_reply_shows_the_addresses():
    # Like the live capture of `nslookup example.com`.
    info = decode(received(
        Ether(dst=MAC) / IP(src=B, dst=A) / UDP(sport=53, dport=53211)
        / DNS(qr=1, qd=DNSQR(qname="example.com"),
              an=[DNSRR(rrname="example.com", type="A", rdata="104.20.23.154"),
                  DNSRR(rrname="example.com", type="A",
                        rdata="172.66.147.243")])))
    assert info.info == "Reply example.com -> 104.20.23.154, 172.66.147.243"


def test_dns_reply_without_an_address():
    info = decode(received(
        Ether(dst=MAC) / IP(src=B, dst=A) / UDP(sport=53, dport=53211)
        / DNS(qr=1, qd=DNSQR(qname="108.27.38.10.in-addr.arpa", qtype="PTR"))))
    assert info.info == "Reply 108.27.38.10.in-addr.arpa (no address)"


def test_dns_name_cannot_send_terminal_codes():
    info = decode(received(
        Ether(dst=MAC) / IP(src=A, dst=B) / UDP(sport=53211, dport=53)
        / DNS(qd=DNSQR(qname=b"\x1b[2Jbad.com"))))
    assert "\x1b" not in info.info


def test_ping():
    info = decode(received(Ether(dst=MAC) / IP(src=A, dst=B) / ICMP(type=8)))
    assert (info.protocol, info.info) == ("ICMP", "Echo request")


def test_icmp_error_is_not_mistaken_for_the_packet_it_quotes():
    info = decode(received(
        Ether(dst=MAC) / IP(src=B, dst=A) / ICMP(type=3, code=3)
        / IP(src=A, dst=B) / UDP(sport=1234, dport=53)))
    assert (info.protocol, info.src) == ("ICMP", B)
    assert info.src_port is None


def test_arp():
    info = decode(received(Ether(dst=MAC) / ARP(op=1, psrc=A, pdst="192.168.1.1")))
    assert info.protocol == "ARP"
    assert info.info == f"Who has 192.168.1.1? Tell {A}"


def test_ipv6():
    info = decode(received(
        Ether(dst=MAC) / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=1000, dport=443, flags="S")))
    assert (info.protocol, info.src, info.info) == ("TCP", "2001:db8::1", "SYN")
    assert endpoint(info.src, info.src_port) == "[2001:db8::1]:1000"


def test_ipv6_extension_header_is_skipped():
    # Seen live: a multicast listener report behind a Hop-by-Hop header
    # used to show as protocol "IP-0".
    info = decode(received(
        Ether(dst=MAC) / IPv6(src="fe80::1", dst="ff02::16", hlim=1)
        / IPv6ExtHdrHopByHop(options=[RouterAlert()]) / ICMPv6MLReport2()))
    assert info.protocol == "ICMPv6"
    assert "Multicast Listener Report" in info.info


def test_spanning_tree_frame_has_addresses():
    # Seen live: an 802.3 frame showed "?" for both addresses.
    info = decode(Ether(bytes(
        Dot3(src="00:11:22:33:44:55", dst="01:80:c2:00:00:00")
        / LLC() / STP())))
    assert (info.protocol, info.src) == ("STP", "00:11:22:33:44:55")


def test_quic():
    info = decode(received(
        Ether(dst=MAC) / IP(src=B, dst=A) / UDP(sport=443, dport=55396)
        / Raw(b"\xc3" * 50)))
    assert (info.protocol, info.transport) == ("QUIC", "UDP")
    assert matches(info, protocol="udp")  # QUIC travels inside UDP


def test_layers_and_where_their_bytes_are():
    packet = received(
        Ether(dst=MAC) / IP(src=A, dst=B) / TCP(dport=443, flags="S") / Raw(b"hi"))
    layers = describe_layers(packet)
    assert [layer.name for layer in layers] == ["Ethernet", "IP", "TCP", "Raw"]
    # Ethernet header is 14 bytes, IP 20, TCP 20 (no options), then data.
    assert [(layer.start, layer.length) for layer in layers] == [
        (0, 14), (14, 20), (34, 20), (54, 2)]
    tcp_fields = {field.name: field.text for field in layers[2].fields}
    assert tcp_fields["dport"] == "443 (https)"
    assert tcp_fields["flags"] == "0x02 (S)"


def test_each_field_knows_its_bits():
    packet = received(Ether(dst=MAC) / IP(src=A, dst=B, ttl=57) / TCP(dport=443))
    ip, tcp = describe_layers(packet)[1:3]
    where = {f.name: (f.start_bit, f.end_bit) for f in ip.fields + tcp.fields}
    # IP starts at byte 14 = bit 112. Version is its first 4 bits.
    assert where["version"] == (112, 116)
    assert where["ttl"] == (112 + 64, 112 + 72)          # byte 22
    # TCP starts at byte 34 = bit 272. Destination port is bytes 36-37.
    assert where["dport"] == (272 + 16, 272 + 32)
    assert bytes(packet)[36:38] == b"\x01\xbb"            # 443


def test_explanations():
    packet = received(Ether(dst=MAC) / IP(src=A, dst=B, ttl=57)
                      / TCP(sport=51346, dport=443, flags="PA"))
    _, ip, tcp = describe_layers(packet)
    field = {f.name: f for f in ip.fields + tcp.fields}
    assert "about 7 routers away" in explain("IP", field["ttl"])
    assert "HTTPS" in explain("TCP", field["dport"])
    assert "temporary port" in explain("TCP", field["sport"])
    assert "PSH" in explain("TCP", field["flags"])
    assert "ACK" in explain("TCP", field["flags"])


def test_unknown_ethernet_frame_does_not_crash():
    info = decode(Ether(bytes(Ether(type=0x1234)) + b"abc"))
    assert info.protocol == "OTHER"


def test_filters():
    info = decode(received(
        Ether(dst=MAC) / IP(src=A, dst=B) / UDP(sport=53211, dport=53)
        / DNS(qd=DNSQR(qname="example.com"))))
    assert matches(info)
    assert matches(info, protocol="dns", host=B, port=53)
    assert matches(info, protocol="udp")  # DNS travels inside UDP
    assert not matches(info, protocol="tcp")
    assert not matches(info, host="10.0.0.1")
    assert not matches(info, port=80)


def test_by_hand_agrees_with_scapy():
    packet = IP(bytes(IP(src=A, dst=B, ttl=57) / TCP()))
    ours = parse_ipv4(bytes(packet))
    assert ours == {
        "version": packet.version, "header_length": packet.ihl * 4,
        "total_length": packet.len, "ttl": packet.ttl,
        "protocol": packet.proto, "src": packet.src, "dst": packet.dst,
    }


def test_payload_preview():
    text = format_payload(b"Hello\x00" + b"x" * 20, 16)
    assert "48 65 6c 6c 6f 00" in text
    assert "Hello.xxxxxxxxxx" in text
    assert "10 more bytes" in text


def test_stats():
    stats = Stats()
    info = decode(received(Ether(dst=MAC) / IP(src=A, dst=B) / TCP()))
    stats.add(info)
    stats.add(info)
    assert stats.protocols["TCP"] == 2
    assert stats.hosts[A] == 2
    assert "Captured 2 packets" in stats.summary()
