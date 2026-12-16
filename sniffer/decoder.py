"""Turn a raw scapy packet into a few simple fields.

Nothing here touches the network, so it can be tested without admin rights.
"""

from dataclasses import dataclass

from scapy.fields import FlagValue
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrFragment, IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
)
from scapy.layers.l2 import ARP, STP, Dot3, Ether
from scapy.packet import NoPayload, Padding

# IPv6 can put optional "extension headers" between itself and the real
# protocol. Each one says what comes after it, like a chain.
IPV6_EXTENSIONS = (
    IPv6ExtHdrHopByHop, IPv6ExtHdrRouting, IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
)

# Protocol numbers found in the IP header.
IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}

ICMP_TYPES = {
    0: "Echo reply",
    3: "Destination unreachable",
    5: "Redirect",
    8: "Echo request",
    11: "Time exceeded",
}

TCP_FLAGS = {
    "S": "SYN", "A": "ACK", "F": "FIN", "R": "RST",
    "P": "PSH", "U": "URG", "E": "ECE", "C": "CWR",
}


@dataclass
class PacketInfo:
    """The parts of a packet we care about."""

    time: float
    length: int
    protocol: str = "OTHER"
    transport: str = ""  # TCP or UDP, even when protocol is something like DNS
    src: str = "?"
    dst: str = "?"
    src_port: int | None = None
    dst_port: int | None = None
    info: str = ""
    payload: bytes = b""


def clean(text):
    """Replace control characters, so a packet can't mess up the terminal."""
    return "".join(c if c.isprintable() else "." for c in text)


def payload_bytes(layer):
    """Return the data carried inside a layer, without Ethernet padding."""
    inner = layer.payload
    if isinstance(inner, (NoPayload, Padding)):
        return b""
    return inner.do_build()


DNS_RECORD_TYPES = {1: "A", 28: "AAAA", 12: "PTR", 5: "CNAME"}


def describe_dns(dns):
    """Return something like 'Query example.com (A)' or, for a reply,
    'Reply example.com -> 104.20.23.154, 172.66.147.243'."""
    kind = "Reply" if dns.qr else "Query"
    if not dns.qd:
        return kind
    question = dns.qd[0]
    name = question.qname
    if isinstance(name, bytes):
        name = name.decode("utf-8", errors="replace")
    text = f"{kind} {clean(name).rstrip('.')}"
    record = DNS_RECORD_TYPES.get(question.qtype)
    if not dns.qr:
        # A asks for an IPv4 address, AAAA for an IPv6 one.
        return f"{text} ({record})" if record else text

    # A reply: list the addresses it gives (A and AAAA answers).
    addresses = [str(answer.rdata) for answer in (dns.an or [])
                 if getattr(answer, "type", None) in (1, 28)]
    if addresses:
        return f"{text} -> {clean(', '.join(addresses))}"
    return f"{text} (no address)"


def decode(packet):
    """Work from the outside of the packet inwards and fill in PacketInfo."""
    info = PacketInfo(time=float(packet.time), length=len(packet))

    # Layer 2: Ethernet. MAC addresses are used if there is no IP layer.
    if Ether in packet:
        info.src, info.dst = packet[Ether].src, packet[Ether].dst
        info.info = f"EtherType 0x{packet[Ether].type:04x}"
    elif Dot3 in packet:
        # The older 802.3 frame format. Switches still use it for
        # Spanning Tree, which stops cables forming loops.
        info.src, info.dst = packet[Dot3].src, packet[Dot3].dst
        if STP in packet:
            info.protocol, info.info = "STP", "Spanning Tree"
        else:
            info.info = "802.3 frame"
        return info

    if ARP in packet:
        arp = packet[ARP]
        info.protocol, info.src, info.dst = "ARP", arp.psrc, arp.pdst
        if arp.op == 1:
            info.info = f"Who has {arp.pdst}? Tell {arp.psrc}"
        else:
            info.info = f"{arp.psrc} is at {arp.hwsrc}"
        return info

    # Layer 3: IP.
    if IP in packet:
        ip = packet[IP]
        number = ip.proto
        upper = ip.payload  # the layer carried inside IP
        info.info = f"TTL {ip.ttl}"
    elif IPv6 in packet:
        ip = packet[IPv6]
        number = ip.nh
        upper = ip.payload
        # Skip extension headers to reach the real protocol.
        while isinstance(upper, IPV6_EXTENSIONS):
            number = upper.nh
            upper = upper.payload
        info.info = f"Hop limit {ip.hlim}"
    else:
        return info

    info.src, info.dst = ip.src, ip.dst
    info.protocol = IP_PROTOCOLS.get(number, f"IP-{number}")
    info.payload = payload_bytes(ip)

    # An ICMP error quotes the packet that caused it, so check ICMP before
    # TCP and UDP. Otherwise we would describe the quoted packet instead.
    if isinstance(ip.payload, ICMP):
        icmp = ip.payload
        info.info = ICMP_TYPES.get(icmp.type, f"Type {icmp.type}")
        info.payload = payload_bytes(icmp)
        return info
    if info.protocol == "ICMPv6":
        info.info = clean(upper.name)
        return info

    # Layer 4: TCP or UDP.
    if TCP in packet:
        tcp = packet[TCP]
        info.transport = "TCP"
        info.src_port, info.dst_port = tcp.sport, tcp.dport
        info.info = " ".join(TCP_FLAGS.get(f, f) for f in str(tcp.flags))
        info.payload = payload_bytes(tcp)
    elif UDP in packet:
        udp = packet[UDP]
        info.transport = "UDP"
        info.src_port, info.dst_port = udp.sport, udp.dport
        info.payload = payload_bytes(udp)
        info.info = f"{len(info.payload)} bytes of data"
        # QUIC is the newer way browsers fetch HTTPS pages: over UDP
        # instead of TCP, still on port 443, and always encrypted.
        if 443 in (info.src_port, info.dst_port):
            info.protocol = "QUIC"
            info.info = f"{len(info.payload)} bytes, encrypted"

    # Layer 7: DNS is the only application protocol we decode.
    if DNS in packet:
        ports = (info.src_port, info.dst_port)
        info.protocol = "mDNS" if 5353 in ports else "DNS"
        info.info = describe_dns(packet[DNS])

    return info


@dataclass
class Field:
    """One field of a header, and exactly which bits of the packet hold it."""

    name: str
    value: object    # the value as scapy stores it, e.g. 443
    text: str        # the value as readable text, e.g. "443 (https)"
    start_bit: int | None = None  # counted from the start of the packet
    end_bit: int | None = None    # one past its last bit


@dataclass
class Layer:
    """One layer of a packet, and where its header sits in the bytes."""

    name: str
    start: int     # position of its first byte in the whole packet
    length: int    # how many bytes its own header takes
    fields: list   # Field objects, in the order they appear


def readable(field, layer, value):
    """Return a field's value as text, showing the number behind a name."""
    text = clean(str(field.i2repr(layer, value)))
    if isinstance(value, FlagValue):
        text = f"0x{int(value):02x} ({text})"  # e.g. TCP ACK -> "0x10 (A)"
    elif isinstance(value, int) and text != str(int(value)):
        text = f"{int(value)} ({text})"   # e.g. port 443 -> "443 (https)"
    if len(text) > 120:
        text = text[:120] + "..."
    return text


def bits_used(header, remaining):
    """How many bits of the header have been read so far.

    Scapy reads most fields a whole byte at a time. A field smaller than a
    byte (like IP's 4-bit version) leaves a (bytes left, bits used) pair.
    """
    if isinstance(remaining, tuple):
        left, extra_bits = remaining
        return (len(header) - len(left)) * 8 + extra_bits
    return (len(header) - len(remaining)) * 8


def find_fields(layer, header, first_bit):
    """Read the header field by field, as scapy does, noting each position."""
    fields = []
    remaining = header
    for field in layer.fields_desc:
        start = bits_used(header, remaining)
        remaining, _ = field.getfield(layer, remaining)
        end = bits_used(header, remaining)
        value = layer.getfieldval(field.name)
        fields.append(Field(field.name, value, readable(field, layer, value),
                            first_bit + start, first_bit + end))
    return fields


def describe_layers(packet):
    """List every layer of a packet, outermost first, with its fields.

    Each layer's bytes are its own header followed by everything inside it.
    So a layer's header length is its bytes minus its payload's bytes.
    """
    data = bytes(packet)
    layers = []
    layer = packet
    while not isinstance(layer, NoPayload):
        own_bytes = len(bytes(layer))
        start = len(data) - own_bytes
        length = own_bytes - len(bytes(layer.payload))
        try:
            fields = find_fields(layer, data[start:start + length], start * 8)
        except Exception:  # an unusual layer: show values without positions
            fields = [Field(f.name, layer.getfieldval(f.name),
                            readable(f, layer, layer.getfieldval(f.name)))
                      for f in layer.fields_desc]
        layers.append(Layer(layer.name, start, length, fields))
        layer = layer.payload
    return layers


def matches(info, protocol=None, host=None, port=None):
    """Return True if the packet passes every filter that was given."""
    if protocol and protocol.upper() not in (
        info.protocol.upper(), info.transport
    ):
        return False
    if host and host.lower() not in (info.src.lower(), info.dst.lower()):
        return False
    if port is not None and port not in (info.src_port, info.dst_port):
        return False
    return True
