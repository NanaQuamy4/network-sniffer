"""Plain-English explanations of header fields, for the details panel.

MEANINGS maps (layer name, field name) to either a sentence, or a small
function that builds the sentence from the field's actual value.
"""

ETHER_TYPES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP",
               0x88CC: "LLDP (a switch describing itself)"}

IP_NUMBERS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 58: "ICMPv6",
              0: "a Hop-by-Hop extension header"}

WELL_KNOWN_PORTS = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "email (SMTP)",
    53: "DNS", 67: "DHCP server", 68: "DHCP client", 80: "HTTP (web)",
    123: "time (NTP)", 137: "NetBIOS names", 443: "HTTPS (secure web)",
    546: "DHCPv6 client", 547: "DHCPv6 server", 993: "email (IMAPS)",
    1900: "SSDP (device discovery)", 5353: "mDNS (local names)",
}

TCP_FLAGS = {
    "S": "SYN: let's start a connection",
    "A": "ACK: confirms the bytes received so far",
    "P": "PSH: hand this data to the program right away",
    "F": "FIN: I've finished sending",
    "R": "RST: abort, this connection is unknown or broken",
    "U": "URG: urgent data (almost never used)",
    "E": "ECE: the network is getting congested",
    "C": "CWR: I've slowed down because of congestion",
}

ARP_OPS = {1: "a question: who has this IP address?",
           2: "an answer: I have it, here is my MAC address"}

ICMP_TYPES = {0: "echo reply (an answer to ping)", 3: "destination unreachable",
              8: "echo request (a ping)", 11: "time exceeded (TTL reached 0)"}


def port(value):
    number = int(value)
    if number in WELL_KNOWN_PORTS:
        return f"Port {number} is the usual door for {WELL_KNOWN_PORTS[number]}."
    if number >= 49152:
        return (f"Port {number} is a temporary port, picked by the computer "
                "for this one conversation.")
    return f"Port {number} identifies which program this is for."


def ttl(value):
    # Systems usually start at 64 (Linux, phones), 128 (Windows) or 255.
    start = min(s for s in (64, 128, 255) if s >= value)
    return (f"Time to live: drops by 1 at each router, and the packet is thrown "
            f"away at 0, so lost packets can't loop forever. It probably "
            f"started at {start}, so about {start - value} routers away.")


def tcp_options(value):
    """Explain each TCP option, e.g. [('MSS', 1460), ('WScale', 8)]."""
    if not value:
        return "No options: common after the handshake."
    parts = []
    for name, setting in value:
        if name == "MSS":
            parts.append(f"MSS {setting}: the most data I accept in one packet")
        elif name == "WScale":
            parts.append(f"WScale {setting}: from now on, multiply my window by "
                         f"2^{setting} = {2 ** setting}")
        elif name == "SAckOK":
            parts.append("SACK permitted: I can say exactly which pieces went "
                         "missing, so only those are sent again")
        elif name == "SAck":
            parts.append(f"SACK {setting}: byte ranges I received after a gap")
        elif name == "Timestamp":
            parts.append("Timestamp: lets each side measure the round-trip time")
        elif name == "NOP":
            continue  # padding, mentioned once below
        else:
            parts.append(f"{name}: {setting}")
    nop = any(name == "NOP" for name, _ in value)
    text = "Extra settings, written as kind, length, value. " + "; ".join(parts)
    return text + (". NOP bytes are padding that line options up." if nop
                   else ".")


def tcp_flags(value):
    meanings = [TCP_FLAGS.get(letter, letter) for letter in str(value)]
    return "Flags, one bit each. Set here: " + "; ".join(meanings) + "."


def ip_number(value):
    name = IP_NUMBERS.get(int(value), "something else")
    return f"What comes next inside this packet: number {int(value)} = {name}."


MEANINGS = {
    # Ethernet: the local-network envelope.
    ("Ethernet", "dst"): "MAC address of the device on this local network "
                         "that should receive the frame.",
    ("Ethernet", "src"): "MAC address of the device that sent the frame.",
    ("Ethernet", "type"): lambda v: "What comes next: "
                          f"{ETHER_TYPES.get(int(v), 'something else')}.",
    ("802.3", "dst"): "MAC address of the receiving device.",
    ("802.3", "src"): "MAC address of the sending device.",
    ("802.3", "len"): "How many bytes of data follow (older frame format).",

    # IPv4: the internet envelope.
    ("IP", "version"): "IP version: 4.",
    ("IP", "ihl"): lambda v: f"Header length, counted in 4-byte words: "
                   f"{v} x 4 = {v * 4} bytes.",
    ("IP", "tos"): "Priority hints for routers. Usually 0.",
    ("IP", "len"): lambda v: f"Total size of the IP packet, header and "
                   f"everything inside: {v} bytes.",
    ("IP", "id"): "A number shared by all the pieces if this packet ever has "
                  "to be split into smaller ones.",
    ("IP", "flags"): "DF = don't split this packet; MF = more pieces follow.",
    ("IP", "frag"): "Where this piece belongs if the packet was split. "
                    "0 means it wasn't.",
    ("IP", "ttl"): ttl,
    ("IP", "proto"): ip_number,
    ("IP", "chksum"): lambda v: "Checksum: lets each router spot a damaged "
                      "header." + ("" if v else " It is 0 here because Windows "
                      "lets the network card fill it in after the sniffer has "
                      "already copied the packet (checksum offload). The real "
                      "packet on the wire has a proper value."),
    ("IP", "src"): "IP address of the computer that sent the packet.",
    ("IP", "dst"): "IP address of the computer it is going to.",
    ("IP", "options"): "Rarely used extra settings. Usually empty.",

    # IPv6: the newer internet envelope.
    ("IPv6", "version"): "IP version: 6.",
    ("IPv6", "tc"): "Traffic class: priority hints for routers.",
    ("IPv6", "fl"): "Flow label: lets routers keep one conversation's packets "
                    "together.",
    ("IPv6", "plen"): lambda v: f"Size of everything after this header: "
                      f"{v} bytes.",
    ("IPv6", "nh"): ip_number,
    ("IPv6", "hlim"): lambda v: f"Hop limit: IPv6's name for TTL. Drops by 1 at "
                      f"each router. Now {v}.",
    ("IPv6", "src"): "IPv6 address of the sender.",
    ("IPv6", "dst"): "IPv6 address of the receiver. ff02:: addresses mean "
                     "'everyone on this network who is interested'.",

    # TCP: reliable conversations between programs.
    ("TCP", "sport"): port,
    ("TCP", "dport"): port,
    ("TCP", "seq"): "Sequence number: where this data starts in the sender's "
                    "byte count. Lets the receiver put data in order.",
    ("TCP", "ack"): "Acknowledgement number: 'I have received your bytes up "
                    "to here'. Only meaningful when the ACK flag is set.",
    ("TCP", "dataofs"): lambda v: f"Header length, counted in 4-byte words: "
                        f"{v} x 4 = {v * 4} bytes"
                        + (" (20 + options)." if v > 5 else ", no options."),
    ("TCP", "reserved"): "Spare bits kept for the future. Always 0.",
    ("TCP", "flags"): tcp_flags,
    ("TCP", "window"): lambda v: (
        "Window: how much more data the sender of this packet can accept "
        "right now. Slows down a sender that is too fast. Except in SYN "
        "packets it is usually multiplied by a 'window scale' agreed in the "
        f"SYN options: with WScale 8 (x256), {v} means about "
        f"{v * 256:,} bytes."),
    ("TCP", "chksum"): "Checksum: lets the receiver spot damaged bytes.",
    ("TCP", "urgptr"): "Urgent pointer: almost never used, so usually 0.",
    ("TCP", "options"): tcp_options,

    # UDP: quick messages with no connection.
    ("UDP", "sport"): port,
    ("UDP", "dport"): port,
    ("UDP", "len"): lambda v: f"Size of the UDP header (8 bytes) plus its "
                    f"data: {v} bytes.",
    ("UDP", "chksum"): "Checksum: lets the receiver spot damaged bytes.",

    # ICMP: the network's own messages.
    ("ICMP", "type"): lambda v: f"Message type {int(v)}: "
                      f"{ICMP_TYPES.get(int(v), 'see the ICMP list')}.",
    ("ICMP", "code"): "Gives more detail about the type, e.g. why a "
                      "destination was unreachable.",
    ("ICMP", "chksum"): "Checksum: lets the receiver spot damaged bytes.",
    ("ICMP", "id"): "Matches a ping reply to its request.",
    ("ICMP", "seq"): "Counts pings: 1, 2, 3... so a missing one shows up.",

    # ARP: finding a MAC address for an IP address.
    ("ARP", "hwtype"): "Kind of network: 1 = Ethernet.",
    ("ARP", "ptype"): "Kind of address being looked up: 0x800 = IPv4.",
    ("ARP", "hwlen"): "Length of a MAC address: 6 bytes.",
    ("ARP", "plen"): "Length of an IPv4 address: 4 bytes.",
    ("ARP", "op"): lambda v: f"This is {ARP_OPS.get(int(v), 'another kind')}",
    ("ARP", "hwsrc"): "MAC address of the asker or answerer.",
    ("ARP", "psrc"): "IP address of the asker or answerer.",
    ("ARP", "hwdst"): "MAC address being asked about (all zeros in a "
                      "question, because that's what we don't know).",
    ("ARP", "pdst"): "IP address being asked about.",

    # DNS: names to addresses.
    ("DNS", "id"): "Matches an answer to its question.",
    ("DNS", "qr"): lambda v: "0 = a question, 1 = an answer. "
                   f"This is {'an answer' if v else 'a question'}.",
    ("DNS", "qdcount"): "How many questions are inside.",
    ("DNS", "ancount"): "How many answers are inside.",
    ("DNS", "qd"): "The question: which name, and what kind of record.",
    ("DNS", "an"): "The answers, e.g. the IP addresses for the name.",

    # What's carried inside.
    ("Raw", "load"): "The data itself. On port 443 it is encrypted, so it "
                     "looks like random bytes.",
    ("Padding", "load"): "Filler bytes: Ethernet frames must be at least 60 "
                         "bytes long.",
}


def explain(layer_name, field):
    """Return the plain-English meaning of a field, or "" if we have none."""
    meaning = MEANINGS.get((layer_name, field.name), "")
    if callable(meaning):
        try:
            return meaning(field.value)
        except (TypeError, ValueError):
            return ""
    return meaning
