"""Decode an IPv4 header without scapy, to see what it does for us.

    Byte  0      version (4 bits) and header length (4 bits)
    Byte  1      type of service
    Bytes 2-3    total length
    Bytes 4-5    identification
    Bytes 6-7    flags and fragment offset
    Byte  8      time to live
    Byte  9      protocol number (6 = TCP, 17 = UDP, 1 = ICMP)
    Bytes 10-11  checksum
    Bytes 12-15  source address
    Bytes 16-19  destination address
"""

import struct


def parse_ipv4(data):
    """Return the main IPv4 header fields as a dictionary."""
    if len(data) < 20:
        raise ValueError("An IPv4 header is at least 20 bytes")

    # ! = network byte order, B = 1 byte, H = 2 bytes, 4s = 4 raw bytes
    (first, _tos, total_length, _id, _fragment, ttl, protocol, _checksum,
     src, dst) = struct.unpack("!BBHHHBBH4s4s", data[:20])

    return {
        "version": first >> 4,                # top 4 bits
        "header_length": (first & 0x0F) * 4,  # low 4 bits, in 4-byte words
        "total_length": total_length,
        "ttl": ttl,
        "protocol": protocol,
        "src": ".".join(str(b) for b in src),
        "dst": ".".join(str(b) for b in dst),
    }
