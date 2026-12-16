"""Print packets in a readable form."""

from datetime import datetime

ROW = "{:<9} {:<28} {:<28} {:<7} {:>5}  {}"


def header():
    return ROW.format("TIME", "SOURCE", "DESTINATION", "PROTO", "LEN", "INFO")


def endpoint(address, port):
    if port is None:
        return address
    if ":" in address:  # IPv6 needs brackets to separate it from the port
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def format_packet(info):
    return ROW.format(
        datetime.fromtimestamp(info.time).strftime("%H:%M:%S"),
        endpoint(info.src, info.src_port),
        endpoint(info.dst, info.dst_port),
        info.protocol,
        info.length,
        info.info,
    )


def format_payload(data, limit):
    """Show the first `limit` bytes as hex on the left and text on the right."""
    shown = data[:limit]
    lines = []
    for start in range(0, len(shown), 16):
        chunk = shown[start:start + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"    {start:04x}  {hex_part:<47}  {text}")
    if len(data) > limit:
        lines.append(f"    ... {len(data) - limit} more bytes")
    return "\n".join(lines)
