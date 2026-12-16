"""Count packets for the summary shown at the end."""

from collections import Counter


class Stats:
    def __init__(self):
        self.packets = 0
        self.bytes = 0
        self.protocols = Counter()
        self.hosts = Counter()

    def add(self, info):
        self.packets += 1
        self.bytes += info.length
        self.protocols[info.protocol] += 1
        # A set, so a host talking to itself is counted once.
        self.hosts.update({info.src, info.dst})

    def summary(self):
        lines = ["", f"Captured {self.packets} packets, {self.bytes} bytes"]
        if self.packets:
            lines.append("\nPackets per protocol")
            for name, count in self.protocols.most_common():
                share = 100 * count / self.packets
                lines.append(f"  {name:<8} {count:>6}  {share:5.1f}%")
            lines.append("\nBusiest addresses (sent or received)")
            for host, count in self.hosts.most_common(5):
                lines.append(f"  {host:<40} {count:>6}")
        return "\n".join(lines)
