"""Basic network sniffer. Run `python main.py --help` for the options."""

import argparse
import sys

from scapy.error import Scapy_Exception

from sniffer.capture import capture, find_interface, list_interfaces
from sniffer.decoder import decode, matches
from sniffer.display import format_packet, format_payload, header
from sniffer.stats import Stats


def whole_number(text):
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def read_options():
    parser = argparse.ArgumentParser(
        description="Capture packets and show what is inside them. "
        "Only use it on a network you own or have permission to monitor.")
    parser.add_argument("-l", "--list", action="store_true",
                        help="list the network interfaces and exit")
    parser.add_argument("--gui", action="store_true",
                        help="open the desktop window instead")
    parser.add_argument("-i", "--interface",
                        help="interface number or name from --list")
    parser.add_argument("-n", "--count", type=whole_number, default=0,
                        help="stop after this many packets (0 = until Ctrl+C)")
    parser.add_argument("--proto",
                        help="only this protocol: tcp, udp, dns, icmp, arp...")
    parser.add_argument("--host", help="only this IP address")
    parser.add_argument("--port", type=whole_number, help="only this port")
    parser.add_argument("--payload", type=whole_number, default=0,
                        metavar="BYTES",
                        help="show this many bytes of each payload")
    return parser.parse_args()


def show_interfaces():
    print(f"{'NO.':<5} {'NAME':<28} {'IP ADDRESS':<16} DESCRIPTION")
    for i in list_interfaces():
        print(f"{i.index:<5} {i.name:<28} {i.ip or '-':<16} {i.description}")


def run(options):
    if options.list:
        show_interfaces()
        return
    if options.gui:
        from sniffer.gui import open_window  # only load Tkinter when needed
        open_window()
        return

    interface = find_interface(options.interface)
    stats = Stats()

    def on_packet(packet):
        info = decode(packet)
        if not matches(info, options.proto, options.host, options.port):
            return False
        stats.add(info)
        print(format_packet(info), flush=True)
        if options.payload and info.payload:
            print(format_payload(info.payload, options.payload), flush=True)
        return options.count and stats.packets >= options.count

    print(f"Listening on {interface}. Press Ctrl+C to stop.\n")
    print(header(), flush=True)
    capture(interface, on_packet)
    print(stats.summary())


def main():
    try:
        run(read_options())
    except ValueError as error:
        sys.exit(f"Error: {error}")
    except (OSError, RuntimeError, Scapy_Exception) as error:
        sys.exit(f"Could not capture: {error}\n"
                 "On Windows, check that Npcap is installed "
                 "(https://npcap.com) and try a terminal opened as "
                 "administrator. On Linux or macOS, use sudo.")


if __name__ == "__main__":
    main()
