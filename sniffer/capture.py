"""Find network interfaces and capture live packets from them."""

from scapy.config import conf
from scapy.interfaces import get_working_ifaces
from scapy.sendrecv import sniff


def list_interfaces():
    return sorted(get_working_ifaces(), key=lambda i: i.index)


def default_interface():
    """Return the card this computer uses to reach the internet.

    scapy's own default (conf.iface) can be a disconnected Wi-Fi card, so
    instead we ask the routing table which card would carry a packet to a
    public address. 8.8.8.8 is only used for the lookup: nothing is sent.
    """
    try:
        route_iface = conf.route.route("8.8.8.8")[0]
    except Exception:  # no routes at all, e.g. completely offline
        return conf.iface
    for iface in list_interfaces():
        if route_iface in (iface, iface.name, iface.network_name):
            return iface
    return conf.iface


def find_interface(choice):
    """Accept an interface number or name. With no choice, use the default."""
    if choice is None:
        return default_interface()
    for iface in list_interfaces():
        if choice == str(iface.index) or choice.lower() == iface.name.lower():
            return iface
    raise ValueError(f"No interface called '{choice}'. Try --list.")


def capture(interface, on_packet):
    """Pass each packet to on_packet until it returns True or Ctrl+C."""
    finished = False

    def handle(packet):
        nonlocal finished
        finished = finished or bool(on_packet(packet))

    # store=False stops scapy keeping every packet in memory.
    sniff(iface=interface, prn=handle, store=False,
          stop_filter=lambda _packet: finished)
