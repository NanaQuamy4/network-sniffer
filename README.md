# Basic Network Sniffer

A Python program that captures live packets and shows what is inside them: source and destination addresses, ports, protocol and payload. It is a learning project about how data moves through a network.

Only capture on a network you own or have permission to monitor. Payloads can contain private data.

## Setup on Windows

1. Install Npcap from https://npcap.com if you don't have it. Wireshark usually installs it.
2. In the VS Code terminal, from this folder:

```
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

Needs Python 3.10 or newer.

## Use

```
.venv\Scripts\python main.py --gui                      # open the desktop window
.venv\Scripts\python main.py --list                     # show interfaces
.venv\Scripts\python main.py -n 10                      # capture 10 packets
.venv\Scripts\python main.py -i 12 -n 10                # choose interface 12
.venv\Scripts\python main.py --proto dns                # only DNS
.venv\Scripts\python main.py --port 80 --payload 64     # show payloads
```

Press Ctrl+C to stop and see the summary. If capture is refused, open VS Code as administrator.

## Tests

```
.venv\Scripts\python -m pytest
```

The tests build their own packets, so they need no network access or admin rights.

## How it works

| File | Job |
|---|---|
| `main.py` | Reads the options and connects the parts |
| `sniffer/capture.py` | Finds interfaces and captures packets |
| `sniffer/decoder.py` | Turns a packet into simple fields, and filters |
| `sniffer/display.py` | Prints packets and payload previews |
| `sniffer/stats.py` | Counts packets for the summary |
| `sniffer/gui.py` | The desktop window (Tkinter) |
| `sniffer/explain.py` | Plain-English meaning of every header field |
| `sniffer/by_hand.py` | Decodes an IPv4 header without scapy |

## Limits

- On most networks you only see your own device's traffic, plus broadcasts.
- HTTPS payloads are encrypted, so they look like random bytes.
- DNS is the only application protocol it decodes.
