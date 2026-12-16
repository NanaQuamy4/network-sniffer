# Basic Network Sniffer: Brainstorm

Status: version 1 done and tested live, plus a desktop window (added 15 December 2026). Deadline: 30 December 2026. Personal project.

## 1. What we're building

A Python command-line program that captures live network packets, breaks each one into its layers, and shows what is inside in readable form.

**From the brief**

- Capture network traffic packets
- Analyse captured packets to understand their structure and content
- Learn how data flows through the network and the basics of protocols
- Use a library such as `scapy` or `socket`
- Display source/destination IPs, protocols and payloads

Everything below this line is a proposal. Change anything you disagree with.

## 2. Scapy or socket?

| | scapy | raw `socket` |
|---|---|---|
| Windows support | Yes, with the Npcap driver | Limited: IP-level traffic only, no Ethernet frames or ARP |
| Decoding | Built in | Written by hand, byte by byte |
| Saving to Wireshark format | Built in | Written by hand |
| Teaches header structure | Less directly | Very directly |

**Proposal:** use scapy for the program. Then, as a learning step, decode one IPv4 header by hand with `struct` and compare it with scapy's answer.

## 3. Features

**Version 1 (covers the brief)**

- [x] List the network interfaces and choose one
- [x] Capture a set number of packets, or run until Ctrl+C
- [x] Decode Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP and DNS
- [x] Print one line per packet: time, source, destination, protocol, ports, length
- [x] Show a short payload preview in hex and ASCII
- [x] Filter by protocol, host or port
- [x] Print a summary at the end: packets per protocol and busiest hosts

**Version 2 (if time allows)**

- [ ] Save to `.pcap` and open the file in Wireshark
- [ ] Read a saved `.pcap` instead of capturing live
- [ ] Coloured output by protocol
- [ ] Flag a simple pattern, such as one host trying many ports

**Desktop window (added 15 December 2026, first planned as out of scope)**

- [x] `python main.py --gui` opens a Tkinter window that captures in the background
- [x] Picks the card that really reaches the internet (Wi-Fi or Ethernet) from the routing table
- [x] Filters by protocol, host, port and text in the info column, on packets already captured too
- [x] Details panel: every layer and field of a clicked packet, with its bytes highlighted and a plain-English meaning (`sniffer/explain.py`)
- [x] Statistics tab: packets per protocol and busiest addresses, updated live

**Decoder fixes found by capturing live**

- [x] IPv6 extension headers are skipped, so multicast listener reports no longer show as "IP-0"
- [x] 802.3 frames (Spanning Tree) now show their MAC addresses instead of "?"
- [x] UDP on port 443 is labelled QUIC
- [x] DNS rows say which record was asked for (A, AAAA, PTR) and list the addresses in replies
- [x] Tests give every frame a fixed MAC, so they never touch the real network (29 s down to 0.3 s)

**Not in scope:** decrypting HTTPS, changing or injecting packets, intercepting other people's traffic.

## 4. How a packet flows through the program

```
Network card -> Npcap -> capture.py -> decoder.py -> display.py -> terminal
                                           |
                                           +-> stats.py -> end summary
```

Example of the output we are aiming for (made-up values):

```
TIME      SOURCE               DESTINATION          PROTO  LEN  INFO
18:20:01  192.168.1.10:51544   192.0.2.20:443       TCP     66  SYN
18:20:01  192.168.1.10:53211   192.168.1.1:53       DNS     74  Query example.com
```

## 5. Proposed files

```
network-sniffer/
  BRAINSTORM.md
  README.md
  requirements.txt
  main.py            command-line options, starts everything
  sniffer/
    capture.py       interfaces and live capture
    decoder.py       turns a raw packet into simple fields
    display.py       prints packets and payload previews
    stats.py         counts for the summary
    by_hand.py       decodes an IPv4 header without scapy
    gui.py           the desktop window
    explain.py       plain-English meaning of each header field
  tests/
    test_decoder.py  uses packets we build ourselves, so no admin rights needed
```

Keeping `decoder.py` separate from capture means it can be tested without touching the network.

## 6. What each layer teaches

| Layer | Look for | Question it answers |
|---|---|---|
| Ethernet | MAC addresses, EtherType | Which device on this local network? |
| ARP | Who-has / is-at | How does an IP address map to a MAC address? |
| IP | Addresses, TTL, protocol number | Which host, and which protocol is inside? |
| TCP | Ports, flags, sequence numbers | How does a connection open and close? |
| UDP | Ports, length | What does sending without a connection look like? |
| ICMP | Type and code | What does `ping` actually send? |
| DNS | Query and answer | How does a name become an address? |

**Experiments to run once it works**

1. Run `ping` and find the echo request and reply.
2. Open a website and find the SYN, SYN-ACK, ACK handshake.
3. Run `nslookup example.com` and match the query to its answer.
4. Compare an HTTP payload with an HTTPS one. The first is readable, the second is encrypted.

## 7. Setup on Windows

1. Python 3 and a virtual environment
2. `pip install scapy`
3. Npcap, from https://npcap.com (Wireshark may already have installed it)
4. VS Code opened **as administrator** if capture is refused

## 8. Things to watch out for

- **Permission:** capture only on your own network or one you are authorised to monitor.
- **Private data:** payloads can contain passwords or personal data. Keep previews short and never commit `.pcap` files to GitHub.
- **You won't see everything:** on a switched or Wi-Fi network you will mostly see your own device's traffic, plus broadcasts. This is normal.
- **Encrypted payloads:** most web traffic will look like random bytes.

## 9. Build order

1. Set up the environment and confirm scapy can list the interfaces
2. Capture 10 packets and print scapy's own summary
3. Write the decoder and its tests
4. Write the display and payload preview
5. Add filters and command-line options
6. Add the summary
7. Run the experiments and write the README

## 10. Still open

- [x] First live capture on the laptop (needs Npcap)
- [x] Run the experiments in section 6: all four done (results in section 11)
- [ ] Choose any Version 2 features

## 11. What the live captures showed

Notes from the first captures, to explain in a write-up or presentation.

- **Ping (experiment 1):** `ping 8.8.8.8` sent 4 Echo requests (ICMP type 8) and got 4 Echo replies (type 0), matched by id and seq. Windows fills every ping with the same 32 bytes, `abcdefghijklmnopqrstuvwabcdefghi`, and the reply sends them back. Requests leave with TTL 128; replies arrived with 113 and then 114, because the route back changed by one router partway through.
- **DNS (experiment 3):** `nslookup example.com` made three query/reply pairs. First a PTR lookup of the DNS server's own address (no name came back, so nslookup prints "Server: UnKnown"), then an A query (IPv4) and an AAAA query (IPv6). Each reply carried two addresses. The AAAA reply is 24 bytes longer: an IPv6 address is 16 bytes and an IPv4 one 4, so two addresses add 2 x 12. The DNS server's replies arrive with TTL 64, unchanged, because it is on the same local network.
- **Handshake:** SYN, SYN ACK and ACK within a few milliseconds. SYN packets are 66 bytes, not 54, because of 12 bytes of TCP options (MSS 1460, window scale, SACK).
- **TLS hello:** the browser's first encrypted message is too big for one packet, so TCP splits it into two (1,466 + 1,124 bytes).
- **Closing:** FIN ACK and ACK from each side. Sometimes ends with RST when one side has already forgotten the connection.
- **Keep-alive:** a 55-byte packet with 1 byte of data, checking that a quiet connection is still alive.
- **QUIC:** Google and video traffic over UDP port 443, in packets of about 1,250 bytes.
- **Encrypted payloads:** a video streams as random-looking bytes. You can see where it comes from and how much, but not what it is.
- **TTL:** outgoing packets start at 128 (Windows). Incoming ones arrive lower: 57 means about 7 routers away, 36 about 28.
- **Checksum 0 on outgoing packets:** Windows lets the network card fill it in after Npcap has copied the packet (checksum offload).
- **Packets over 1,500 bytes (up to about 50 KB):** the network card merges incoming TCP packets before Npcap sees them (receive segment coalescing).
- **Background chatter on a shared network:** mDNS announcements from many devices, ARP probes, DHCPv6, NetBIOS, LLDP from the switch, and one device sending ARP for a public address (misconfigured).
- **Wi-Fi vs Ethernet:** scapy's default card was a disconnected Wi-Fi card. Asking the routing table which card reaches 8.8.8.8 fixed it.
