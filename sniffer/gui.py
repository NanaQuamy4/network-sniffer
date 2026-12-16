"""A desktop window for the sniffer, built with Tkinter.

Two things run at the same time:
  - scapy captures packets in a background thread and puts them in a queue
  - the window takes packets out of the queue every 100 ms and adds rows

The window must never wait for the network itself, or it would freeze.

Every packet is kept in a list. The filters only decide which of them the
table shows, so changing a filter also works on packets already captured.
Clicking a row shows that packet's layers and raw bytes underneath.
"""

import queue
import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

from scapy.sendrecv import AsyncSniffer

from sniffer.capture import default_interface, list_interfaces
from sniffer.decoder import decode, describe_layers, matches
from sniffer.display import endpoint, format_payload
from sniffer.explain import explain
from sniffer.stats import Stats

# Column name and width in pixels, for the packet table.
COLUMNS = {
    "time": 80, "source": 230, "destination": 230,
    "proto": 60, "len": 60, "info": 320,
}
CHECK_EVERY_MS = 100   # how often the window looks in the queue
MOST_PER_CHECK = 200   # so a flood of packets can't freeze the window
STATS_EVERY = 10       # refresh the statistics every 10 checks (1 second)

# The bar chart's look. The blue is a colour checked to stay readable for
# colour-blind viewers on a white background.
CHART_SURFACE = "#ffffff"
CHART_BAR_COLOUR = "#257de0"
CHART_TEXT = "#222222"
CHART_MUTED = "#5f5f5f"
CHART_BAR = 16         # bar thickness in pixels
CHART_GAP = 8          # space between bars
CHART_MOST_BARS = 10   # more protocols than this are folded into "Other"

# The question each layer answers, shown next to its name.
LAYER_HINTS = {
    "Ethernet": "which device on this local network?",
    "802.3": "which device on this local network? (older format)",
    "ARP": "which MAC address has this IP address?",
    "IP": "which computer on the internet?",
    "IPv6": "which computer on the internet? (new addresses)",
    "TCP": "which program? Delivered reliably, in order",
    "UDP": "which program? Sent without a connection",
    "ICMP": "network messages, like ping",
    "DNS": "turning a name into an address",
    "Raw": "the data being carried",
    "Padding": "filler to reach Ethernet's 60-byte minimum",
}

# In format_payload's text, where each byte's characters start.
HEX_COLUMN = 10    # "    0000  " comes first
TEXT_COLUMN = 59   # after 16 hex bytes ("xx " x 16, 47 wide) and 2 spaces


class SnifferWindow:
    def __init__(self, root):
        self.root = root
        self.queue = queue.Queue()  # safe to share between threads
        self.sniffer = None         # the running AsyncSniffer, if any
        self.packets = []           # (scapy packet, PacketInfo), every one
        self.stats = Stats()        # counts for the packets that pass
        self.ticks = 0              # how many times check_queue has run
        self.filters = {"protocol": None, "host": None, "port": None}
        self.find = ""              # text the INFO column must contain
        self.layers = {}            # layer tree item -> its Layer
        self.fields = {}            # layer tree item -> (its Layer, Field)
        self.data = b""             # bytes of the packet being shown

        root.title("Network Sniffer")
        root.geometry("1280x760")
        self.build_toolbar()
        self.build_filter_bar()
        # The status line is packed first, at the bottom, so it keeps
        # its place when the area above it grows.
        self.status = ttk.Label(root, padding=4, anchor="w")
        self.status.pack(side="bottom", fill="x")

        # A PanedWindow has a divider you can drag to resize its parts.
        panes = ttk.PanedWindow(root, orient="vertical")
        panes.pack(fill="both", expand=True, padx=6)
        panes.add(self.build_table(panes), weight=3)
        # A Notebook shows one page at a time, chosen by clicking a tab.
        self.tabs = ttk.Notebook(panes)
        self.tabs.add(self.build_details(self.tabs), text="Packet details")
        self.tabs.add(self.build_stats(self.tabs), text="Statistics")
        panes.add(self.tabs, weight=2)

        self.update_status()
        root.protocol("WM_DELETE_WINDOW", self.close)  # the window's X button
        root.after(CHECK_EVERY_MS, self.check_queue)

    # ---- building the window -------------------------------------------

    def build_toolbar(self):
        bar = ttk.Frame(self.root, padding=(6, 6, 6, 0))
        bar.pack(fill="x")

        ttk.Label(bar, text="Interface:").pack(side="left")
        self.interfaces = list_interfaces()
        self.picker = ttk.Combobox(
            bar, state="readonly", width=60,
            values=[f"{i.index}: {i.description}  ({i.ip or 'no address'})"
                    for i in self.interfaces])
        self.picker.pack(side="left", padx=6)
        # Start with the card that reaches the internet.
        default = default_interface()
        for position, iface in enumerate(self.interfaces):
            if iface.name == default.name:
                self.picker.current(position)

        self.start_button = ttk.Button(bar, text="Start", command=self.start)
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(bar, text="Stop", command=self.stop,
                                      state="disabled")
        self.stop_button.pack(side="left", padx=6)
        ttk.Button(bar, text="Clear", command=self.clear).pack(side="left")

    def build_filter_bar(self):
        bar = ttk.Frame(self.root, padding=6)
        bar.pack(fill="x")

        # A StringVar holds the text of an entry box, so we can read it.
        self.protocol_text = tk.StringVar()
        self.host_text = tk.StringVar()
        self.port_text = tk.StringVar()
        self.find_text = tk.StringVar()
        for label, variable, width in (("Protocol:", self.protocol_text, 10),
                                       ("Host:", self.host_text, 24),
                                       ("Port:", self.port_text, 7),
                                       ("Find in info:", self.find_text, 14)):
            ttk.Label(bar, text=label).pack(side="left")
            box = ttk.Entry(bar, textvariable=variable, width=width)
            box.pack(side="left", padx=(4, 12))
            box.bind("<Return>", lambda _event: self.apply_filters())

        ttk.Button(bar, text="Apply", command=self.apply_filters).pack(
            side="left")
        ttk.Button(bar, text="Show all", command=self.reset_filters).pack(
            side="left", padx=6)
        ttk.Label(bar, foreground="gray",
                  text="e.g. tcp · 192.168.1.10 · 443 · SYN").pack(
            side="left", padx=6)

    def build_table(self, parent):
        frame = ttk.Frame(parent)
        self.table = ttk.Treeview(frame, columns=list(COLUMNS),
                                  show="headings", selectmode="browse")
        for name, width in COLUMNS.items():
            self.table.heading(name, text=name.upper())
            self.table.column(name, width=width, anchor="w")
        # Runs show_selected whenever a different row is clicked.
        self.table.bind("<<TreeviewSelect>>", lambda _event: self.show_selected())

        scroll = ttk.Scrollbar(frame, command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.table.pack(side="left", fill="both", expand=True)
        return frame

    def build_details(self, parent):
        panes = ttk.PanedWindow(parent, orient="horizontal")

        # Left: the layers as a tree. Click the arrow to see the fields.
        left = ttk.Frame(panes)
        ttk.Label(left, text="Layers: click one to open it, then click a "
                  "field to see what it means and light up its bytes",
                  padding=(0, 4)).pack(anchor="w")
        # The full explanation of the clicked field, packed at the bottom
        # first so the tree above it gets the rest of the space.
        self.explanation = ttk.Label(left, padding=6, anchor="nw",
                                     justify="left", wraplength=640,
                                     relief="groove", background="#fff4c2")
        self.explanation.pack(side="bottom", fill="x", pady=(4, 0))

        self.layer_tree = ttk.Treeview(
            left, columns=("bytes", "value", "meaning"), selectmode="browse")
        for column, title, width in (("#0", "LAYER / FIELD", 150),
                                     ("bytes", "BYTES", 130),
                                     ("value", "VALUE", 150),
                                     ("meaning", "MEANING", 330)):
            self.layer_tree.heading(column, text=title, anchor="w")
            self.layer_tree.column(column, width=width, anchor="w",
                                   stretch=(column == "meaning"))
        self.layer_tree.bind("<<TreeviewSelect>>",
                             lambda _event: self.show_field())
        self.layer_tree.pack(fill="both", expand=True)

        # Right: every byte of the packet, as hex and as text.
        right = ttk.Frame(panes)
        ttk.Label(right, text="Raw bytes (hex on the left, text on the right)",
                  padding=(0, 4)).pack(anchor="w")
        self.hex_view = tk.Text(right, font=("Consolas", 10), wrap="none",
                                width=78, state="disabled")
        self.hex_view.tag_configure("layer", background="#ffe58a")
        self.hex_view.pack(fill="both", expand=True)

        panes.add(left, weight=3)
        panes.add(right, weight=2)
        return panes

    def build_stats(self, parent):
        frame = ttk.Frame(parent, padding=6)
        self.stats_summary = ttk.Label(frame, padding=(0, 0, 0, 6))
        self.stats_summary.grid(row=0, column=0, columnspan=2, sticky="w")

        # Left: a bar chart drawn on a Canvas, a blank area we draw shapes on.
        ttk.Label(frame, text="Packets per protocol").grid(
            row=1, column=0, sticky="w")
        self.chart = tk.Canvas(frame, background=CHART_SURFACE,
                               highlightthickness=0)
        self.chart.grid(row=2, column=0, sticky="nsew", padx=(0, 12))
        # <Configure> fires when the canvas is resized: draw it again to fit.
        self.chart.bind("<Configure>", lambda _event: self.draw_chart())

        # Right: the busiest addresses, as a table.
        ttk.Label(frame, text="Busiest addresses (sent or received)").grid(
            row=1, column=1, sticky="w")
        self.host_table = ttk.Treeview(
            frame, columns=("host", "packets", "share"), show="headings",
            selectmode="none")
        for name, title, width in (("host", "ADDRESS", 120),
                                   ("packets", "PACKETS", 65),
                                   ("share", "SHARE", 60)):
            self.host_table.heading(name, text=title, anchor="w")
            # minwidth stops the number columns being squeezed out of view.
            self.host_table.column(name, width=width, minwidth=width,
                                   anchor="w", stretch=(name == "host"))
        self.host_table.grid(row=2, column=1, sticky="nsew")

        # How spare space is shared out: the chart gets 3 parts, the table 2.
        frame.columnconfigure(0, weight=3)
        frame.columnconfigure(1, weight=2)
        frame.rowconfigure(2, weight=1)
        return frame

    def show_stats(self):
        """Refresh the Statistics tab from self.stats."""
        stats = self.stats
        filtered = "" if stats.packets == len(self.packets) else (
            " (only packets that pass the filters)")
        self.stats_summary.configure(
            text=f"{stats.packets} packets, {stats.bytes:,} bytes{filtered}")

        self.host_table.delete(*self.host_table.get_children())
        for host, count in stats.hosts.most_common(10):
            self.host_table.insert("", "end", values=(
                host, count, f"{100 * count / stats.packets:.1f}%"))
        self.draw_chart()

    def draw_chart(self):
        """Draw one horizontal bar per protocol, longest first.

        Bars are scaled to the biggest count, so the top bar always fills
        the space and none can run off the edge.
        """
        canvas = self.chart
        canvas.delete("all")
        stats = self.stats
        if not stats.packets:
            canvas.create_text(10, 10, anchor="nw", fill=CHART_MUTED,
                               text="No packets yet.")
            return

        rows = stats.protocols.most_common()
        if len(rows) > CHART_MOST_BARS:  # fold the small ones into "Other"
            others = sum(count for _, count in rows[CHART_MOST_BARS - 1:])
            rows = rows[:CHART_MOST_BARS - 1] + [("Other", others)]

        width = canvas.winfo_width()
        name_width, value_width = 70, 110  # room for the labels
        bar_room = max(width - name_width - value_width, 20)
        biggest = rows[0][1]
        for row, (name, count) in enumerate(rows):
            top = 8 + row * (CHART_BAR + CHART_GAP)
            middle = top + CHART_BAR / 2
            length = max(2, bar_room * count / biggest)
            canvas.create_text(name_width - 8, middle, anchor="e",
                               text=name, fill=CHART_TEXT)
            canvas.create_rectangle(name_width, top, name_width + length,
                                    top + CHART_BAR, fill=CHART_BAR_COLOUR,
                                    width=0)
            share = 100 * count / stats.packets
            canvas.create_text(name_width + length + 6, middle, anchor="w",
                               text=f"{count}  ({share:.1f}%)",
                               fill=CHART_MUTED)

    # ---- capture buttons -----------------------------------------------

    def start(self):
        if self.picker.current() < 0:
            messagebox.showinfo("Network Sniffer", "Choose an interface first.")
            return
        iface = self.interfaces[self.picker.current()]

        # prn is called for every packet, in the background thread.
        # It only decodes and queues: it must not touch the window.
        # The packet itself is kept too, for the details panel.
        self.ready = threading.Event()  # set once capture is running
        self.sniffer = AsyncSniffer(
            iface=iface, store=False, started_callback=self.ready.set,
            prn=lambda packet: self.queue.put((packet, decode(packet))))
        self.sniffer.start()

        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.picker.configure(state="disabled")
        self.update_status()

    def stop(self):
        if self.sniffer is not None:
            # Stopping before capture has really begun would fail.
            self.ready.wait(timeout=2)
            try:
                self.sniffer.stop()
            except Exception:  # it had already failed; check_queue reports it
                pass
            self.sniffer = None
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.picker.configure(state="readonly")
        self.update_status()

    def clear(self):
        self.queue = queue.Queue()  # drop packets still waiting too
        self.packets.clear()
        self.redraw()

    def close(self):
        self.stop()
        self.root.destroy()

    # ---- filters -------------------------------------------------------

    def apply_filters(self):
        port = self.port_text.get().strip()
        if port and not port.isdigit():
            messagebox.showwarning("Network Sniffer",
                                   "The port must be a number, like 443.")
            return
        # An empty box means "don't filter on this".
        self.filters = {
            "protocol": self.protocol_text.get().strip() or None,
            "host": self.host_text.get().strip() or None,
            "port": int(port) if port else None,
        }
        self.find = self.find_text.get().strip().lower()
        self.redraw()

    def reset_filters(self):
        for variable in (self.protocol_text, self.host_text, self.port_text,
                         self.find_text):
            variable.set("")
        self.apply_filters()

    def passes(self, info):
        return (matches(info, **self.filters)
                and self.find in info.info.lower())

    def redraw(self):
        """Empty the table and refill it with the packets that pass."""
        self.table.delete(*self.table.get_children())
        self.clear_details()
        self.stats = Stats()
        for number, (_packet, info) in enumerate(self.packets):
            self.show_if_it_passes(number, info)
        self.table.yview_moveto(1)
        self.update_status()
        self.show_stats()

    # ---- the loop that moves packets from the queue to the table --------

    def check_queue(self):
        added = False
        for _ in range(MOST_PER_CHECK):
            try:
                packet, info = self.queue.get_nowait()
            except queue.Empty:
                break
            self.packets.append((packet, info))
            number = len(self.packets) - 1
            added = self.show_if_it_passes(number, info) or added

        # Follow new packets, unless a row is selected for reading.
        if added and not self.table.selection():
            self.table.yview_moveto(1)
        self.update_status()
        self.ticks += 1
        if self.ticks % STATS_EVERY == 0:
            self.show_stats()

        # The capture thread stores its error instead of raising it.
        if self.sniffer is not None and self.sniffer.exception is not None:
            error = self.sniffer.exception
            self.stop()
            messagebox.showerror(
                "Could not capture",
                f"{error}\n\nOn Windows, check that Npcap is installed "
                "(https://npcap.com) and run VS Code as administrator.")

        self.root.after(CHECK_EVERY_MS, self.check_queue)  # check again soon

    def show_if_it_passes(self, number, info):
        """Add a table row if the packet passes the filters.

        The row's id is the packet's number in self.packets, so a clicked
        row leads straight back to its packet.
        """
        if not self.passes(info):
            return False
        self.stats.add(info)
        self.table.insert("", "end", iid=str(number), values=(
            datetime.fromtimestamp(info.time).strftime("%H:%M:%S"),
            endpoint(info.src, info.src_port),
            endpoint(info.dst, info.dst_port),
            info.protocol,
            info.length,
            info.info,
        ))
        return True

    def update_status(self):
        state = "Capturing" if self.sniffer is not None else "Stopped"
        total = len(self.packets)
        if self.sniffer is None and total == 0:
            self.status.configure(text="Choose an interface and press Start.")
        elif self.stats.packets == total:
            self.status.configure(text=f"{state}. {total} packets.")
        else:
            self.status.configure(
                text=f"{state}. Showing {self.stats.packets} of {total} packets.")

    # ---- the details panel ---------------------------------------------

    def clear_details(self):
        self.layer_tree.delete(*self.layer_tree.get_children())
        self.layers = {}
        self.fields = {}
        self.data = b""
        self.explanation.configure(text="")
        self.set_hex("")

    def set_hex(self, text):
        # A disabled Text can't be typed in, so unlock it to change it.
        self.hex_view.configure(state="normal")
        self.hex_view.delete("1.0", "end")
        self.hex_view.insert("1.0", text)
        self.hex_view.configure(state="disabled")

    def show_selected(self):
        selected = self.table.selection()
        if not selected:
            return
        packet, _info = self.packets[int(selected[0])]
        self.tabs.select(0)  # switch to the Packet details tab
        self.clear_details()

        try:
            layers = describe_layers(packet)
            self.data = bytes(packet)
        except Exception as error:  # a packet scapy can't rebuild
            self.set_hex(f"Could not show this packet: {error}")
            return

        for layer in layers:
            item = self.layer_tree.insert(
                "", "end", text=f"{layer.name}  ({layer.length} bytes)",
                values=("", "", LAYER_HINTS.get(layer.name, "")))
            self.layers[item] = layer
            for field in layer.fields:
                child = self.layer_tree.insert(item, "end", text=field.name,
                    values=(self.field_bytes(field), field.text,
                            explain(layer.name, field)))
                self.fields[child] = (layer, field)

        self.set_hex(format_payload(self.data, len(self.data)))
        self.explanation.configure(
            text="Click a layer above to open it, then click one of its "
                 "fields to see what it means.")

    def field_bytes(self, field):
        """The field's bytes in hex, e.g. "01 bb", noting part-byte fields."""
        if field.start_bit is None or field.start_bit == field.end_bit:
            return ""
        first = field.start_bit // 8
        last = -(-field.end_bit // 8)     # rounds up: bits 3-8 need byte 1
        text = " ".join(f"{b:02x}" for b in self.data[first:last][:12])
        if last - first > 12:
            text += " ..."
        size = field.end_bit - field.start_bit
        if size % 8 or field.start_bit % 8:  # not whole bytes
            text += f"  ({size} bits of it)"
        return text

    def show_field(self):
        """Explain the clicked field and light up its bytes.

        Clicking a layer instead lights up the layer's whole header.
        """
        selected = self.layer_tree.selection()
        if not selected:
            return
        item = selected[0]
        if item in self.layers:
            layer = self.layers[item]
            self.layer_tree.item(item, open=True)  # show its fields
            self.highlight(layer.start, layer.start + layer.length)
            self.explanation.configure(
                text=f"{layer.name}: {LAYER_HINTS.get(layer.name, '')}\n"
                     f"Bytes {layer.start} to {layer.start + layer.length - 1}"
                     f" of the packet ({layer.length} bytes).\n\n"
                     "Now click one of its fields, listed under it, to see "
                     "what that field means.")
            return

        layer, field = self.fields[item]
        if field.start_bit is None or field.start_bit == field.end_bit:
            self.highlight(0, 0)
            where = "It takes no bytes in this packet."
        else:
            first = field.start_bit // 8
            last = -(-field.end_bit // 8)
            self.highlight(first, last)
            where = (f"Bytes {first} to {last - 1} of the packet: "
                     f"{self.field_bytes(field)}")
        self.explanation.configure(
            text=f"{layer.name} \u2192 {field.name} = {field.text}\n{where}\n\n"
                 f"{explain(layer.name, field) or 'No explanation written yet.'}")

    def highlight(self, start, end):
        """Light up bytes start to end-1 in the hex view."""
        self.hex_view.tag_remove("layer", "1.0", "end")
        # Each line of the hex view holds 16 bytes. Work out which lines
        # the bytes cover, and their columns on each line.
        position = start
        while position < end:
            line = position // 16 + 1              # Text lines count from 1
            first = position % 16
            last = min(end - (line - 1) * 16, 16)  # one past the last byte
            self.hex_view.tag_add(
                "layer", f"{line}.{HEX_COLUMN + 3 * first}",
                f"{line}.{HEX_COLUMN + 3 * last - 1}")
            self.hex_view.tag_add(
                "layer", f"{line}.{TEXT_COLUMN + first}",
                f"{line}.{TEXT_COLUMN + last}")
            position = line * 16                   # start of the next line
        if end > start:
            self.hex_view.see(f"{start // 16 + 1}.0")


def open_window():
    root = tk.Tk()
    SnifferWindow(root)
    root.mainloop()  # hands control to Tkinter until the window closes
