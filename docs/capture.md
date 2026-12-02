# Capture

[Back to the README](../README.md)

The application can optionally capture decoded packet fields using TShark from an installed Wireshark app at `/Applications/Wireshark.app/Contents/MacOS/tshark`. The binary is a local dependency, not bundled with this repository. Capture is **off by default** and can be started from the **Capture** tab in the UI. A confirmation dialog explains that:

* TShark decodes selected frame, Ethernet, IP, TCP/UDP, DNS and TLS fields; packet payload and raw hex bytes are not requested,
* data stays **in the local app's memory** and is cleared by Clear, a new capture, or closing the page,
* capture data is not uploaded or written to a capture file by this app.

Capture runs for a configurable duration (5, 10 or 30 seconds; default 10) and stops after at most 3000 packets. Only one capture may run at a time. An optional Wireshark display filter (`-Y`, for example `dns` or `tcp.port == 443`) limits which decoded packets TShark returns to the UI; the short live capture can still observe packets that do not match the filter. The separate search box is plain text over displayed fields, not a display filter. Process names in the packet table are best-effort matches by local port against the current connection snapshot, not kernel-level packet attribution. Permission to capture depends on this Mac's Wireshark/dumpcap setup; invalid filters and TShark errors are shown in the tab.
