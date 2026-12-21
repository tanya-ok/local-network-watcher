# Local Network Watcher

**Follow a connection.**

![Follow a connection: six stops from an app on this Mac to a remote endpoint](docs/images/follow-a-connection.svg)

*Illustrative view of Connection Lab's Flight Path with synthetic data.*

I built Local Network Watcher because I wanted to follow one connection from the app that opened it to the point where my Mac's view ends. It starts with a question: where does this connection go, and what can my Mac actually show me?

Choose an open connection and follow its process, socket and route. The app marks what macOS observed and where the evidence stops. It is one Rust binary for macOS and serves its page on `127.0.0.1` only.

[Website](https://tanya-ok.github.io/local-network-watcher/) · [Security policy](SECURITY.md)

## Getting Started

You need macOS and Rust 1.85 or newer.

Start here:

1. Run:

   ```sh
   cargo run --release
   ```

2. Open <http://127.0.0.1:4317>.
3. Go to **Connection Lab** (unified Flight Path + 7-layer byte walkthrough).
4. Choose a **Connection**.
5. Read the flight path from left to right and click any stop or layer tab to inspect syscalls, DNS, TCP/UDP, TLS 1.3, header bytes, and NAT.

Set `PORT` to use another local port.

## The Path

| Network step | Airport analogy | What you see |
| --- | --- | --- |
| Process (app) | Departure gate | The process name and PID |
| Socket | Boarding point | The local and remote addresses and ports |
| TCP/IP stack | Runway control | How protocols such as TCP or UDP carry data over IP |
| Interface | Terminal link | The network interface macOS selected |
| Gateway | Control tower | The next hop, usually your router |
| Remote endpoint (server) | Arrival gate | The remote address and port |

Each stop shows where its data comes from:

* **Observed**: macOS reported it on this Mac.
* **Route lookup**: macOS selected this route. It is not a packet trace.
* **Not in snapshot**: the data was not available.

This is a guide to the connection's parts, not a packet-by-packet route trace. macOS can show the next hop, usually your router, but not every router between here and the remote endpoint. We do not draw the routers we cannot see.

The animated plane helps you read the path. It is not a moving packet.

## How Deep Do You Want to Go?

| If you want to | Open |
| --- | --- |
| See live sockets and session open/close events | **Activity** |
| Follow a socket's flight path and walk through all 7 network layers | **Connection Lab** |
| See all apps, destinations, and the collapsible investigation console | **Map** |
| See traffic for each process | **Processes** |
| Check the code signature and parent of a process | **Security** |
| See what launchd starts | **Persistence** |
| See destinations on a world map | **Star Atlas** |
| Look at decoded packet fields | **Capture** |
| Use the local proxy with programs configured to send traffic through it | **Egress** |

Capture uses TShark from an installed Wireshark app. It is **off by default** and starts only after you confirm it. It does not decrypt TLS and does not request packet payload. See the [Capture documentation](docs/capture.md).

Egress is also **off by default**. It covers only the programs configured to use it. See the [Egress documentation](docs/egress.md).

Star Atlas needs a local database file to place destinations on the map. See [how to add it](docs/reference.md#star-atlas-and-offline-geoip).

## When Something Looks Unusual

By default, the server learns what is usual on your Mac for 24 hours. After that it can mark new apps, new destinations, unusual ports, night activity and traffic bursts.

You can do the following with a marker:

1. Inspect the process behind it.
2. Open an investigation case and add notes.
3. If you choose AI review, the app sends marker metadata to Ollama running on this Mac. The default model, `gemma4:26b`, runs locally.
4. Choose **Looks normal** to silence the marker.

> A marker is a reason to look. It is not proof of malicious behavior.

You can also stop, pause, resume or restart some of your own processes. Each action needs a confirmation and is written to a local log. See [the rules for process control](docs/reference.md#what-it-observes).

> Stopping a process may close unsaved work.

## What the App Can and Cannot See

1. Snapshots refresh every 3 seconds while the page is visible (pausing automatically in background tabs, with a 1.5-second snapshot cache on the local server). The background sampler runs every 15 seconds, so brief connections can be missed.
2. macOS may hide details of protected processes. Normal monitoring does not request administrator access.
3. Process totals include every connection of the process. They are not per-socket measurements.
4. Process names in a packet capture are matched by local port. It is a best-effort match.
5. The app does not enforce firewall rules. Stopping a process does not block its network access.

## What Leaves Your Mac

The app does not upload your connection history, cases or packet captures. These features make network requests or send traffic outside this Mac:

| Feature | What is sent | How to avoid it |
| --- | --- | --- |
| Reverse DNS | An address, to the resolver configured on this Mac | Turn it off in **Settings** > **Address names** |
| Owner lookup | An address, to a public registry with `whois` | Do not select an external address for owner details |
| Egress | Traffic of the programs that use the proxy | Keep it turned off |

Local data is stored in `~/Library/Application Support/LocalWatch/` by default. You can delete learned history in **Settings**.

Deleting learned history does not delete investigation cases. There is no in-app delete control for cases yet. To remove them, follow these steps:

1. Stop the server. Closing the window is not enough. If you started it with `cargo run`, press Ctrl+C. If you use the Dock app, run:

   ```sh
   pkill -f "Local Network Watcher.app/Contents/Resources/local-network-watcher"
   ```

2. Move `investigations.json` from `~/Library/Application Support/LocalWatch/` to the Trash. If you set `LOCAL_WATCH_DATA`, use that folder instead.
3. Start the app again.

Review an exported case before sharing it: it can contain addresses, process paths and notes.

## Install as a Dock App

```sh
./scripts/macos/install-app.sh --dock
```

The script builds the binary, installs `~/Applications/Local Network Watcher.app` and adds it to the Dock. Run it again after you pull changes.

The app opens the page in a Brave app window, or in the default browser. The server keeps running after you close the window. The log is `~/Library/Logs/LocalNetworkWatcher.log`.

## Documentation

* [Reference](docs/reference.md): observations, map, markers, cases, trust card, Persistence and Star Atlas
* [Capture](docs/capture.md): packet fields, filters and limits
* [Egress](docs/egress.md): proxy profiles and the system daemon
* [Architecture diagram](docs/diagrams/architecture.drawio)
* [Socket to server diagram](docs/diagrams/socket-to-server.drawio)

## License

MIT License. Keep the copyright and license notices in copies or substantial portions. Created by Tanya Babitskaya.

IP geolocation by [DB-IP.com](https://db-ip.com), licensed under CC BY 4.0.
