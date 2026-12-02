# Local Network Watcher

**Follow a connection.**

![Follow a connection: six stops from an app on this Mac to a remote server](docs/images/follow-a-connection.svg)

*Illustrative view of Flight Map with synthetic data.*

Your Mac has many open connections right now. Choose one and see how far it goes.

Local Network Watcher shows which app opened the connection, which socket it uses, and which route macOS selected. It is one Rust binary for macOS. It serves its page on `127.0.0.1` only.

[Website](https://tanya-ok.github.io/local-network-watcher/) · [Security policy](SECURITY.md)

## Getting Started

You need macOS and Rust 1.85 or newer.

To follow your first connection, follow these steps:

1. Run:

   ```sh
   cargo run --release
   ```

2. Open <http://127.0.0.1:4317>.
3. Go to **Flight Map**.
4. Choose an **Active connection**.
5. Read the path from left to right. Click any stop to see its evidence.

Set `PORT` to use another local port.

## The Path

| Stop | Airport name | What you see |
| --- | --- | --- |
| App | Departure gate | The process that opened the connection |
| Socket | Boarding point | The process ID and socket endpoints |
| TCP/IP | Runway control | The transport protocol |
| Interface | Terminal link | The network interface macOS selected |
| Gateway | Control tower | The next hop, usually your router |
| Server | Arrival gate | The remote address and port |

Each stop shows where its data comes from:

* **Observed**: macOS reported it on this Mac.
* **Route lookup**: macOS selected this route. It is not a packet trace.
* **Not in snapshot**: the data was not available.

> The path has an end. Your Mac knows the next hop, but not the routers after it. We do not draw what we can not see.

The animated plane helps you read the path. It is not a moving packet.

## How Deep Do You Want to Go?

| If you want to | Open |
| --- | --- |
| See all apps and their destinations | **Map** |
| See traffic for each process | **Processes** |
| Check the code signature and parent of a process | **Security** |
| See what launchd starts | **Persistence** |
| See destinations on a world map | **Star Atlas** |
| Look at decoded packet fields | **Capture** |
| Send selected programs through a local proxy | **Egress** |

Capture uses TShark from an installed Wireshark app. It is **off by default** and starts only after you confirm it. It does not decrypt TLS and does not request packet payload. See the [Capture documentation](docs/capture.md).

Egress is also **off by default**. It covers only the programs configured to use it. See the [Egress documentation](docs/egress.md).

Star Atlas needs a local database file to place destinations on the map. See [how to add it](docs/reference.md#star-atlas-and-offline-geoip).

## When Something Looks Unusual

The server learns what is normal on your Mac for 24 hours. After that it marks new apps, new destinations, unusual ports, night activity and traffic bursts.

You can do the following with a marker:

1. Inspect the process behind it.
2. Open an investigation case and add notes.
3. Ask a local AI model to review the pending markers. We use Ollama on this Mac and do not call a cloud model.
4. Choose **Looks normal** to silence the marker.

> A marker is a reason to look. It is not proof of malicious behavior.

You can also stop, pause, resume or restart some of your own processes. Each action needs a confirmation and is written to a local log. See [the rules for process control](docs/reference.md#what-it-observes).

> Stopping a process may close unsaved work.

## Features and Limitations That You Should Know About

1. Snapshots refresh every 3 seconds. The background sampler runs every 15 seconds, so brief connections can be missed.
2. macOS may hide details of protected processes. Normal monitoring does not request administrator access.
3. Process totals include every connection of the process. They are not per-socket measurements.
4. Process names in a packet capture are matched by local port. It is a best-effort match.
5. The app does not enforce firewall rules. Stopping a process does not block its network access.

## What Leaves Your Mac

The app does not upload your connection history, cases or packet captures. These features can send something outside:

| Feature | What is sent | How to avoid it |
| --- | --- | --- |
| Reverse DNS | An address, to the resolver configured on this Mac | Turn it off in **Settings** > **Address names** |
| Owner lookup | An address, to a public registry with `whois` | Do not select an external address for owner details |
| Egress | Traffic of the programs that use the proxy | Keep it turned off |

Local data is stored in `~/Library/Application Support/LocalWatch/`. You can delete the learned history in **Settings**.

> Deleting the history does not delete investigation cases. Review an exported case before you share it: it can contain addresses, process paths and notes.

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
