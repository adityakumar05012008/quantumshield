# Running a QuantumShield coordination node

| | |
|---|---|
| Document | Operator guide for `qs-node` |
| Date | 2026-12-18 |
| Applies to | Version 0.1 (development). Protocol: QS-DOC-05 §9 and §11 (node protocol version 2) |

**You do not need a node** for devices on different networks to find each other: since 2026-12-22 they do so through public relay servers, with nothing to set up ([user guide](user-guide.md) §6.1). A node of your own is for doing without those servers, or for a faster relay.

A coordination node lets paired QuantumShield devices on different networks find each other. It passes sealed messages between them and tells each device the address it sees it at. Files never go through it, and it holds no device keys: it cannot read the messages, change them, or pass as one of the devices.

It does see the addresses of the devices that use it, when they are online, and how often they exchange messages. Run it, or let it be run, only by someone the users trust with that.

When two devices cannot reach each other directly, the node can also **relay** their connection: it copies their encrypted QUIC packets, which it cannot read (QS-DOC-05 §11.3). It then also sees how much they send and when. Anyone who knows the node's address can use its relay, within limits; run it with `--no-relay` if you share the address beyond your own devices (ADR-0005, R4, not yet decided by the owner).

> **Status.** Tested on one computer over loopback, including against a dishonest node and devices behind simulated NATs. It has not yet been run on a public server or between real networks. Networks that block UDP block the node (QS-DOC-05 §10). Not audited. Devices of this version need a node of this version; the node still serves older devices (without the relay).

## 1. What you need

* A computer that stays on and that devices can reach from the internet on **UDP ports 47810 and 47811** (47811 is the probe port that tells devices how their NAT behaves):
  - a small rented server with a public IP address; or
  - a computer at home, with the router forwarding UDP 47810 and 47811 to it. Your home connection needs a public IPv4 address (not carrier-grade NAT) or IPv6.
* Optionally a DNS name for it. An IP address works too, but if it changes, every device has to enter the new node address.
* About 300 MB of memory to unlock the key (64 MB with `--low-memory`), and very little afterwards.

## 2. Build

```bash
cargo build --release -p qs-node
```

The program is `target/release/qs-node`.

## 3. Create the node's key

The node's TLS certificate and key are kept in one file, encrypted under a passphrase you choose (Argon2id, then AES-256-GCM). The certificate's fingerprint is part of the node address, so keep this file: a new key means a new address for every device.

```bash
QS_NODE_PASSPHRASE='…' qs-node init --key /var/lib/qs-node/node.key
```

* The passphrase must be hard to guess (the same rule as the apps). Instead of the environment variable you can pass `--passphrase-stdin` and give it on the first line of standard input.
* The file is created readable by its owner only, and `init` never overwrites an existing file.
* On a server with little memory, add `--low-memory` (Argon2id with 64 MiB instead of 256 MiB).

## 4. Get the node address

```bash
QS_NODE_PASSPHRASE='…' qs-node show --key /var/lib/qs-node/node.key --host node.example.org
```

`--host` is the DNS name or public IP address devices reach the node at; add `--port N` if it is not 47810. It prints:

```text
node address: qsnode://node.example.org:47810/<96 letters and digits>
```

Give this address to the people who will use the node. On each of their devices: **This device → Devices on other networks → Use a coordination node of your own → Join**, or `qs node '<address>'` with the CLI. The address is not secret, but it is how devices know they reached the right node: send it in a way that cannot be changed on the way.

## 5. Run it

```bash
QS_NODE_PASSPHRASE='…' qs-node run --key /var/lib/qs-node/node.key --host node.example.org
```

* It listens on `[::]:47810` (IPv6 and IPv4); `--listen ADDR` changes that. The probe port is the next port up (47811); `--probe-port N` changes it, and `--probe-port 0` turns it off (devices then cannot check their NAT).
* The relay is on; `--no-relay` turns it off.
* Open UDP 47810 and 47811 in the firewall, and forward them on the router if the node is at home.
* It prints a line of counts every 10 minutes (connections, mailboxes, messages passed or dropped, probes, relay slots, channels and bytes). It logs no addresses, mailboxes, slots or messages.
* Ctrl-C or SIGTERM stops it. Devices reconnect by themselves when it is back.

### As a service (Linux, systemd)

An example; adjust the paths and user. The passphrase sits in a file only the service can read. That protects the key file if it is copied alone, not against someone who controls the server.

```ini
# /etc/systemd/system/qs-node.service
[Unit]
Description=QuantumShield coordination node
After=network-online.target
Wants=network-online.target

[Service]
User=qs-node
EnvironmentFile=/etc/qs-node/passphrase.env
ExecStart=/usr/local/bin/qs-node run --key /var/lib/qs-node/node.key --host node.example.org
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadOnlyPaths=/var/lib/qs-node

[Install]
WantedBy=multi-user.target
```

`/etc/qs-node/passphrase.env` holds one line, `QS_NODE_PASSPHRASE=…`, owned by root with mode 600.

## 6. Limits

The node limits connections per address, mailboxes, waiting messages and message rates (defaults in QS-DOC-05 §9.7), and relay slots, channels and relayed bytes per connection and in all (32 MiB/s in all by default, QS-DOC-05 §11.4), so one device or address cannot use it up. They cannot be changed from the command line yet. A flood from many addresses can still stop the node; devices on the same network keep working without it.

## 7. If something goes wrong

* **Devices say "Cannot reach the node".** Check that the node runs, that UDP 47810 is open and forwarded, and that the address they entered matches `qs-node show`. A node with a different key is refused on purpose.
* **Devices show as online but do not connect.** A network between them blocks direct connections. With the relay on, they connect through it (the device list says "Through the node's relay"). Without it, or in strict mode on a device, they wait; the device list says why. Networks that block UDP block the node too (QS-DOC-05 §10).
* **The key file or passphrase is lost.** Create a new key (`init` with another file name) and give everyone the new address.
* **The key file and passphrase leaked.** Someone could run a node with your address. It could do what any dishonest node can (QS-DOC-05 §9.6): see addresses and timing, and drop messages, but not read or forge them or connect a device to the wrong device. Create a new key and give everyone the new address.
