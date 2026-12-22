// Development only: the real UI with a fake backend, for checking layouts in a browser
// (`npm run dev`, then open /mock.html). Not part of the production build, whose only entry is
// index.html.
import { mockIPC, mockWindows } from "@tauri-apps/api/mocks";
import { emit } from "@tauri-apps/api/event";
import type { InternetInfo, LogEntry, NodeInfo, PeerInfo, Settings, TransferInfo } from "../api";

const now = Date.now();
const fp = "26958 36017 98958 58904 95092 85074 89111 15361";
let unlocked = false;
const exists = !location.search.includes("fresh");
// `?android` and `?ios` show the phone versions of the interface; `?android&silent` with
// notifications off.
const platform = location.search.includes("android") ? "android" : location.search.includes("ios") ? "ios" : "macos";
// A stand-in pattern with the three corner squares of a real code; it decodes to nothing.
const qrSize = 33;
const qr = Array.from({ length: qrSize * qrSize }, (_, i) => {
  const x = i % qrSize;
  const y = Math.floor(i / qrSize);
  const finder = (fx: number, fy: number) => {
    const dx = x - fx;
    const dy = y - fy;
    if (dx < 0 || dy < 0 || dx > 6 || dy > 6) return null;
    const ring = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
    return ring === 2 ? 0 : 1;
  };
  const f = finder(0, 0) ?? finder(qrSize - 7, 0) ?? finder(0, qrSize - 7);
  if (f !== null) return f;
  return (x * 7 + y * 13 + ((x * y) % 5)) % 3 === 0 ? 1 : 0;
});
const me = {
  device_id: "6b35728084798a182f8da047ba700c0063966ba387ae259f92a3268e8dd7ed88",
  name: "Studio iMac",
  fingerprint: fp,
  profile: "Standard (X25519 + ML-KEM-768, ML-DSA)",
  signature: "ML-DSA-65",
  listen: "[::]:47801",
  addresses: ["[fd5a:93c1:27e4:1:9c4e:2a17:61f3:b08d]:47801", "192.168.1.24:47801", "[fe80::1c2d:3e4f:5a6b:7c8d]:47801"],
  discovery: true,
};
const peers: PeerInfo[] = [
  {
    device_id: "d6feb6b5a792228b538857c8a38e6d20edae1ceb0ee5bb77509242f9b49d4c3e",
    name: "Travel laptop",
    own_name: "MacBook Air",
    label: "Travel laptop",
    platform: "macOS",
    fingerprint: "90544 06742 17707 26170 35725 13633 58010 62135",
    suite: "Standard (X25519 + ML-KEM-768, ML-DSA)",
    paired_at: now / 1000 - 86400 * 3,
    auto_accept: true,
    online: true,
    connected: true,
    address: "[fe80::8a1:4cff:fe3b:92d7%4]:47801",
    path: "direct_ipv6",
    rtt_ms: 3.2,
    blocked: null,
  },
  {
    device_id: "a1c4e9f0b7d2235e4a6f8c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f",
    name: "Office PC",
    own_name: "Office PC",
    label: null,
    platform: "Windows",
    fingerprint: "11873 50921 66402 98123 40567 23098 77654 30912",
    suite: "Standard (X25519 + ML-KEM-768, ML-DSA)",
    paired_at: now / 1000 - 86400 * 40,
    auto_accept: false,
    online: false,
    connected: false,
    address: null,
    path: null,
    rtt_ms: null,
    blocked: null,
  },
];
const base = {
  note: "",
  dest: null,
  received: [],
  runnable: [] as string[],
  runnable_count: 0,
  expires_at: now + 3600_000,
  updated_ms: now,
};
const transfers: TransferInfo[] = [
  {
    ...base,
    id: "aa11",
    peer: peers[0]!.device_id,
    peer_name: "Travel laptop",
    direction: "receive",
    state: { kind: "awaiting_decision" },
    names: ["Holiday 2026", "Holiday 2026/IMG_0001.HEIC", "Holiday 2026/IMG_0002.HEIC", "itinerary.pdf"],
    files: 3,
    total_bytes: 48_200_000,
    done_bytes: 0,
    note: "Photos from the trip",
    created_ms: now - 20_000,
  },
  {
    ...base,
    id: "ab12",
    peer: peers[1]!.device_id,
    peer_name: "Office PC",
    direction: "receive",
    state: { kind: "awaiting_decision" },
    names: ["Tools", "Tools/Setup.app", "Tools/Setup.app/Contents/Info.plist", "Tools/install.command", "Tools/readme.txt"],
    files: 3,
    total_bytes: 12_600_000,
    done_bytes: 0,
    runnable: ["Tools/Setup.app", "Tools/install.command"],
    runnable_count: 2,
    created_ms: now - 10_000,
  },
  {
    ...base,
    id: "bb22",
    peer: peers[0]!.device_id,
    peer_name: "Travel laptop",
    direction: "send",
    state: { kind: "running" },
    names: ["project-archive.zip"],
    files: 1,
    total_bytes: 1_250_000_000,
    done_bytes: 512_000_000,
    created_ms: now - 90_000,
  },
  {
    ...base,
    id: "cc33",
    peer: peers[0]!.device_id,
    peer_name: "Travel laptop",
    direction: "receive",
    state: { kind: "completed" },
    names: ["contract-signed.pdf"],
    files: 1,
    total_bytes: 2_400_000,
    done_bytes: 2_400_000,
    dest: "/Users/me/Downloads/QuantumShield",
    received: [{ path: "/Users/me/Downloads/QuantumShield/contract-signed.pdf", sha384: "7a86b011b2bf0843aa" + "0".repeat(78) }],
    created_ms: now - 600_000,
  },
  {
    ...base,
    id: "dd44",
    peer: peers[1]!.device_id,
    peer_name: "Office PC",
    direction: "send",
    state: { kind: "failed", reason: "declined by the recipient" },
    names: ["notes.txt"],
    files: 1,
    total_bytes: 4_100,
    done_bytes: 0,
    created_ms: now - 2 * 86_400_000,
    updated_ms: now - 2 * 86_400_000 + 60_000,
  },
];
const log: LogEntry[] = [
  { time_ms: now - 3_600_000, level: "info", alert: false, message: "Started. Listening on UDP 0.0.0.0:47801 (QUIC, TLS 1.3 with X25519MLKEM768)." },
  { time_ms: now - 600_000, level: "info", alert: false, message: 'Secure session c0e52812 with "Travel laptop" (Standard (X25519 + ML-KEM-768, ML-DSA)).' },
  { time_ms: now - 300_000, level: "security", alert: true, message: "Refused a connection from 192.168.1.77:52110: it is not from a paired device." },
  { time_ms: now - 200_000, level: "warning", alert: false, message: 'Could not reach "Office PC" at 192.168.1.40:47801: no answer' },
];

const settings: Settings = { auto_lock_minutes: 30, wait_for_sends: false, background: false };
let node: { address: string | null; enabled: boolean } = { address: null, enabled: false };
let relayAllowed = true;
let internetOn = true;
/** Set with qsMock.internet(state). */
let internetState: InternetInfo["state"] = "ready";
let closeScanner = () => {};
const nodeInfo = (): NodeInfo => {
  const up = !!node.address && node.enabled;
  const state = internetOn && relayAllowed ? internetState : "off";
  return {
    ...node,
    internet: {
      available: true,
      enabled: internetOn,
      state,
      relays: ["use1-1", "usw1-1", "euc1-1", "aps1-1"].map((r) => `${r}.relay.n0.iroh.link`),
      problem:
        state === "unreachable"
          ? "No relay server answers. Check that this device is connected to the internet. Some company and school networks block it."
          : null,
    },
    state: up ? "connected" : "off",
    observed: up ? "203.0.113.24:47801" : null,
    problem: null,
    nat: up ? "dependent" : "unknown",
    relay: up && relayAllowed,
    relay_allowed: relayAllowed,
    check: null,
  };
};

mockWindows("main");
mockIPC(
  (cmd, args) => {
    const a = (args ?? {}) as Record<string, unknown>;
    switch (cmd) {
      case "status":
        return {
          exists,
          unlocked,
          platform,
          download_dir: ({
            android: "/storage/emulated/0/Download/QuantumShield",
            ios: "/var/mobile/Containers/Data/Application/0C5E2B9A-7F1D-4E36-9A43-2D8C1B7E6F50/Documents",
          } as Record<string, string>)[platform] ?? "/Users/me/Downloads/QuantumShield",
        };
      case "passphrase_ok":
        return String(a.passphrase ?? "").length >= 16;
      case "create":
      case "unlock":
        if (cmd === "unlock" && a.passphrase !== "test") throw "Wrong passphrase (or the key files were modified).";
        unlocked = true;
        return me;
      case "lock":
        unlocked = false;
        return null;
      case "settings":
        return { ...settings };
      case "set_auto_lock":
        if (!unlocked) throw "QuantumShield is locked.";
        settings.auto_lock_minutes = Number(a.minutes);
        return null;
      case "set_wait_for_sends":
        if (!unlocked) throw "QuantumShield is locked.";
        settings.wait_for_sends = !!a.on;
        return null;
      case "reach":
        return { notifications: !location.search.includes("silent"), unrestricted: false };
      case "set_background":
        if (!unlocked) throw "QuantumShield is locked.";
        settings.background = !!a.on;
        return null;
      case "leave":
      case "note_activity":
        return null;
      case "missed":
        return { pairings: [], show_transfers: false };
      case "me":
        return me;
      // Copies, as real IPC returns fresh data each time.
      case "peers":
        return peers.map((p) => ({ ...p }));
      case "transfers":
        return transfers.map((t) => ({ ...t }));
      case "clear_history": {
        const keep = transfers.filter((t) => t.state.kind !== "completed" && t.state.kind !== "failed");
        transfers.splice(0, transfers.length, ...keep);
        return null;
      }
      case "log":
        return log;
      case "security_log":
        return { available: true, recorded: 41, kept: 41, problem: null, earlier_problem: null };
      case "invite":
        return {
          text: "QS1INV:AQEgaW52aXRlLWV4YW1wbGUtbm90LXJlYWwtZGF0YQ" + "x".repeat(120),
          expires_at: Math.floor(now / 1000) + 600,
          qr_size: qrSize,
          qr,
        };
      case "join":
      case "pair_with_address":
        return 7;
      case "open_manual_pairing":
        return { addresses: ["192.168.1.20"], expires_at: Math.floor(now / 1000) + 600 };
      case "decide_pairing":
      case "cancel_invite":
      case "cancel_manual_pairing":
      case "accept":
      case "decline":
      case "cancel":
      case "connect":
      case "set_peer_address":
      case "revoke":
        return null;
      case "send":
        return ["ee55"];
      case "pick_files":
        return ["/data/user/0/app.quantumshield.desktop/files/outgoing/1f0e/IMG_2041.jpg"];
      case "rename_peer": {
        const a = args as { peer: string; name: string };
        const p = peers.find((x) => x.device_id === a.peer);
        if (p) {
          p.label = a.name.trim() || null;
          p.name = p.label ?? p.own_name;
        }
        setTimeout(() => void emit("qs://event", { type: "peers_changed" }), 0);
        return null;
      }
      case "set_auto_accept": {
        const p = peers.find((x) => x.device_id === a.peer);
        if (p) p.auto_accept = !!a.on;
        setTimeout(() => void emit("qs://event", { type: "peers_changed" }), 0);
        return null;
      }
      case "node_info":
        return nodeInfo();
      case "set_node": {
        const text = typeof a.address === "string" ? a.address.trim() : "";
        if (text && !/^qsnode:\/\/[^/]+:\d+\/[0-9a-f]{96}$/i.test(text))
          throw "This is not a node address. One looks like qsnode://name:47810/ followed by 96 letters and digits; ask whoever runs the node for it.";
        node = { address: text || null, enabled: !!text };
        setTimeout(() => void emit("qs://event", { type: "node_changed", ...nodeInfo() }), 0);
        return nodeInfo();
      }
      case "set_node_enabled":
        if (!node.address) throw "No coordination node is set.";
        node = { ...node, enabled: !!a.enabled };
        setTimeout(() => void emit("qs://event", { type: "node_changed", ...nodeInfo() }), 0);
        return nodeInfo();
      case "set_relay_allowed":
        relayAllowed = !!a.allowed;
        setTimeout(() => void emit("qs://event", { type: "node_changed", ...nodeInfo() }), 0);
        return nodeInfo();
      case "set_internet":
        internetOn = !!a.on;
        setTimeout(() => void emit("qs://event", { type: "node_changed", ...nodeInfo() }), 0);
        return nodeInfo();
      case "plugin:barcode-scanner|check_permissions":
      case "plugin:barcode-scanner|request_permissions":
        return { camera: "granted" };
      case "plugin:barcode-scanner|scan":
        return new Promise((_, reject) => (closeScanner = () => reject({ message: "cancelled" })));
      case "plugin:barcode-scanner|cancel":
        closeScanner();
        return null;
      case "plugin:dialog|open":
        return ["/Users/me/Documents/report.pdf"];
      default:
        return null;
    }
  },
  { shouldMockEvents: true },
);

// For driving the preview from the console: qsMock.pairing(), qsMock.connect(1),
// qsMock.complete(), qsMock.emit({...}).
(window as unknown as { qsMock: object }).qsMock = {
  emit: (payload: unknown) => emit("qs://event", payload),
  /** Finding devices over the internet is now "ready", "idle", "connecting" or "unreachable". */
  internet: (state: InternetInfo["state"]) => {
    internetState = state;
    return emit("qs://event", { type: "node_changed", ...nodeInfo() });
  },
  /** Device `i` connects on `path` (or, with `null`, disconnects). */
  connect: (i = 1, path: PeerInfo["path"] = "direct_ipv4") => {
    const p = peers[i];
    if (p) {
      p.connected = !!path;
      p.online = p.online || p.connected;
      p.path = path;
      p.rtt_ms = path ? 24.6 : null;
      p.address = path ? (path.startsWith("direct") ? "192.168.1.31:47801" : null) : p.address;
    }
    return emit("qs://event", { type: "peers_changed" });
  },
  /** The first running transfer completes. */
  complete: () => {
    const t = transfers.find((x) => x.state.kind === "running");
    if (!t) return;
    t.state = { kind: "completed" };
    t.done_bytes = t.total_bytes;
    t.updated_ms = Date.now();
    return emit("qs://event", { type: "transfer", ...t });
  },
  pairing: (manual = false) =>
    emit("qs://event", {
      type: "pairing_confirm",
      pairing_id: 7,
      peer_name: "New tablet",
      platform: "Linux",
      fingerprint: "55021 77310 90455 12087 66124 30985 41107 88263",
      device_id: "f".repeat(64),
      problem: null,
      manual,
    }),
};

await import("../main");
