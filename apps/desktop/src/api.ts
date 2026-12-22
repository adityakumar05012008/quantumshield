// Typed access to the QuantumShield service in the Rust side of the app (src-tauri/src/lib.rs).
// Types mirror qs_core's serialized structs.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export interface Status {
  exists: boolean;
  unlocked: boolean;
  download_dir: string;
  /** "macos", "windows", "linux", "android" or "ios". */
  platform: string;
}

export interface MeInfo {
  device_id: string;
  name: string;
  fingerprint: string;
  profile: string;
  signature: string;
  listen: string;
  addresses: string[];
  discovery: boolean;
}

export interface PeerInfo {
  device_id: string;
  /** The label if set, otherwise the device's own name. */
  name: string;
  own_name: string;
  label: string | null;
  platform: string;
  fingerprint: string;
  suite: string;
  paired_at: number;
  /** What it sends is saved without asking (apps and scripts are still asked about). */
  auto_accept: boolean;
  online: boolean;
  connected: boolean;
  /** Where the session runs while one is up, otherwise the newest address known. */
  address: string | null;
  /** How the session reaches the device, while one is up. */
  path: "direct_ipv6" | "direct_ipv4" | "relayed" | "public_relay" | null;
  /** The session's round-trip time in milliseconds, while one is up. */
  rtt_ms: number | null;
  /** Why no session can start while the device is online, if the policy or the node is the reason. */
  blocked: string | null;
}

/** The app's settings on this device. */
export interface Settings {
  /** Minutes without use before the app locks itself; 0 is never. */
  auto_lock_minutes: number;
  /** Stay unlocked while something sent from here waits for its device. */
  wait_for_sends: boolean;
  /** Android: stay reachable after the user leaves the app. */
  background: boolean;
}

/** Android: what staying reachable in the background depends on, besides the setting. */
export interface Reach {
  /** Android shows the app's notifications. */
  notifications: boolean;
  /** Android does not limit the app in the background to save battery. */
  unrestricted: boolean;
}

/** What a window that has just opened, or come back into sight, cannot know. */
export interface Missed {
  /** Pairing requests that wait for an answer. */
  pairings: PairingRequest[];
  /** The user came through a notification about files. */
  show_transfers: boolean;
}

export type TransferState =
  | { kind: "waiting_for_peer" }
  | { kind: "offered" }
  | { kind: "awaiting_decision" }
  | { kind: "running" }
  | { kind: "completed" }
  | { kind: "failed"; reason: string };

export interface ReceivedFile {
  path: string;
  sha384: string;
}

export interface TransferInfo {
  id: string;
  peer: string;
  peer_name: string;
  direction: "send" | "receive";
  state: TransferState;
  names: string[];
  files: number;
  total_bytes: number;
  done_bytes: number;
  note: string;
  dest: string | null;
  /** Incoming: entries that can run code when opened (apps, installers, scripts), at most 20. */
  runnable: string[];
  /** Incoming: how many entries can run code when opened. */
  runnable_count: number;
  received: ReceivedFile[];
  expires_at: number;
  created_ms: number;
  updated_ms: number;
}

export interface LogEntry {
  time_ms: number;
  level: "info" | "warning" | "security";
  message: string;
  /** Something the user did not do (a refused connection, a failed handshake): shown as an alert. */
  alert: boolean;
}

export interface SecurityLogInfo {
  available: boolean;
  /** Entries recorded since the log began. */
  recorded: number;
  /** Entries still kept on disk. */
  kept: number;
  /** What the check just now found wrong. */
  problem: string | null;
  /** What was found wrong when the log was opened at unlock. */
  earlier_problem: string | null;
}

export interface InviteInfo {
  text: string;
  expires_at: number;
  /** The invitation as a QR code: `qr_size` × `qr_size` modules, row by row, 1 for dark. */
  qr_size: number;
  qr: number[];
}

/** Pairing by address is open on this device (fingerprint comparison only). */
export interface ManualPairingInfo {
  /** What to enter on the other device. */
  addresses: string[];
  expires_at: number;
}

/** How paired devices on other networks are found with nothing to set up: through public relay servers. */
export interface InternetInfo {
  available: boolean;
  /** Switched on, as it is from the start. */
  enabled: boolean;
  /** "idle": no device is paired. "off": switched off, or strict mode is on. */
  state: "off" | "idle" | "connecting" | "ready" | "unreachable";
  /** The relay servers' host names. */
  relays: string[];
  problem: string | null;
}

/** How this device reaches others on other networks: by itself, and through a coordination node if one is set. */
export interface NodeInfo {
  internet: InternetInfo;
  /** `qsnode://host:port/fingerprint`, or null when no node is set. */
  address: string | null;
  enabled: boolean;
  state: "off" | "connecting" | "connected" | "unreachable";
  /** This device's address as the node sees it, while connected. */
  observed: string | null;
  problem: string | null;
  /** How this device's network maps its address: checked from two of the node's ports. */
  nat: "unknown" | "none" | "independent" | "dependent";
  /** Whether the node's relay is ready for this device's sessions. */
  relay: boolean;
  /** The path policy: false in strict mode (direct paths only). */
  relay_allowed: boolean;
  /** Set when a paired device sees this one at another address than the node reports. */
  check: string | null;
}

export type CoreEvent =
  | { type: "peers_changed" }
  | {
      type: "pairing_confirm";
      pairing_id: number;
      peer_name: string;
      platform: string;
      fingerprint: string;
      device_id: string;
      problem: string | null;
      /** Paired by address, without an invitation: the fingerprints are the only check. */
      manual: boolean;
    }
  | { type: "pairing_finished"; pairing_id: number; ok: boolean; message: string }
  | { type: "invitation_closed" }
  | { type: "manual_pairing_closed" }
  | ({ type: "transfer" } & TransferInfo)
  | ({ type: "log" } & LogEntry)
  | ({ type: "node_changed" } & NodeInfo)
  | { type: "resync" }
  /** Locked from the menu bar or after a time without use: show the unlock screen. */
  | { type: "locked" };

export type PairingRequest = Extract<CoreEvent, { type: "pairing_confirm" }>;

export const api = {
  status: () => invoke<Status>("status"),
  passphraseOk: (passphrase: string, name: string) => invoke<boolean>("passphrase_ok", { passphrase, name }),
  create: (name: string, passphrase: string, high: boolean) => invoke<MeInfo>("create", { name, passphrase, high }),
  unlock: (passphrase: string) => invoke<MeInfo>("unlock", { passphrase }),
  lock: () => invoke<void>("lock"),
  settings: () => invoke<Settings>("settings"),
  setAutoLock: (minutes: number) => invoke<void>("set_auto_lock", { minutes }),
  setWaitForSends: (on: boolean) => invoke<void>("set_wait_for_sends", { on }),
  reach: () => invoke<Reach>("reach"),
  setBackground: (on: boolean) => invoke<void>("set_background", { on }),
  /** Phones: goes to the background if the app stays reachable there, otherwise quits. */
  leave: () => invoke<void>("leave"),
  noteActivity: () => invoke<void>("note_activity"),
  me: () => invoke<MeInfo>("me"),
  peers: () => invoke<PeerInfo[]>("peers"),
  transfers: () => invoke<TransferInfo[]>("transfers"),
  clearHistory: () => invoke<void>("clear_history"),
  log: () => invoke<LogEntry[]>("log"),
  securityLog: () => invoke<SecurityLogInfo>("security_log"),
  invite: () => invoke<InviteInfo>("invite"),
  cancelInvite: () => invoke<void>("cancel_invite"),
  join: (text: string) => invoke<number>("join", { text }),
  openManualPairing: () => invoke<ManualPairingInfo>("open_manual_pairing"),
  cancelManualPairing: () => invoke<void>("cancel_manual_pairing"),
  pairWithAddress: (address: string) => invoke<number>("pair_with_address", { address }),
  missed: () => invoke<Missed>("missed"),
  decidePairing: (pairingId: number, approve: boolean) => invoke<void>("decide_pairing", { pairingId, approve }),
  send: (peers: string[], paths: string[], note: string) => invoke<string[]>("send", { peers, paths, note }),
  /** Android: the system file picker; the chosen files are copied into the app's storage. */
  pickFiles: () => invoke<string[]>("pick_files"),
  accept: (id: string, dest: string | null) => invoke<void>("accept", { id, dest }),
  decline: (id: string) => invoke<void>("decline", { id }),
  cancel: (id: string) => invoke<void>("cancel", { id }),
  revoke: (peer: string, reason: "removed" | "lost" | "compromised") => invoke<void>("revoke", { peer, reason }),
  setPeerAddress: (peer: string, address: string) => invoke<void>("set_peer_address", { peer, address }),
  connect: (peer: string) => invoke<void>("connect", { peer }),
  renamePeer: (peer: string, name: string) => invoke<void>("rename_peer", { peer, name }),
  setAutoAccept: (peer: string, on: boolean) => invoke<void>("set_auto_accept", { peer, on }),
  nodeInfo: () => invoke<NodeInfo>("node_info"),
  setNode: (address: string | null) => invoke<NodeInfo>("set_node", { address }),
  setNodeEnabled: (enabled: boolean) => invoke<NodeInfo>("set_node_enabled", { enabled }),
  /** False: strict mode, direct paths only. */
  setRelayAllowed: (allowed: boolean) => invoke<NodeInfo>("set_relay_allowed", { allowed }),
  setInternet: (on: boolean) => invoke<NodeInfo>("set_internet", { on }),
};

export function onCoreEvent(handler: (e: CoreEvent) => void): Promise<UnlistenFn> {
  return listen<CoreEvent>("qs://event", (e) => handler(e.payload));
}

/** Error text from a rejected command. */
export function errorText(e: unknown): string {
  if (typeof e === "string") return e;
  // An Error, or what a phone plugin rejects with: { message }.
  if (typeof e === "object" && e && "message" in e && typeof e.message === "string") return e.message;
  return "Something went wrong.";
}
