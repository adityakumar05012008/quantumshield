import { useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  errorText,
  onCoreEvent,
  type CoreEvent,
  type InviteInfo,
  type ManualPairingInfo,
  type LogEntry,
  type MeInfo,
  type PairingRequest,
  type PeerInfo,
  type TransferInfo,
} from "./api";
import { CreateIdentity, Unlock } from "./views/Welcome";
import { AddDevice, ConfirmPairing } from "./views/Pairing";
import { Devices } from "./views/Devices";
import { Send } from "./views/Send";
import { Transfers } from "./views/Transfers";
import { Activity, ThisDevice } from "./views/Info";
import { Hero, SpaceScreen } from "./views/Hero";
import { Spinner } from "./ui";
import { setPlatform } from "./platform";
import { useBackButton } from "./back";

type Gate = { kind: "loading" } | { kind: "create" } | { kind: "unlock" } | { kind: "ready"; me: MeInfo };

export function App() {
  const [gate, setGate] = useState<Gate>({ kind: "loading" });
  const [downloadDir, setDownloadDir] = useState("");
  const [fatal, setFatal] = useState("");

  const refreshGate = useCallback(async () => {
    try {
      const s = await api.status();
      setPlatform(s.platform);
      setDownloadDir(s.download_dir);
      if (s.unlocked) setGate({ kind: "ready", me: await api.me() });
      else setGate({ kind: s.exists ? "unlock" : "create" });
    } catch (e) {
      setFatal(errorText(e));
    }
  }, []);

  useEffect(() => {
    void refreshGate();
  }, [refreshGate]);

  if (fatal) return <div className="welcome"><p className="error">{fatal}</p></div>;
  switch (gate.kind) {
    case "loading":
      return (
        <div className="welcome">
          <Spinner label="Starting…" />
        </div>
      );
    case "create":
      return (
        <SpaceScreen>
          <CreateIdentity onDone={(me) => setGate({ kind: "ready", me })} />
        </SpaceScreen>
      );
    case "unlock":
      return (
        <SpaceScreen>
          <Unlock onDone={(me) => setGate({ kind: "ready", me })} />
        </SpaceScreen>
      );
    case "ready":
      return (
        <Main
          initialMe={gate.me}
          downloadDir={downloadDir}
          onLock={async () => {
            await api.lock();
            setGate({ kind: "unlock" });
          }}
          onLocked={() => setGate({ kind: "unlock" })}
        />
      );
  }
}

type Tab = "devices" | "send" | "transfers" | "activity" | "device";

/** The longest one connection attempt lasts in the core: CONNECT_TIMEOUT plus HANDSHAKE_TIMEOUT. */
const CONNECT_ATTEMPT_MS = 20_000;

interface Toast {
  id: number;
  text: string;
  bad: boolean;
}

function Main({
  initialMe,
  downloadDir,
  onLock,
  onLocked,
}: {
  initialMe: MeInfo;
  downloadDir: string;
  onLock: () => void;
  /** The service was locked elsewhere (the menu bar). */
  onLocked: () => void;
}) {
  const onLockedRef = useRef(onLocked);
  onLockedRef.current = onLocked;
  const [tab, setTab] = useState<Tab>("devices");
  const [me, setMe] = useState<MeInfo>(initialMe);
  const [peers, setPeers] = useState<PeerInfo[]>([]);
  const [transfers, setTransfers] = useState<TransferInfo[]>([]);
  const [log, setLog] = useState<LogEntry[]>([]);
  const [pairings, setPairings] = useState<PairingRequest[]>([]);
  const [adding, setAdding] = useState(false);
  const [invite, setInvite] = useState<InviteInfo | null>(null);
  const [manual, setManual] = useState<ManualPairingInfo | null>(null);
  const [joining, setJoining] = useState(false);
  const [target, setTarget] = useState("");
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastId = useRef(0);
  // Transfers that completed while the window was open (each brightens the surface once).
  const [completions, setCompletions] = useState(0);
  // Connections the user asked for (Connect now, Save and connect), with when each attempt ends at
  // the latest: the core gives one attempt 5 s to reach the device and 15 s for the handshake
  // (qs-core session.rs). An attempt ends sooner once the device shows as connected.
  const [attempts, setAttempts] = useState<Record<string, number>>({});
  const [loaded, setLoaded] = useState(false);
  const completed = useRef(new Set<string>());

  const notify = useCallback((text: string, bad = false) => {
    const id = ++toastId.current;
    setToasts((t) => [...t, { id, text, bad }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), bad ? 8000 : 4500);
  }, []);

  const reloadAll = useCallback(async () => {
    try {
      const [m, p, t, l] = await Promise.all([api.me(), api.peers(), api.transfers(), api.log()]);
      setMe(m);
      setPeers(p);
      setTransfers(t);
      setLog(l);
      setLoaded(true);
    } catch (e) {
      notify(errorText(e), true);
    }
  }, [notify]);

  useEffect(() => {
    const handle = (e: CoreEvent) => {
      switch (e.type) {
        case "peers_changed":
          // Names in transfers follow a renamed device.
          api.peers().then(setPeers, () => {});
          api.transfers().then(setTransfers, () => {});
          break;
        case "transfer": {
          const { type: _type, ...t } = e;
          setTransfers((list) => {
            const i = list.findIndex((x) => x.id === t.id);
            if (i < 0) return [t, ...list];
            const copy = list.slice();
            copy[i] = t;
            return copy;
          });
          if (t.state.kind === "completed" && !completed.current.has(t.id)) {
            completed.current.add(t.id);
            setCompletions((c) => c + 1);
          }
          if (t.direction === "receive" && t.state.kind === "awaiting_decision") {
            notify(`${t.peer_name} wants to send you ${t.files} file${t.files === 1 ? "" : "s"}.`);
          }
          break;
        }
        case "log": {
          const { type: _type, ...l } = e;
          setLog((list) => [...list.slice(-999), l]);
          // Only what the user did not do: their own actions (an invitation, a pairing, a
          // revocation) are reported where they happen, or by their own events.
          if (l.alert) notify(l.message, true);
          break;
        }
        case "pairing_confirm":
          setPairings((p) => [...p.filter((x) => x.pairing_id !== e.pairing_id), e]);
          setAdding(false);
          break;
        case "pairing_finished":
          setPairings((p) => p.filter((x) => x.pairing_id !== e.pairing_id));
          setJoining(false);
          setInvite(null);
          setManual(null);
          notify(e.message, !e.ok);
          api.peers().then(setPeers, () => {});
          break;
        case "invitation_closed":
          setInvite(null);
          break;
        case "manual_pairing_closed":
          setManual(null);
          break;
        case "resync":
          void reloadAll();
          break;
        case "locked":
          onLockedRef.current();
          break;
      }
    };
    let stop: (() => void) | undefined;
    let cancelled = false;
    onCoreEvent(handle).then((f) => {
      if (cancelled) f();
      else stop = f;
    });
    void reloadAll();
    // Working in the window keeps it from locking itself (reported at most every 15 seconds).
    let lastUse = 0;
    const used = () => {
      const t = Date.now();
      if (t - lastUse < 15_000) return;
      lastUse = t;
      api.noteActivity().catch(() => {});
    };
    const kinds = ["pointerdown", "pointermove", "keydown", "wheel"] as const;
    for (const k of kinds) window.addEventListener(k, used, { passive: true });
    // Online status also changes by timeout; refresh it now and then.
    const t = setInterval(() => api.peers().then(setPeers, () => {}), 5000);
    return () => {
      cancelled = true;
      stop?.();
      clearInterval(t);
      for (const k of kinds) window.removeEventListener(k, used);
    };
  }, [notify, reloadAll]);

  // Android's Back: dialogs close first (useBackClose), then other sections return to Devices.
  useBackButton(() => {
    if (tab === "devices") return false;
    setTab("devices");
    return true;
  });

  const noteConnecting = useCallback((peer: string) => {
    setAttempts((a) => ({ ...a, [peer]: Date.now() + CONNECT_ATTEMPT_MS }));
  }, []);
  // Attempts end when their device connects or their time is up.
  useEffect(() => {
    const now = Date.now();
    const live = Object.entries(attempts).filter(
      ([id, until]) => until > now && !peers.some((p) => p.device_id === id && p.connected),
    );
    if (live.length !== Object.keys(attempts).length) {
      setAttempts(Object.fromEntries(live));
      return;
    }
    if (live.length === 0) return;
    const next = Math.min(...live.map(([, until]) => until)) - now;
    const t = setTimeout(() => setAttempts((a) => ({ ...a })), next + 50);
    return () => clearTimeout(t);
  }, [attempts, peers]);

  const pending = transfers.filter((t) => t.state.kind === "awaiting_decision").length;
  const active = transfers.filter((t) => t.state.kind === "running").length;
  const currentPairing = pairings[0];
  // Really connecting now: an attempt the user started, joining with an invitation or an
  // address, or a pairing waiting for its confirmation.
  const connecting = Object.keys(attempts).length > 0 || joining || pairings.length > 0;

  const nav: { id: Tab; label: string; badge?: number }[] = [
    { id: "devices", label: "Devices" },
    { id: "send", label: "Send" },
    { id: "transfers", label: "Transfers", badge: pending || active || undefined },
    { id: "activity", label: "Activity" },
    { id: "device", label: "This device" },
  ];

  return (
    <div className="shell">
      <nav className="sidebar" aria-label="Sections">
        <div className="brand">
          <img src="/icon.png" alt="" />
          <span>QuantumShield</span>
        </div>
        {nav.map((n) => (
          <button key={n.id} className={tab === n.id ? "nav active" : "nav"} onClick={() => setTab(n.id)}>
            {n.label}
            {n.badge ? <span className={pending ? "count attention" : "count"}>{n.badge}</span> : null}
          </button>
        ))}
        <div className="sidebar-foot">
          <span className="muted small">{me.name}</span>
          <span className="tag">Development build · not audited</span>
        </div>
      </nav>
      <main className="content">
        {(tab === "devices" || tab === "send" || tab === "transfers") && (
          <Hero
            me={me}
            peers={peers}
            transfers={transfers}
            completions={completions}
            loaded={loaded}
            connecting={connecting}
          />
        )}
        {tab === "devices" && (
          <Devices
            peers={peers}
            onAdd={() => setAdding(true)}
            onConnecting={noteConnecting}
            onSendTo={(id) => {
              setTarget(id);
              setTab("send");
            }}
            notify={notify}
          />
        )}
        {tab === "send" && <Send peers={peers} target={target} setTarget={setTarget} onSent={() => setTab("transfers")} />}
        {tab === "transfers" && (
          <Transfers transfers={transfers} notify={notify} onCleared={() => api.transfers().then(setTransfers, () => {})} />
        )}
        {tab === "activity" && <Activity log={log} />}
        {tab === "device" && <ThisDevice me={me} downloadDir={downloadDir} onLock={onLock} />}
      </main>
      {adding && !currentPairing && (
        <AddDevice
          invite={invite}
          setInvite={setInvite}
          manual={manual}
          setManual={setManual}
          joining={joining}
          setJoining={setJoining}
          onClose={() => setAdding(false)}
        />
      )}
      {currentPairing && (
        <ConfirmPairing
          request={currentPairing}
          me={me}
          onDone={(approved) => {
            setPairings((p) => p.slice(1));
            if (approved) notify("Waiting for the other device to confirm…");
          }}
        />
      )}
      <div className="toasts" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={t.bad ? "toast bad" : "toast"}>
            {t.text}
          </div>
        ))}
      </div>
    </div>
  );
}
