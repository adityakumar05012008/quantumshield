import { useCallback, useEffect, useState } from "react";
import { openAppSettings } from "@tauri-apps/plugin-barcode-scanner";
import {
  api,
  errorText,
  onCoreEvent,
  type LogEntry,
  type MeInfo,
  type NodeInfo,
  type Reach,
  type SecurityLogInfo,
  type Settings,
} from "../api";
import { Fingerprint, formatTime } from "../ui";
import { isMobile, osName, shownFolder } from "../platform";

/** The tamper-evident log on disk: checked when Activity opens, and on request. */
function SecurityLogStatus() {
  const [info, setInfo] = useState<SecurityLogInfo | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [checkedAt, setCheckedAt] = useState(0);
  const check = useCallback(async () => {
    setBusy(true);
    try {
      setInfo(await api.securityLog());
      setError("");
      setCheckedAt(Date.now());
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }, []);
  useEffect(() => {
    void check();
  }, [check]);

  const bad = !!info && (!info.available || !!info.problem);
  return (
    <div className={bad ? "card stack seclog bad" : "card stack seclog"}>
      <div className="row">
        <div className="grow">
          <h3>Security log</h3>
          {!info && !error && <p className="muted">Checking…</p>}
          {info && !bad && (
            <p>
              Checked {formatTime(checkedAt)}: no changes found.{" "}
              <span className="muted">
                {info.kept} {info.kept === 1 ? "entry" : "entries"} kept
                {info.recorded > info.kept ? ` (${info.recorded - info.kept} older ones were dropped to save space)` : ""}.
              </span>
            </p>
          )}
          {info?.problem && <p className="error">The log on disk was changed: {info.problem}.</p>}
          {error && <p className="error">{error}</p>}
          {info?.earlier_problem && (
            <p className="error">
              When this device was unlocked, the log had been changed outside QuantumShield: {info.earlier_problem}. The files
              found were kept with the extension .damaged, and a new log started.
            </p>
          )}
        </div>
        <button onClick={() => void check()} disabled={busy}>
          Check again
        </button>
      </div>
      <p className="muted small">
        Pairings, refusals, revocations and failed checks are kept on disk, encrypted and chained, so a changed or removed
        entry shows. This makes tampering evident; it cannot stop malware running on this device.
      </p>
    </div>
  );
}

export function Activity({ log }: { log: LogEntry[] }) {
  const [onlySecurity, setOnlySecurity] = useState(false);
  const shown = [...log].reverse().filter((l) => !onlySecurity || l.level === "security");
  return (
    <section>
      <div className="section-head">
        <h1>Activity</h1>
        <label className="checkbox inline">
          <input type="checkbox" checked={onlySecurity} onChange={(e) => setOnlySecurity(e.target.checked)} />
          Security events only
        </label>
      </div>
      <SecurityLogStatus />
      <p className="muted small">
        Connections, pairings, refusals and verification results. Security events include earlier sessions; the rest are since
        the app started. It never contains keys or passphrases.
      </p>
      <div className="card log">
        {shown.length === 0 ? (
          <p className="muted">Nothing yet.</p>
        ) : (
          <table>
            <tbody>
              {shown.map((l, i) => (
                <tr key={`${l.time_ms}-${i}`}>
                  <td className="mono muted">{formatTime(l.time_ms)}</td>
                  <td>
                    <span className={`badge ${l.level}`}>{l.level}</span>
                  </td>
                  <td>{l.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

const AUTO_LOCK_CHOICES: [number, string][] = [
  [5, "After 5 minutes without use"],
  [15, "After 15 minutes without use"],
  [30, "After 30 minutes without use"],
  [60, "After 1 hour without use"],
  [240, "After 4 hours without use"],
  [0, "Never"],
];

type Change = (f: () => Promise<void>) => Promise<void>;

/** What the app does by itself: whether it goes on when the user leaves it, and when it locks. */
function Unattended() {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(() => api.settings().then(setSettings, (e) => setError(errorText(e))), []);
  useEffect(() => {
    void load();
  }, [load]);
  const change: Change = async (f) => {
    try {
      await f();
      setError("");
    } catch (e) {
      setError(errorText(e));
    }
    await load();
  };
  return (
    <>
      {isMobile() ? <LeavingApp settings={settings} change={change} /> : <ClosingWindow />}
      <AutoLockSetting settings={settings} change={change} />
      {error && <p className="error">{error}</p>}
    </>
  );
}

function ClosingWindow() {
  return (
    <div>
      <h3>When you close the window</h3>
      {osName() === "macOS" ? (
        <p>
          QuantumShield keeps running in the menu bar, so your devices can still reach this one, until it locks itself (below).
          Offers and pairing requests bring the window back. To stop it, choose Quit from its menu-bar icon, or Lock to close
          the connections and forget the keys.
        </p>
      ) : (
        <p>
          QuantumShield quits, and your devices cannot reach this one until you open and unlock it again. To stay reachable,
          minimize the window instead.
        </p>
      )}
    </div>
  );
}

function LeavingApp({ settings, change }: { settings: Settings | null; change: Change }) {
  if (osName() === "iOS") {
    return (
      <div>
        <h3>When you leave the app</h3>
        <p>
          iOS may pause QuantumShield while it is in the background, so keep it open while you send or receive. Closing it in the
          app switcher locks it; so does Lock, above.
        </p>
      </div>
    );
  }
  return (
    <div>
      <h3>When you leave the app</h3>
      {settings && (
        <div className="stack">
          <label className="checkbox">
            <input
              type="checkbox"
              checked={settings.background}
              onChange={(e) => {
                const on = e.target.checked;
                void change(() => api.setBackground(on));
              }}
            />
            <span>Stay reachable: your devices can send files here while you use other apps, close this one or turn off the screen</span>
          </label>
          {settings.background && <InTheWay settings={settings} change={change} />}
        </div>
      )}
      <p className="hint">
        {settings?.background
          ? "A small notification shows as long as your devices can reach this phone; tap Lock on it to stop. Files that arrive, and what needs your answer, get their own. Your keys stay in memory the whole time, so use it on a phone with a screen lock."
          : "Android pauses QuantumShield soon after you leave it, so keep it open while you send or receive. Back on the Devices screen closes and locks it; so does Lock, above."}
      </p>
    </div>
  );
}

/** What would still keep files from arriving while the app stays reachable, and how to change it. */
function InTheWay({ settings, change }: { settings: Settings; change: Change }) {
  const [reach, setReach] = useState<Reach | null>(null);
  useEffect(() => {
    const load = () => {
      if (document.visibilityState === "visible") api.reach().then(setReach, () => {});
    };
    load();
    // Android's settings are another app: look again on the way back.
    document.addEventListener("visibilitychange", load);
    return () => document.removeEventListener("visibilitychange", load);
  }, []);
  const appSettings = (
    <button className="link" onClick={() => void openAppSettings()}>
      Open app settings
    </button>
  );
  const lock = AUTO_LOCK_CHOICES.find(([m]) => m === settings.auto_lock_minutes);
  return (
    <ul className="plain">
      {lock && lock[0] !== 0 && (
        <li>
          It locks itself {lock[1].replace("After", "after")}, and then nothing can arrive.{" "}
          <button className="link" onClick={() => void change(() => api.setAutoLock(0))}>
            Never lock automatically
          </button>
        </li>
      )}
      {reach && !reach.notifications && (
        <li>Notifications are off, so nothing tells you when a file arrives. Allow them for QuantumShield. {appSettings}</li>
      )}
      {reach && !reach.unrestricted && (
        <li>To save battery, Android may stop it. To prevent that, set its battery use to Unrestricted. {appSettings}</li>
      )}
    </ul>
  );
}

/** How long the app waits, unused, before it locks itself. */
function AutoLockSetting({ settings, change }: { settings: Settings | null; change: Change }) {
  return (
    <div>
      <h3>Lock automatically</h3>
      {settings && (
        <div className="stack">
          <select
            className="narrow"
            value={settings.auto_lock_minutes}
            onChange={(e) => {
              const minutes = Number(e.target.value);
              void change(() => api.setAutoLock(minutes));
            }}
          >
            {AUTO_LOCK_CHOICES.map(([m, label]) => (
              <option key={m} value={m}>
                {label}
              </option>
            ))}
          </select>
          {settings.auto_lock_minutes !== 0 && (
            <label className="checkbox">
              <input
                type="checkbox"
                checked={settings.wait_for_sends}
                onChange={(e) => {
                  const on = e.target.checked;
                  void change(() => api.setWaitForSends(on));
                }}
              />
              <span>
                Stay unlocked while files you sent wait for their device (at most 7 days). Your keys stay in memory for that
                long, so use it on a device only you can reach.
              </span>
            </label>
          )}
        </div>
      )}
      <p className="hint">
        Locking forgets the keys, so nobody using this device can send, accept or pair in your name. While locked, your
        devices cannot reach this one and files cannot arrive or leave. A transfer that is running holds it off; time asleep
        counts.
      </p>
    </div>
  );
}

/** `host:port` of a `qsnode://host:port/fingerprint` address. */
function nodeHost(address: string): string {
  return address.replace(/^qsnode:\/\//i, "").split("/")[0] ?? address;
}

/** How finding paired devices on other networks does. */
function internetText({ internet, state }: NodeInfo): string {
  switch (internet.state) {
    case "ready":
      return "On. Your paired devices can find this one from any network.";
    case "idle":
      return "On. It starts working when you pair a device.";
    case "connecting":
      return "Connecting…";
    case "unreachable":
      return internet.problem ?? "No relay server answers.";
    default:
      if (internet.enabled) return "Off, because strict mode is on.";
      return state === "connected" ? "Off." : "Off. Your devices find each other only on the same network.";
  }
}

/** What the NAT check found, and what it means for direct connections. */
function natText(info: NodeInfo): string {
  const relay = info.relay ? " If none works, sessions go through a relay." : "";
  switch (info.nat) {
    case "none":
      return "That is this device's own address: no address translation in the way.";
    case "independent":
      return `This network keeps one public address and port for each connection's source, so direct connections usually work.${relay}`;
    case "dependent":
      return `This network changes the public port for each destination, so direct connections often fail.${relay}`;
    default:
      return "";
  }
}

/** How paired devices on different networks find each other: by themselves, and with a coordination node if the user has one. */
function OtherNetworks() {
  const [info, setInfo] = useState<NodeInfo | null>(null);
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let live = true;
    let stop: (() => void) | undefined;
    const reload = () => api.nodeInfo().then((i) => live && setInfo(i), (e) => live && setError(errorText(e)));
    void reload();
    onCoreEvent((e) => {
      if (e.type === "node_changed") {
        const { type: _type, ...i } = e;
        setInfo(i);
      } else if (e.type === "resync") {
        void reload();
      }
    }).then((f) => {
      if (live) stop = f;
      else f();
    });
    return () => {
      live = false;
      stop?.();
    };
  }, []);
  const change = async (f: () => Promise<NodeInfo>) => {
    setBusy(true);
    try {
      setInfo(await f());
      setError("");
      setText("");
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const status = !info?.address
    ? ""
    : !info.enabled || info.state === "off"
      ? "Off. The node is not used."
      : info.state === "connected"
        ? `Connected to the node at ${nodeHost(info.address)}.`
        : info.state === "connecting"
          ? `Connecting to the node at ${nodeHost(info.address)}…`
          : `Cannot reach the node at ${nodeHost(info.address)}${info.problem ? `: ${info.problem}` : ""}. Trying again.`;
  return (
    <div>
      <h3>Devices on other networks</h3>
      <div className="stack">
        {info?.internet.available && (
          <>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={info.internet.enabled}
                disabled={busy}
                onChange={(e) => {
                  const on = e.target.checked;
                  void change(() => api.setInternet(on));
                }}
              />
              <span>Connect to my paired devices on any network, over the internet</span>
            </label>
            <p className={info.internet.state === "unreachable" ? "error" : undefined}>{internetText(info)}</p>
            <p className="hint">
              There is nothing to set up: no account, no address and no server of your own. QuantumShield has to be open and
              unlocked on both devices. Files go straight between them where their networks allow it. Where they do not, a relay
              server passes the encrypted connection on, at about 1 Mbit/s: a 100 MB file then takes about a quarter of an hour.
            </p>
            <details>
              <summary>Who runs the relay servers, and what they see</summary>
              <p className="hint">
                They are public servers run by n0, who make the iroh network library this uses: {info.internet.relays.join(", ")}.
                They are free, and nobody promises that they always work. They see your devices&apos; internet addresses, when they
                are online and how much they send. They cannot read anything, change it unnoticed, or pass as one of your devices.
                Turned off, or in strict mode, this device does not contact them.
              </p>
            </details>
          </>
        )}
        {info && (
          <label className="checkbox">
            <input
              type="checkbox"
              checked={!info.relay_allowed}
              disabled={busy}
              onChange={(e) => {
                const strict = e.target.checked;
                void change(() => api.setRelayAllowed(!strict));
              }}
            />
            <span>
              Strict mode: direct connections only. No relay server is contacted, so devices on other networks are not found by
              themselves, and transfers wait until a direct path works.
            </span>
          </label>
        )}
        {error && <p className="error">{error}</p>}
        <details open={!!info?.address}>
          <summary>Use a coordination node of your own</summary>
          <div className="stack">
            {info?.address ? (
              <>
                <p className={info.state === "unreachable" && info.enabled ? "error" : undefined}>{status}</p>
                {info.observed && info.enabled && (
                  <p className="hint">
                    The node sees this device at <span className="mono">{info.observed}</span>.{" "}
                    {natText(info)}
                  </p>
                )}
                {info.check && info.enabled && <p className="error">{info.check}</p>}
                <div className="row">
                  <button disabled={busy} onClick={() => void change(() => api.setNodeEnabled(!info.enabled))}>
                    {info.enabled ? "Turn off" : "Turn on"}
                  </button>
                  <button disabled={busy} onClick={() => void change(() => api.setNode(null))}>
                    Remove node
                  </button>
                </div>
              </>
            ) : (
              <>
                <p>
                  You do not need this. If you or someone you trust runs a QuantumShield coordination node, paste its address here, on
                  each of your devices: they then find each other through it as well.
                </p>
                <div className="row">
                  <input
                    className="grow mono"
                    placeholder="qsnode://…"
                    value={text}
                    spellCheck={false}
                    autoCapitalize="off"
                    autoCorrect="off"
                    onChange={(e) => setText(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && text.trim()) void change(() => api.setNode(text));
                    }}
                  />
                  <button className="primary" disabled={busy || !text.trim()} onClick={() => void change(() => api.setNode(text))}>
                    Join
                  </button>
                </div>
              </>
            )}
            <p className="hint">
              The node passes sealed messages between your paired devices, so they learn where to connect. It cannot read or change
              them, and cannot pass as one of your devices; it does see their internet addresses and when they are online. Files go
              straight between the devices when the networks allow it. When they do not, the node can relay the devices&apos; encrypted
              connection: it carries packets it cannot read, and sees how much is sent and when. The relay may be slower.
            </p>
          </div>
        </details>
      </div>
    </div>
  );
}

export function ThisDevice({ me, downloadDir, onLock }: { me: MeInfo; downloadDir: string; onLock: () => void }) {
  // Not the user agent: an iPhone's says "like Mac OS X" and an iPad's "Macintosh".
  const isMac = osName() === "macOS";
  return (
    <section>
      <div className="section-head">
        <h1>This device</h1>
        <button onClick={onLock}>Lock</button>
      </div>
      <div className="card stack">
        <div>
          <h3>Name</h3>
          <p>{me.name}</p>
        </div>
        <div>
          <h3>Fingerprint</h3>
          <Fingerprint value={me.fingerprint} large />
          <p className="hint">Other devices show this when you pair. Compare it out loud or side by side.</p>
        </div>
        <div className="grid2">
          <div>
            <h3>Security profile</h3>
            <p>{me.profile}</p>
          </div>
          <div>
            <h3>Signature algorithm</h3>
            <p>{me.signature}</p>
          </div>
          <div>
            <h3>Reachable at</h3>
            {me.addresses.length > 0 ? (
              me.addresses.map((a) => (
                <p key={a} className="mono">
                  {a}
                </p>
              ))
            ) : (
              <p className="mono">{me.listen}</p>
            )}
            <p className="hint">
              QUIC over UDP, TLS 1.3 with X25519MLKEM768. If another device cannot find this one, enter one of these under its
              Devices → Set address. With Tailscale on, its address (100.x.x.x) is listed too.
            </p>
          </div>
          <div>
            <h3>Discovery on this network</h3>
            <p>{me.discovery ? "On" : "Off"}</p>
            {isMac && (
              <p className="hint">
                macOS asks to allow "Local Network" access. If you declined, enable QuantumShield in System Settings → Privacy &amp;
                Security → Local Network.
              </p>
            )}
            {osName() === "iOS" && (
              <p className="hint">
                iOS asks to allow access to devices on your local network. If you declined, turn on QuantumShield in Settings →
                Privacy &amp; Security → Local Network.
              </p>
            )}
          </div>
        </div>
        <OtherNetworks />
        <div>
          <h3>Received files go to</h3>
          <p className="mono">{shownFolder(downloadDir)}</p>
        </div>
        <Unattended />
        <div>
          <h3>Device ID</h3>
          <p className="mono muted">{me.device_id}</p>
        </div>
      </div>
      <p className="muted small">
        QuantumShield 0.1 (development version). Not audited. Hybrid post-quantum design: an attacker has to break both ML-KEM and
        X25519 (Standard profile). No software is "unbreakable".
      </p>
    </section>
  );
}
