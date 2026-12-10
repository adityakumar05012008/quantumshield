import { useState } from "react";
import type { LogEntry, MeInfo } from "../api";
import { Fingerprint, formatTime } from "../ui";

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
      <p className="muted small">
        Connections, pairings, refusals and verification results since the app started. Kept in memory only; it never contains
        keys or passphrases.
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

export function ThisDevice({ me, downloadDir, onLock }: { me: MeInfo; downloadDir: string; onLock: () => void }) {
  const isMac = navigator.userAgent.includes("Mac");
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
              Devices → Set address.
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
          </div>
        </div>
        <div>
          <h3>Received files go to</h3>
          <p className="mono">{downloadDir}</p>
        </div>
        <div>
          <h3>When you close the window</h3>
          <p>
            QuantumShield keeps running {isMac ? "in the menu bar" : "in the system tray"}, so your devices can still reach
            this one. Offers and pairing requests bring the window back. To stop it, choose Quit from its{" "}
            {isMac ? "menu-bar icon" : "tray icon"}, or Lock to close the connections and forget the keys.
          </p>
        </div>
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
