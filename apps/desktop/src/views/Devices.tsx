import { useState } from "react";
import { api, errorText, type PeerInfo } from "../api";
import { Fingerprint, Modal, StatusDot, formatDate } from "../ui";

export function Devices({
  peers,
  onAdd,
  onSendTo,
  notify,
}: {
  peers: PeerInfo[];
  onAdd: () => void;
  onSendTo: (peer: string) => void;
  notify: (msg: string, bad?: boolean) => void;
}) {
  const [addressFor, setAddressFor] = useState<PeerInfo | null>(null);
  const [revokeFor, setRevokeFor] = useState<PeerInfo | null>(null);
  const [renameFor, setRenameFor] = useState<PeerInfo | null>(null);

  return (
    <section>
      <div className="section-head">
        <h1>Devices</h1>
        <button className="primary" onClick={onAdd}>
          Add a device
        </button>
      </div>
      {peers.length === 0 ? (
        <div className="empty card">
          <h2>No paired devices yet</h2>
          <p>
            Pair your other devices to send files between them. Open QuantumShield on both, then choose
            <strong> Add a device</strong> on one of them.
          </p>
        </div>
      ) : (
        <div className="list">
          {peers.map((p) => (
            <article key={p.device_id} className="card device">
              <div className="device-main">
                <div>
                  <h2>{p.name}</h2>
                  <p className="muted">
                    {p.label && <>Calls itself “{p.own_name}” · </>}
                    {p.platform} · paired {formatDate(p.paired_at)} · {p.suite}
                  </p>
                  {p.connected && p.path && <p className="path">{pathText(p.path, p.rtt_ms)}</p>}
                  {!p.connected && p.blocked && <p className="hint">{p.blocked}</p>}
                </div>
                <StatusDot connected={p.connected} online={p.online} />
              </div>
              <AutoAccept peer={p} notify={notify} />
              <details>
                <summary>Fingerprint and address</summary>
                <Fingerprint value={p.fingerprint} />
                <p className="muted mono">Device ID {p.device_id}</p>
                <p className="muted">
                  {p.connected ? "Connected at" : "Last known address"}:{" "}
                  {p.address ? <span className="mono">{p.address}</span> : p.connected ? "a relay server" : "none yet"}
                </p>
              </details>
              <div className="row">
                <button className="primary" onClick={() => onSendTo(p.device_id)}>
                  Send files
                </button>
                <button
                  onClick={() =>
                    api.connect(p.device_id).then(
                      () => notify(`Connecting to ${p.name}…`),
                      (e) => notify(errorText(e), true),
                    )
                  }
                  disabled={p.connected}
                >
                  Connect now
                </button>
                <button onClick={() => setRenameFor(p)}>Rename…</button>
                <button onClick={() => setAddressFor(p)}>Set address…</button>
                <span className="spacer" />
                <button className="danger" onClick={() => setRevokeFor(p)}>
                  Remove…
                </button>
              </div>
            </article>
          ))}
        </div>
      )}
      {addressFor && <SetAddress peer={addressFor} onClose={() => setAddressFor(null)} notify={notify} />}
      {revokeFor && <Revoke peer={revokeFor} onClose={() => setRevokeFor(null)} notify={notify} />}
      {renameFor && <Rename peer={renameFor} onClose={() => setRenameFor(null)} notify={notify} />}
    </section>
  );
}

/** Whether what this device sends is saved without asking. Turning it on is confirmed, because it
 * gives the device something it did not have; turning it off is not. */
function AutoAccept({ peer, notify }: { peer: PeerInfo; notify: (m: string, bad?: boolean) => void }) {
  const [confirm, setConfirm] = useState(false);
  async function set(on: boolean) {
    try {
      await api.setAutoAccept(peer.device_id, on);
      notify(on ? `Files from ${peer.name} are now saved without asking.` : `You are asked before saving files from ${peer.name}.`);
    } catch (e) {
      notify(errorText(e), true);
    } finally {
      setConfirm(false);
    }
  }
  return (
    <>
      <label className="checkbox">
        <input
          type="checkbox"
          checked={peer.auto_accept}
          onChange={(e) => (e.target.checked ? setConfirm(true) : void set(false))}
        />
        <span>Save files from this device without asking</span>
      </label>
      {confirm && (
        <Modal title={`Save files from ${peer.name} without asking?`} onClose={() => setConfirm(false)}>
          <div className="stack">
            <p>
              What it sends then goes straight to your QuantumShield folder and shows up under Transfers, also while you are
              away. Turn this on only for a device you control.
            </p>
            <ul className="plain">
              <li>You are still asked about apps, installers and scripts, and when this device is short of space.</li>
              <li>Files arrive over whatever network this device is on, mobile data included.</li>
              <li>If that device is ever hacked or stolen, it can put files here until you remove it.</li>
            </ul>
            <div className="row end">
              <button onClick={() => setConfirm(false)}>Keep asking</button>
              <button className="primary" onClick={() => void set(true)}>
                Save without asking
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}

const PATHS: Record<NonNullable<PeerInfo["path"]>, string> = {
  direct_ipv6: "Direct · IPv6",
  direct_ipv4: "Direct · IPv4",
  relayed: "Through the node's relay (still end-to-end encrypted)",
  public_relay: "Through a public relay, which is slow (still end-to-end encrypted)",
};

/** "Direct · IPv6 · 3.2 ms": how the session reaches the device, and its round-trip time. */
function pathText(path: NonNullable<PeerInfo["path"]>, rttMs: number | null): string {
  const parts = [PATHS[path]];
  if (rttMs !== null) parts.push(`${rttMs < 10 ? rttMs.toFixed(1) : Math.round(rttMs)} ms`);
  return parts.join(" · ");
}

function Rename({ peer, onClose, notify }: { peer: PeerInfo; onClose: () => void; notify: (m: string, bad?: boolean) => void }) {
  const [name, setName] = useState(peer.label ?? "");
  const [error, setError] = useState("");
  async function save() {
    try {
      await api.renamePeer(peer.device_id, name);
      notify(name.trim() ? `Renamed to ${name.trim()}.` : `Back to the name ${peer.own_name} gave itself.`);
      onClose();
    } catch (e) {
      setError(errorText(e));
    }
  }
  return (
    <Modal title={`Rename ${peer.name}`} onClose={onClose}>
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <p className="muted">
          The name is only for you and stays on this device. It calls itself “{peer.own_name}”; its fingerprint does not
          change.
        </p>
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder={peer.own_name} maxLength={64} autoFocus />
        </label>
        {error && <p className="error">{error}</p>}
        <div className="row end">
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="primary" type="submit">
            {name.trim() ? "Save" : "Use its own name"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function SetAddress({ peer, onClose, notify }: { peer: PeerInfo; onClose: () => void; notify: (m: string, bad?: boolean) => void }) {
  const [addr, setAddr] = useState(peer.address ?? "");
  const [error, setError] = useState("");
  async function save() {
    try {
      await api.setPeerAddress(peer.device_id, addr);
      // "Save and connect": try now, not only when there is something to send.
      await api.connect(peer.device_id).catch(() => {});
      notify(`Connecting to ${peer.name} at ${addr.trim()}.`);
      onClose();
    } catch (e) {
      setError(errorText(e));
    }
  }
  return (
    <Modal title={`Address of ${peer.name}`} onClose={onClose}>
      <div className="stack">
        <p className="muted">
          Normally not needed. Use this when the devices cannot find each other automatically (for example on networks that
          block discovery, or over a VPN such as Tailscale, whose addresses start with 100.). The other device shows its address
          under{" "}
          <strong>This device</strong>. It is remembered after a restart.
        </p>
        <label>
          IP address (and port, if it is not 47801)
          <input
            value={addr}
            onChange={(e) => setAddr(e.target.value)}
            placeholder="192.168.1.20"
            inputMode="url"
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
            autoFocus
          />
        </label>
        {error && <p className="error">{error}</p>}
        <div className="row end">
          <button onClick={onClose}>Cancel</button>
          <button className="primary" onClick={save} disabled={!addr.trim()}>
            Save and connect
          </button>
        </div>
      </div>
    </Modal>
  );
}

function Revoke({ peer, onClose, notify }: { peer: PeerInfo; onClose: () => void; notify: (m: string, bad?: boolean) => void }) {
  const [reason, setReason] = useState<"removed" | "lost" | "compromised">("removed");
  const [confirm, setConfirm] = useState(false);
  async function revoke() {
    try {
      await api.revoke(peer.device_id, reason);
      notify(`${peer.name} was removed. It can no longer connect to this device.`);
      onClose();
    } catch (e) {
      notify(errorText(e), true);
    }
  }
  return (
    <Modal title={`Remove ${peer.name}?`} onClose={onClose}>
      <div className="stack">
        <p>
          This device will refuse <strong>{peer.name}</strong> from now on. This is permanent: to use it again, it must create a
          new identity and pair again. Transfers with it stop.
        </p>
        <label>
          Reason (kept in this device's records)
          <select value={reason} onChange={(e) => setReason(e.target.value as typeof reason)}>
            <option value="removed">I no longer use it</option>
            <option value="lost">It was lost or stolen</option>
            <option value="compromised">I think it was compromised</option>
          </select>
        </label>
        <label className="checkbox">
          <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />
          I understand this cannot be undone.
        </label>
        <div className="row end">
          <button onClick={onClose}>Cancel</button>
          <button className="danger" onClick={revoke} disabled={!confirm}>
            Remove device
          </button>
        </div>
      </div>
    </Modal>
  );
}
