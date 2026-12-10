import { useEffect, useState } from "react";
import { api, errorText, type InviteInfo, type ManualPairingInfo, type MeInfo, type PairingRequest } from "../api";
import { Fingerprint, Modal, Spinner } from "../ui";

type Mode = "choose" | "invite" | "join" | "open-manual" | "join-manual";

/** "Add a device": show an invitation, or enter one from the other device. Without a way to pass
 * an invitation, pair by address instead and compare fingerprints. */
export function AddDevice({
  invite,
  setInvite,
  manual,
  setManual,
  joining,
  setJoining,
  onClose,
}: {
  invite: InviteInfo | null;
  setInvite: (i: InviteInfo | null) => void;
  manual: ManualPairingInfo | null;
  setManual: (m: ManualPairingInfo | null) => void;
  joining: boolean;
  setJoining: (b: boolean) => void;
  onClose: () => void;
}) {
  const [mode, setMode] = useState<Mode>(invite ? "invite" : manual ? "open-manual" : joining ? "join" : "choose");
  const [text, setText] = useState("");
  const [address, setAddress] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  async function createInvite() {
    setError("");
    try {
      setInvite(await api.invite());
      setMode("invite");
    } catch (e) {
      setError(errorText(e));
    }
  }

  async function cancelInvite() {
    await api.cancelInvite().catch(() => {});
    setInvite(null);
    setMode("choose");
  }

  async function join() {
    setError("");
    try {
      await api.join(text.trim());
      setJoining(true);
    } catch (e) {
      setError(errorText(e));
    }
  }

  async function openManual() {
    setError("");
    try {
      setManual(await api.openManualPairing());
      setMode("open-manual");
    } catch (e) {
      setError(errorText(e));
    }
  }

  async function cancelManual() {
    await api.cancelManualPairing().catch(() => {});
    setManual(null);
    setMode("choose");
  }

  async function joinManual() {
    setError("");
    try {
      await api.pairWithAddress(address.trim());
      setJoining(true);
    } catch (e) {
      setError(errorText(e));
    }
  }

  async function copy() {
    if (!invite) return;
    await navigator.clipboard.writeText(invite.text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  const expires = invite?.expires_at ?? manual?.expires_at ?? 0;
  const left = Math.max(0, expires * 1000 - now);
  const mm = Math.floor(left / 60000);
  const ss = Math.floor((left % 60000) / 1000)
    .toString()
    .padStart(2, "0");

  return (
    <Modal title="Add a device" onClose={onClose} wide>
      {mode === "choose" && (
        <div className="choices">
          <button className="choice" onClick={createInvite}>
            <strong>Invite from this device</strong>
            <span>Create a one-time invitation, then enter it on the other device.</span>
          </button>
          <button className="choice" onClick={() => setMode("join")}>
            <strong>Enter an invitation</strong>
            <span>The other device already shows an invitation.</span>
          </button>
          <details className="other-ways">
            <summary>No way to pass an invitation?</summary>
            <p className="muted">
              Pair by address instead. Nothing secret is exchanged, so comparing the fingerprints on both screens, digit by
              digit, is the only protection. Use an invitation when you can.
            </p>
            <div className="choices">
              <button className="choice" onClick={openManual}>
                <strong>Let a device find this one</strong>
                <span>Show this device's address for 10 minutes.</span>
              </button>
              <button className="choice" onClick={() => setMode("join-manual")}>
                <strong>Enter the other device's address</strong>
                <span>The other device chose "Let a device find this one".</span>
              </button>
            </div>
          </details>
          {error && <p className="error">{error}</p>}
        </div>
      )}

      {mode === "open-manual" && manual && (
        <div className="stack">
          <p>
            On the other device, choose <strong>Add a device → No way to pass an invitation? → Enter the other device's
            address</strong>, and type {manual.addresses.length > 1 ? "one of these" : "this"}:
          </p>
          <ul className="addresses">
            {manual.addresses.map((a) => (
              <li key={a} className="mono">
                {a}
              </li>
            ))}
          </ul>
          <p>
            Open for{" "}
            <strong>
              {mm}:{ss}
            </strong>
            , for one device. You will both be asked to compare fingerprints.
          </p>
          <div className="row">
            <button onClick={cancelManual}>Stop waiting</button>
          </div>
          <p className="muted">
            <Spinner /> Waiting for the other device. Both devices must be on the same network.
          </p>
        </div>
      )}

      {mode === "join-manual" && (
        <div className="stack">
          {joining ? (
            <p className="muted">
              <Spinner /> Connecting…
            </p>
          ) : (
            <>
              <label>
                The address the other device shows
                <input
                  className="mono"
                  value={address}
                  onChange={(e) => setAddress(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && address.trim() && void joinManual()}
                  placeholder="192.168.1.20"
                  autoFocus
                  spellCheck={false}
                  autoCapitalize="off"
                  autoCorrect="off"
                />
              </label>
              <div className="row">
                <button className="primary" onClick={joinManual} disabled={!address.trim()}>
                  Connect
                </button>
                <button onClick={() => setMode("choose")}>Back</button>
              </div>
            </>
          )}
          {error && <p className="error">{error}</p>}
        </div>
      )}

      {mode === "invite" && invite && (
        <div className="stack">
          <p>
            Give this text to your other device through something you trust, for example a message to yourself or typing it
            in. It is <strong>secret</strong>, works once, and expires in{" "}
            <strong>
              {mm}:{ss}
            </strong>
            .
          </p>
          <textarea className="invite-text" readOnly value={invite.text} rows={4} onFocus={(e) => e.currentTarget.select()} />
          <div className="row">
            <button className="primary" onClick={copy}>
              {copied ? "Copied" : "Copy invitation"}
            </button>
            <button onClick={cancelInvite}>Cancel invitation</button>
          </div>
          <p className="muted">
            <Spinner /> Waiting for the other device. Both devices must be on the same network. You will be asked to compare
            fingerprints.
          </p>
        </div>
      )}

      {mode === "join" && (
        <div className="stack">
          {joining ? (
            <p className="muted">
              <Spinner /> Connecting to the inviting device…
            </p>
          ) : (
            <>
              <label>
                Invitation from the other device
                <textarea className="invite-text" value={text} onChange={(e) => setText(e.target.value)} rows={4} placeholder="QS1INV:…" autoFocus />
              </label>
              <div className="row">
                <button className="primary" onClick={join} disabled={!text.trim().startsWith("QS1INV:")}>
                  Connect
                </button>
                <button onClick={() => setMode("choose")}>Back</button>
              </div>
            </>
          )}
          {error && <p className="error">{error}</p>}
        </div>
      )}
    </Modal>
  );
}

/** Both users must compare fingerprints and approve before anything is stored. */
export function ConfirmPairing({
  request,
  me,
  onDone,
}: {
  request: PairingRequest;
  me: MeInfo | null;
  onDone: (approved: boolean) => void;
}) {
  const [checked, setChecked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function decide(approve: boolean) {
    setBusy(true);
    try {
      await api.decidePairing(request.pairing_id, approve);
      onDone(approve);
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  }

  return (
    <Modal title="Confirm the other device" wide>
      <div className="stack">
        <p>
          <strong>{request.peer_name}</strong> ({request.platform}) wants to pair with this device.
        </p>
        {request.manual && (
          <p className="notice">
            No invitation was used, so this check is the only protection: compare <strong>every group of digits</strong>,
            not just the first and last. Anyone on the network could have answered.
          </p>
        )}
        <div className="compare">
          <div>
            <h3>Its fingerprint</h3>
            <Fingerprint value={request.fingerprint} large />
            <p className="hint">The other device shows this as its own fingerprint.</p>
          </div>
          {me && (
            <div>
              <h3>This device's fingerprint</h3>
              <Fingerprint value={me.fingerprint} large />
              <p className="hint">The other device should show this one for you.</p>
            </div>
          )}
        </div>
        {request.problem ? (
          <p className="error">{request.problem}</p>
        ) : (
          <label className="checkbox">
            <input type="checkbox" checked={checked} onChange={(e) => setChecked(e.target.checked)} />
            {request.manual
              ? "I compared every group of digits of both fingerprints with the other device's screen, and they all match."
              : "I compared both fingerprints with the other device's screen, and they match."}
          </label>
        )}
        <p className="muted">
          If they do not match, someone may be in between: decline. Paired devices can send you files (you still approve each
          transfer).
        </p>
        {error && <p className="error">{error}</p>}
        <div className="row end">
          <button onClick={() => decide(false)} disabled={busy}>
            Decline
          </button>
          <button className="primary" onClick={() => decide(true)} disabled={busy || !checked || !!request.problem}>
            Pair
          </button>
        </div>
      </div>
    </Modal>
  );
}
