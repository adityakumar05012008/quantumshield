import { useEffect, useState, type FormEvent } from "react";
import { api, errorText, type MeInfo } from "../api";
import { Spinner } from "../ui";

/** First start: create this device's identity. */
export function CreateIdentity({ onDone }: { onDone: (me: MeInfo) => void }) {
  const [name, setName] = useState("");
  const [pass, setPass] = useState("");
  const [again, setAgain] = useState("");
  const [high, setHigh] = useState(false);
  const [strong, setStrong] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!pass) {
      setStrong(null);
      return;
    }
    const t = setTimeout(() => {
      api.passphraseOk(pass, name).then(setStrong, () => setStrong(null));
    }, 250);
    return () => clearTimeout(t);
  }, [pass, name]);

  const ready = name.trim().length > 0 && pass.length > 0 && pass === again && strong === true && !busy;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError("");
    try {
      const me = await api.create(name.trim(), pass, high);
      setPass("");
      setAgain("");
      onDone(me);
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  }

  return (
    <div className="welcome">
      <form className="card welcome-card" onSubmit={submit}>
        <img src="/icon.png" alt="" className="welcome-icon" />
        <h1>Set up QuantumShield</h1>
        <p className="muted">
          This creates this device's identity: its post-quantum signing keys (ML-DSA). They never leave this device and are
          encrypted with your passphrase.
        </p>
        <label>
          Device name
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="For example: Work laptop" maxLength={64} autoFocus />
          <span className="hint">Shown to devices you pair with.</span>
        </label>
        <label>
          Passphrase
          <input type="password" value={pass} onChange={(e) => setPass(e.target.value)} autoComplete="new-password" />
          <span className={strong === false ? "hint bad" : strong ? "hint good" : "hint"}>
            {strong === false
              ? "Too easy to guess. Use four or more random words, or 14+ mixed characters."
              : strong
                ? "Strong enough."
                : "Four or more random words work well."}
          </span>
        </label>
        <label>
          Passphrase again
          <input type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" />
          {again && again !== pass && <span className="hint bad">The two passphrases differ.</span>}
        </label>
        <fieldset className="profile">
          <legend>Security profile</legend>
          <label className="radio">
            <input type="radio" checked={!high} onChange={() => setHigh(false)} />
            <span>
              <strong>Standard</strong> (recommended): ML-KEM-768 + X25519, ML-DSA-65.
            </span>
          </label>
          <label className="radio">
            <input type="radio" checked={high} onChange={() => setHigh(true)} />
            <span>
              <strong>High</strong>: ML-KEM-1024 and ML-DSA-87, post-quantum only (no X25519). Larger keys; it pairs only with devices that also use High.
            </span>
          </label>
        </fieldset>
        <p className="notice">
          There is no recovery. If you forget this passphrase, you will need to create a new identity and pair your devices
          again.
        </p>
        {error && <p className="error">{error}</p>}
        <button className="primary" type="submit" disabled={!ready}>
          {busy ? <Spinner label="Creating keys…" /> : "Create identity"}
        </button>
      </form>
    </div>
  );
}

/** Later starts: unlock with the passphrase. */
export function Unlock({ onDone }: { onDone: (me: MeInfo) => void }) {
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!pass || busy) return;
    setBusy(true);
    setError("");
    try {
      const me = await api.unlock(pass);
      setPass("");
      onDone(me);
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  }

  return (
    <div className="welcome">
      <form className="card welcome-card narrow" onSubmit={submit}>
        <img src="/icon.png" alt="" className="welcome-icon" />
        <h1>Unlock QuantumShield</h1>
        <label>
          Passphrase
          <input type="password" value={pass} onChange={(e) => setPass(e.target.value)} autoFocus autoComplete="current-password" />
        </label>
        {error && <p className="error">{error}</p>}
        <button className="primary" type="submit" disabled={!pass || busy}>
          {busy ? <Spinner label="Unlocking…" /> : "Unlock"}
        </button>
      </form>
    </div>
  );
}
