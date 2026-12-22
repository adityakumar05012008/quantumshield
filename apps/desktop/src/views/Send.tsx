import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { api, errorText, type PeerInfo } from "../api";
import { isMobile } from "../platform";
import { Spinner, StatusDot, baseName } from "../ui";

export function Send({
  peers,
  target,
  setTarget,
  onSent,
}: {
  peers: PeerInfo[];
  target: string;
  setTarget: (id: string) => void;
  onSent: () => void;
}) {
  const [selected, setSelected] = useState<string[]>(() =>
    target ? [target] : peers.length === 1 && peers[0] ? [peers[0].device_id] : [],
  );
  const [paths, setPaths] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [dragging, setDragging] = useState(false);

  const add = (more: string[]) => setPaths((p) => [...p, ...more.filter((x) => !p.includes(x))]);

  // Files dropped on the window (the OS gives full paths; the web page never reads the files).
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    getCurrentWebview()
      .onDragDropEvent((e) => {
        if (e.payload.type === "over" || e.payload.type === "enter") setDragging(true);
        else if (e.payload.type === "leave") setDragging(false);
        else if (e.payload.type === "drop") {
          setDragging(false);
          add(e.payload.paths);
        }
      })
      .then((f) => (unlisten = f));
    return () => unlisten?.();
  }, []);

  async function pick(directory: boolean) {
    setError("");
    try {
      // Phones hand out content links, not paths: the Rust side copies the chosen files first.
      if (isMobile()) add(await api.pickFiles());
      else {
        const r = await open({ multiple: true, directory });
        if (r) add(Array.isArray(r) ? r : [r]);
      }
    } catch (e) {
      setError(errorText(e));
    }
  }

  // Only devices that are still paired count.
  const chosen = selected.filter((id) => peers.some((p) => p.device_id === id));

  function toggle(id: string) {
    setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
    if (id === target) setTarget("");
  }

  async function send() {
    if (chosen.length === 0 || paths.length === 0) return;
    setBusy(true);
    setError("");
    try {
      await api.send(chosen, paths, note);
      setPaths([]);
      setNote("");
      onSent();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  if (peers.length === 0) {
    return (
      <section>
        <h1>Send</h1>
        <div className="empty card">
          <h2>Pair a device first</h2>
          <p>You can send files only to devices you have paired with. Go to Devices and choose Add a device.</p>
        </div>
      </section>
    );
  }

  return (
    <section>
      <h1>Send</h1>
      <div className="card stack">
        <fieldset className="profile">
          <legend>To</legend>
          {peers.map((p) => (
            <label key={p.device_id} className="checkbox inline">
              <input type="checkbox" checked={chosen.includes(p.device_id)} onChange={() => toggle(p.device_id)} />
              <span className="grow">
                {p.name} <span className="muted">({p.platform})</span>
              </span>
              <StatusDot connected={p.connected} online={p.online} />
            </label>
          ))}
          {chosen.some((id) => !peers.find((p) => p.device_id === id)?.online) && (
            <p className="muted small">
              Devices that are not reachable now get the files later, when that device and this one are both on and unlocked:
              within 7 days.{!isMobile() && " Leave the files where they are until then."}
            </p>
          )}
          {chosen.length > 1 && (
            <p className="muted small">
              Each device gets its own transfer, signed for it alone, and decides on its own. The files are hashed
              once.
            </p>
          )}
        </fieldset>
        <div className={dragging ? "dropzone active" : "dropzone"}>
          {paths.length === 0 ? (
            <p>{isMobile() ? "Add the files to send below." : "Drop files or folders here, or add them below."}</p>
          ) : (
            <ul className="files">
              {paths.map((p) => (
                <li key={p}>
                  <span title={p}>{baseName(p)}</span>
                  <button className="icon-button" aria-label={`Remove ${baseName(p)}`} onClick={() => setPaths(paths.filter((x) => x !== p))}>
                    ×
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="row">
          <button onClick={() => pick(false)}>Add files…</button>
          {!isMobile() && <button onClick={() => pick(true)}>Add a folder…</button>}
          {paths.length > 0 && <button onClick={() => setPaths([])}>Clear</button>}
        </div>
        <label>
          Note (optional, encrypted)
          <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} placeholder="What this is" />
        </label>
        {error && <p className="error">{error}</p>}
        <div className="row end">
          <button className="primary" onClick={send} disabled={busy || chosen.length === 0 || paths.length === 0}>
            {busy ? (
              <Spinner label="Preparing (hashing every file)…" />
            ) : chosen.length > 1 ? (
              `Send to ${chosen.length} devices`
            ) : (
              "Send"
            )}
          </button>
        </div>
      </div>
      <p className="muted small">
        Every file is hashed and listed in a manifest signed by this device. The other device checks every chunk and the whole
        file before saving it, and asks its user first unless they let this device save without asking.
      </p>
    </section>
  );
}
