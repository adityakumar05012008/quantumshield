import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { api, errorText, type PeerInfo } from "../api";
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
    const r = await open({ multiple: true, directory });
    if (r) add(Array.isArray(r) ? r : [r]);
  }

  async function send() {
    if (!target || paths.length === 0) return;
    setBusy(true);
    setError("");
    try {
      await api.send(target, paths, note);
      setPaths([]);
      setNote("");
      onSent();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  const peer = peers.find((p) => p.device_id === target);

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
        <label>
          To
          <select value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">Choose a device…</option>
            {peers.map((p) => (
              <option key={p.device_id} value={p.device_id}>
                {p.name} ({p.platform})
              </option>
            ))}
          </select>
        </label>
        {peer && (
          <p className="muted">
            <StatusDot connected={peer.connected} online={peer.online} />
            {!peer.online && " It will be sent when the device is reachable while this app is open."}
          </p>
        )}
        <div className={dragging ? "dropzone active" : "dropzone"}>
          {paths.length === 0 ? (
            <p>Drop files or folders here, or add them below.</p>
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
          <button onClick={() => pick(true)}>Add a folder…</button>
          {paths.length > 0 && <button onClick={() => setPaths([])}>Clear</button>}
        </div>
        <label>
          Note (optional, encrypted)
          <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} placeholder="What this is" />
        </label>
        {error && <p className="error">{error}</p>}
        <div className="row end">
          <button className="primary" onClick={send} disabled={busy || !target || paths.length === 0}>
            {busy ? <Spinner label="Preparing (hashing every file)…" /> : "Send"}
          </button>
        </div>
      </div>
      <p className="muted small">
        Every file is hashed and listed in a manifest signed by this device. The other device checks every chunk and the whole
        file before saving it, and asks its user before accepting.
      </p>
    </section>
  );
}
