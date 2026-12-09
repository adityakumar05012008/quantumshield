import { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { api, errorText, type TransferInfo } from "../api";
import { Progress, baseName, formatBytes, formatTime } from "../ui";

function stateText(t: TransferInfo): string {
  switch (t.state.kind) {
    case "waiting_for_peer":
      return "Waiting for the device to be reachable";
    case "offered":
      return "Waiting for the other device to accept";
    case "awaiting_decision":
      return "Waiting for your decision";
    case "running":
      return `${formatBytes(t.done_bytes)} of ${formatBytes(t.total_bytes)}`;
    case "completed":
      return "Complete: every file verified";
    case "failed":
      return `Stopped: ${t.state.reason}`;
  }
}

export function Transfers({ transfers, notify }: { transfers: TransferInfo[]; notify: (m: string, bad?: boolean) => void }) {
  const incoming = transfers.filter((t) => t.state.kind === "awaiting_decision");
  const rest = transfers.filter((t) => t.state.kind !== "awaiting_decision");
  return (
    <section>
      <h1>Transfers</h1>
      {transfers.length === 0 && (
        <div className="empty card">
          <h2>No transfers yet</h2>
          <p>Files you send or receive while the app is open appear here. The list is not kept after the app closes.</p>
        </div>
      )}
      {incoming.length > 0 && (
        <>
          <h2 className="subhead">Needs your decision</h2>
          <div className="list">
            {incoming.map((t) => (
              <Incoming key={t.id} t={t} notify={notify} />
            ))}
          </div>
        </>
      )}
      {rest.length > 0 && (
        <>
          {incoming.length > 0 && <h2 className="subhead">Other transfers</h2>}
          <div className="list">
            {rest.map((t) => (
              <TransferCard key={t.id} t={t} notify={notify} />
            ))}
          </div>
        </>
      )}
    </section>
  );
}

function Names({ t }: { t: TransferInfo }) {
  const shown = t.names.slice(0, 6);
  return (
    <p className="names">
      {shown.join(", ")}
      {t.names.length > shown.length && ` and ${t.names.length - shown.length} more`}
    </p>
  );
}

function Incoming({ t, notify }: { t: TransferInfo; notify: (m: string, bad?: boolean) => void }) {
  const [busy, setBusy] = useState(false);
  async function run(f: () => Promise<void>) {
    setBusy(true);
    try {
      await f();
    } catch (e) {
      notify(errorText(e), true);
    } finally {
      setBusy(false);
    }
  }
  async function acceptTo() {
    const dir = await open({ directory: true, multiple: false });
    if (typeof dir === "string") await run(() => api.accept(t.id, dir));
  }
  return (
    <article className="card transfer incoming">
      <div className="transfer-head">
        <h3>
          {t.peer_name} wants to send {t.files} file{t.files === 1 ? "" : "s"} ({formatBytes(t.total_bytes)})
        </h3>
        <span className="muted">{formatTime(t.created_ms)}</span>
      </div>
      <Names t={t} />
      {t.note && <p className="note">“{t.note}”</p>}
      <p className="muted small">Offer expires at {formatTime(t.expires_at)}. Files are checked before they are saved.</p>
      <div className="row">
        <button className="primary" disabled={busy} onClick={() => run(() => api.accept(t.id, null))}>
          Accept
        </button>
        <button disabled={busy} onClick={acceptTo}>
          Accept to folder…
        </button>
        <span className="spacer" />
        <button className="danger" disabled={busy} onClick={() => run(() => api.decline(t.id))}>
          Decline
        </button>
      </div>
    </article>
  );
}

function TransferCard({ t, notify }: { t: TransferInfo; notify: (m: string, bad?: boolean) => void }) {
  const active = t.state.kind === "running" || t.state.kind === "offered" || t.state.kind === "waiting_for_peer";
  const dir = t.direction === "send" ? `To ${t.peer_name}` : `From ${t.peer_name}`;
  const cls = `card transfer ${t.state.kind}`;
  return (
    <article className={cls}>
      <div className="transfer-head">
        <h3>
          {dir}: {t.files} file{t.files === 1 ? "" : "s"}, {formatBytes(t.total_bytes)}
        </h3>
        <span className="muted">{formatTime(t.created_ms)}</span>
      </div>
      <Names t={t} />
      {t.state.kind === "running" && <Progress value={t.done_bytes} max={t.total_bytes} />}
      <p className={t.state.kind === "failed" ? "state bad" : t.state.kind === "completed" ? "state good" : "state"}>{stateText(t)}</p>
      {t.direction === "receive" && t.received.length > 0 && (
        <details>
          <summary>
            {t.received.length} file{t.received.length === 1 ? "" : "s"} saved{t.dest ? ` in ${t.dest}` : ""}
          </summary>
          <ul className="received">
            {t.received.slice(0, 200).map((f) => (
              <li key={f.path}>
                <button className="link" onClick={() => revealItemInDir(f.path).catch((e) => notify(errorText(e), true))}>
                  {baseName(f.path)}
                </button>
                <span className="mono muted" title={`SHA-384 ${f.sha384}`}>
                  {f.sha384.slice(0, 16)}…
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {active && (
        <div className="row end">
          <button className="danger" onClick={() => api.cancel(t.id).catch((e) => notify(errorText(e), true))}>
            Cancel
          </button>
        </div>
      )}
    </article>
  );
}
