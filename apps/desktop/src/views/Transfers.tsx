import { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { api, errorText, type TransferInfo } from "../api";
import { isMobile, osName, shownFolder } from "../platform";
import { Modal, Progress, baseName, formatBytes, formatWhen } from "../ui";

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

const finished = (t: TransferInfo) => t.state.kind === "completed" || t.state.kind === "failed";

export function Transfers({
  transfers,
  notify,
  onCleared,
}: {
  transfers: TransferInfo[];
  notify: (m: string, bad?: boolean) => void;
  onCleared: () => void;
}) {
  const [confirmClear, setConfirmClear] = useState(false);
  const incoming = transfers.filter((t) => t.state.kind === "awaiting_decision");
  const active = transfers.filter((t) => t.state.kind !== "awaiting_decision" && !finished(t));
  const history = transfers.filter(finished).sort((a, b) => b.updated_ms - a.updated_ms);
  async function clear() {
    try {
      await api.clearHistory();
      notify("Transfer history cleared.");
      onCleared();
    } catch (e) {
      notify(errorText(e), true);
    } finally {
      setConfirmClear(false);
    }
  }
  return (
    <section>
      <h1>Transfers</h1>
      {transfers.length === 0 && (
        <div className="empty card">
          <h2>No transfers yet</h2>
          <p>
            Files you send or receive appear here. Finished transfers are kept in a history that is encrypted on this
            device; you can clear it at any time.
          </p>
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
      {active.length > 0 && (
        <>
          <h2 className="subhead">In progress</h2>
          <div className="list">
            {active.map((t) => (
              <TransferCard key={t.id} t={t} notify={notify} />
            ))}
          </div>
        </>
      )}
      {history.length > 0 && (
        <>
          <div className="subhead-row">
            <h2 className="subhead">History</h2>
            <button onClick={() => setConfirmClear(true)}>Clear history…</button>
          </div>
          <div className="list">
            {history.map((t) => (
              <TransferCard key={t.id} t={t} notify={notify} />
            ))}
          </div>
        </>
      )}
      {confirmClear && (
        <Modal title="Clear the transfer history?" onClose={() => setConfirmClear(false)}>
          <p>
            This removes the {history.length} finished transfer{history.length === 1 ? "" : "s"} listed here from this
            device's encrypted history. Files you received stay where they were saved.
          </p>
          <div className="row end">
            <button onClick={() => setConfirmClear(false)}>Keep it</button>
            <button className="danger" onClick={clear}>
              Clear history
            </button>
          </div>
        </Modal>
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

/** What the operating system itself does before a received program runs. */
function osCheck(): string {
  switch (osName()) {
    case "macOS":
      return "Received files are never executable, and macOS asks before opening anything downloaded.";
    case "Windows":
      return "Received files are marked as downloaded, so Windows warns before running them.";
    case "Android":
      return "Android asks before installing an app, and only if you allow installs from this source.";
    case "iOS":
      return "Received files are never executable. iOS does not install apps from files, and installs a configuration profile only after you confirm it in Settings.";
    default:
      return "Received files are never executable.";
  }
}

/** Apps, installers and scripts in an offer: they can run programs when opened. */
function Runnable({ t }: { t: TransferInfo }) {
  const n = t.runnable_count;
  const it = n === 1 ? "It" : "They";
  // iOS runs no programs from files; the risk is opening them later on a computer.
  const runs =
    osName() === "iOS"
      ? `${it} could run programs if opened on a computer.`
      : `${it} can run programs on this ${isMobile() ? "phone" : "computer"} when opened.`;
  const more = n - t.runnable.length;
  return (
    <div className="notice" role="note">
      <p>
        <strong>
          This offer includes {n === 1 ? "an app or script" : `${n} apps or scripts`}: {t.runnable.join(", ")}
          {more > 0 && ` and ${more} more`}.
        </strong>
      </p>
      <p>
        {runs} Accept only if you expected {n === 1 ? "it" : "them"} from {t.peer_name}. {osCheck()}
      </p>
    </div>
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
        <span className="muted">{formatWhen(t.created_ms)}</span>
      </div>
      <Names t={t} />
      {t.runnable_count > 0 && <Runnable t={t} />}
      {t.note && <p className="note">“{t.note}”</p>}
      <p className="muted small">Offer expires {formatWhen(t.expires_at)}. Files are checked before they are saved.</p>
      <div className="row">
        <button className="primary" disabled={busy} onClick={() => run(() => api.accept(t.id, null))}>
          Accept
        </button>
        {!isMobile() && (
          <button disabled={busy} onClick={acceptTo}>
            Accept to folder…
          </button>
        )}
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
        <span className="muted">{formatWhen(finished(t) ? t.updated_ms : t.created_ms)}</span>
      </div>
      <Names t={t} />
      {t.note && <p className="note">“{t.note}”</p>}
      {t.state.kind === "running" && <Progress value={t.done_bytes} max={t.total_bytes} />}
      <p className={t.state.kind === "failed" ? "state bad" : t.state.kind === "completed" ? "state good" : "state"}>{stateText(t)}</p>
      {t.direction === "receive" && t.received.length > 0 && (
        <details>
          <summary>
            {t.files} file{t.files === 1 ? "" : "s"} saved{t.dest ? ` in ${shownFolder(t.dest)}` : ""}. Each matched the SHA-384
            hash signed by {t.peer_name}
            {t.received.length < t.files ? ` (first ${t.received.length} listed)` : ""}.
          </summary>
          <ul className="received">
            {t.received.slice(0, 200).map((f) => (
              <li key={f.path}>
                {isMobile() ? (
                  // Phones: no folder to reveal; the Files app shows the received files.
                  <span>{baseName(f.path)}</span>
                ) : (
                  <button className="link" onClick={() => revealItemInDir(f.path).catch((e) => notify(errorText(e), true))}>
                    {baseName(f.path)}
                  </button>
                )}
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
