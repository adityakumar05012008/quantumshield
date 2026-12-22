import { useEffect, useRef, type ReactNode } from "react";
import { useBackClose } from "./back";

export function formatBytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return i === 0 ? `${n} B` : `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function formatTime(ms: number): string {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/** The time for today, otherwise the date and time. */
export function formatWhen(ms: number): string {
  const d = new Date(ms);
  if (d.toDateString() === new Date().toDateString()) return formatTime(ms);
  return d.toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function formatDate(seconds: number): string {
  return new Date(seconds * 1000).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" });
}

/** The last path component, for either separator. */
export function baseName(p: string): string {
  const parts = p.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] ?? p;
}

/** The logo, black or white after the theme. scripts/make-icons.mjs has the same drawing. */
export function Logo({ height }: { height: number }) {
  return (
    <svg className="logo" width={(height * 56) / 65} height={height} viewBox="20 16 56 65" aria-hidden="true">
      <path d="M59 20H33A9 9 0 0 0 24 29V45C24 51.3 25.9 56.7 29.1 61.4" />
      <path d="M72 27.5V45C72 60 61 70 48 77C45.1 75.5 42.4 73.8 39.8 71.9" />
    </svg>
  );
}

/** A fingerprint as a grid of 5-digit groups, easy to compare aloud. */
export function Fingerprint({ value, large }: { value: string; large?: boolean }) {
  const groups = value.split(/\s+/).filter(Boolean);
  return (
    <div className={large ? "fingerprint large" : "fingerprint"} aria-label={`Fingerprint ${value}`}>
      {groups.map((g, i) => (
        <span key={i}>{g}</span>
      ))}
    </div>
  );
}

const ignoreBack = () => {};

export function Modal({
  title,
  children,
  onClose,
  wide,
}: {
  title: string;
  children: ReactNode;
  onClose?: () => void;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const close = useRef(onClose);
  close.current = onClose;
  // A dialog that needs an answer (no close button) ignores Back, so it cannot quit the app.
  useBackClose(onClose ?? ignoreBack);
  // Once, when it opens: focus the dialog, unless a field in it already took focus (autoFocus).
  // Not again on later renders, which would pull focus out of the field being typed in.
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.contains(document.activeElement)) dialog.focus();
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") close.current?.();
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  return (
    <div className="backdrop">
      <div className={wide ? "modal wide" : "modal"} role="dialog" aria-modal="true" aria-label={title} tabIndex={-1} ref={ref}>
        <div className="modal-head">
          <h2>{title}</h2>
          {onClose && (
            <button className="icon-button" onClick={onClose} aria-label="Close">
              ×
            </button>
          )}
        </div>
        {children}
      </div>
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <span className="spinner-wrap">
      <span className="spinner" aria-hidden="true" />
      {label && <span>{label}</span>}
    </span>
  );
}

export function StatusDot({ connected, online }: { connected: boolean; online: boolean }) {
  const cls = connected ? "dot connected" : online ? "dot online" : "dot offline";
  const label = connected ? "Connected" : online ? "On this network" : "Not seen";
  return (
    <span className="status">
      <span className={cls} aria-hidden="true" />
      {label}
    </span>
  );
}

/** A progress bar whose width is set through the CSSOM (allowed by the strict CSP). */
export function Progress({ value, max }: { value: number; max: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const pct = max > 0 ? Math.min(100, (value / max) * 100) : 0;
  useEffect(() => {
    ref.current?.style.setProperty("width", `${pct}%`);
  }, [pct]);
  return (
    <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)}>
      <div className="progress-fill" ref={ref} />
    </div>
  );
}

/** A QR code from the Rust side's modules (row by row, 1 dark), with the 4-module quiet zone that
 * scanners need. Drawn as one SVG path: no image, nothing for the content security policy. */
export function QrCode({ size, modules, label }: { size: number; modules: number[]; label: string }) {
  const quiet = 4;
  let d = "";
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (modules[y * size + x]) d += `M${x + quiet} ${y + quiet}h1v1h-1z`;
    }
  }
  const side = size + 2 * quiet;
  return (
    <svg className="qr" viewBox={`0 0 ${side} ${side}`} role="img" aria-label={label} shapeRendering="crispEdges">
      <rect width={side} height={side} fill="#fff" />
      <path d={d} fill="#000" />
    </svg>
  );
}
