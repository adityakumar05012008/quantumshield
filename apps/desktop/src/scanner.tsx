// Phones: reading a QR code with the camera. The camera's picture shows behind the page, which is
// transparent meanwhile, so the page keeps its own layer on top: a hint and a way out.
import { useEffect } from "react";
import { createPortal } from "react-dom";
import { cancel, checkPermissions, Format, requestPermissions, scan } from "@tauri-apps/plugin-barcode-scanner";
import { useBackClose } from "./back";

let reading = false;
let again: number[] = [];

/** Whether the app may use the camera. The first time, the phone asks the user. */
export async function cameraAllowed(): Promise<boolean> {
  return (await checkPermissions()) === "granted" || (await requestPermissions()) === "granted";
}

/** What the QR code says. Show `Scanner` meanwhile. Fails with "cancelled" after `closeCamera`. */
export async function readQr(): Promise<string> {
  again.forEach(clearTimeout);
  reading = true;
  try {
    const code = await scan({ formats: [Format.QRCode], windowed: true });
    return code.content.trim();
  } finally {
    reading = false;
  }
}

/** Closes the camera if `readQr` has it open. One that is still starting takes no notice and would
 * stay on, unseen, so this asks again later. */
export function closeCamera() {
  if (!reading) return;
  const close = () => void cancel().catch(() => {});
  close();
  again = [1, 2, 4, 7, 11].map((seconds) => window.setTimeout(close, seconds * 1000));
}

/** The layer over the camera's picture. */
export function Scanner() {
  useBackClose(closeCamera);
  useEffect(() => {
    document.documentElement.classList.add("scanning");
    return () => document.documentElement.classList.remove("scanning");
  }, []);
  return createPortal(
    <div className="scanner" role="dialog" aria-modal="true" aria-label="Scan an invitation">
      <div className="scanner-frame" aria-hidden="true" />
      <p>Point the camera at the QR code on the other device.</p>
      <button onClick={closeCamera}>Cancel</button>
    </div>,
    document.body,
  );
}
