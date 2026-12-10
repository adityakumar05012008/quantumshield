// The operating system the app runs on, as the Rust side reports it (std::env::consts::OS). Set
// once from the first status call, before any screen that depends on it is shown.

let os = "macos";

export function setPlatform(name: string) {
  os = name;
  const root = document.documentElement;
  root.dataset.platform = name;
  root.classList.toggle("mobile", isMobile());
}

/** The operating system's name as people know it, for messages. */
export function osName(): string {
  return ({ macos: "macOS", windows: "Windows", linux: "Linux", android: "Android", ios: "iOS" } as Record<string, string>)[os] ?? os;
}

/** Android or iOS: no folders to pick or reveal, files come from the system picker, and the
 * camera can scan an invitation. */
export function isMobile(): boolean {
  return os === "android" || os === "ios";
}

/** A folder as people find it. On Android, "/storage/emulated/0/Download/QuantumShield" is
 * "Download/QuantumShield": what the Files app shows under the phone's storage. */
export function shownFolder(path: string): string {
  return os === "android" ? path.replace(/^\/storage\/emulated\/\d+\//, "") : path;
}
