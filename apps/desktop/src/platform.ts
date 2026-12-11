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
 * "Download/QuantumShield": what the Files app shows under the phone's storage. On iOS the app's
 * Documents folder is what the Files app shows as On My iPhone › QuantumShield. */
export function shownFolder(path: string): string {
  if (os === "android") return path.replace(/^\/storage\/emulated\/\d+\//, "");
  if (os === "ios") {
    const at = path.lastIndexOf("/Documents");
    if (at >= 0) {
      // An iPad's web view says "Macintosh" in its user agent; an iPhone's says "iPhone".
      const device = navigator.userAgent.includes("iPhone") ? "iPhone" : "iPad";
      const rest = path.slice(at + "/Documents".length).split("/").filter(Boolean);
      return ["Files", `On My ${device}`, "QuantumShield", ...rest].join(" › ");
    }
  }
  return path;
}
