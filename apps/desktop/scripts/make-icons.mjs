// Draws QuantumShield's logo and makes every icon file from it.
//
//     node scripts/make-icons.mjs        (in apps/desktop, on a Mac)
//
// Run it by hand after changing the drawing and commit what it wrote: builds use the files, not
// this script. It needs `npm ci` to have been run (the Tauri tool turns SVG into PNG) and
// macOS's iconutil. It downloads nothing.
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const desktop = join(dirname(fileURLToPath(import.meta.url)), "..");
const website = join(desktop, "../../website");
const icons = join(desktop, "src-tauri/icons");
const ios = join(desktop, "src-tauri/gen/apple/Assets.xcassets/AppIcon.appiconset");
const android = join(desktop, "src-tauri/gen/android/app/src/main/res");

// The logo: the outline of a shield, drawn as two hooks with two equal gaps. Black and white
// only. Units: a square of 96, with the middle of the drawing at (48, 48.5).
const regular = {
  width: 8,
  paths: [
    "M59 20H33A9 9 0 0 0 24 29V45C24 51.3 25.9 56.7 29.1 61.4",
    "M72 27.5V45C72 60 61 70 48 77C45.1 75.5 42.4 73.8 39.8 71.9",
  ],
};
// The same with a heavier line and wider gaps, which up to 32 pixels would otherwise blur.
const small = {
  width: 10.5,
  paths: [
    "M56 20H33A9 9 0 0 0 24 29V45C24 50.3 25.4 55 27.7 59.1",
    "M72 29.3V45C72 60 61 70 48 77C45.4 75.6 42.9 74.1 40.5 72.4",
  ],
};
const BLACK = "#000000";
const WHITE = "#ffffff";
/** The logo's size on its black tile. */
const ON_TILE = 0.92;

const round = (n) => String(Math.round(n * 100) / 100);

/** A square with Apple's corners (radius 22.5 % of its side), `inset` units from the edges. */
function tile(inset) {
  const [a, b] = [inset, 96 - inset];
  const r = 0.225 * (b - a);
  const corner = [
    [1.528665, 0], [1.088493, 0], [0.868407, 0], [0.631494, 0.074911], [0.372824, 0.16906],
    [0.16906, 0.372824], [0.074911, 0.631494], [0, 0.868407], [0, 1.088493], [0, 1.528665],
  ];
  const sides = [
    (u, v) => [b - u * r, a + v * r],
    (u, v) => [b - v * r, b - u * r],
    (u, v) => [a + u * r, b - v * r],
    (u, v) => [a + v * r, a + u * r],
  ];
  const d = sides.map((at) => {
    const [first, ...rest] = corner.map(([u, v]) => at(u, v).map(round).join(" "));
    return `${first}C${rest.join(" ")}`;
  });
  return `<path fill="${BLACK}" d="M${d.join("L")}Z"/>`;
}

/** The logo in `color`, `scale` times its size, centred on (48, `y`). */
function mark(drawing, color, scale, y) {
  const [dx, dy] = [48 - 48 * scale, y - 48.5 * scale].map(round);
  const paths = drawing.paths.map((d) => `<path d="${d}"/>`).join("");
  return (
    `<g fill="none" stroke="${color}" stroke-width="${drawing.width}" stroke-linecap="round" ` +
    `stroke-linejoin="round" transform="translate(${dx} ${dy}) scale(${round(scale)})">${paths}</g>`
  );
}

const svg = (body, viewBox = "0 0 96 96") =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${viewBox}">${body}</svg>\n`;

/** White on a black tile that is `inset` units from the edges (a little low, which looks centred). */
function onTile(drawing, inset) {
  const size = (96 - 2 * inset) / 96;
  return svg(tile(inset) + mark(drawing, WHITE, (drawing === small ? 1.02 : ON_TILE) * size, 48 + 0.8 * size));
}

const work = mkdtempSync(join(tmpdir(), "qs-icons-"));
let count = 0;

/** Turns an SVG into square PNGs; returns the file for a size. */
function png(source, sizes) {
  const dir = join(work, String(count++));
  mkdirSync(dir);
  writeFileSync(join(dir, "in.svg"), source);
  const wanted = sizes.flatMap((s) => ["--png", String(s)]);
  execFileSync("npx", ["tauri", "icon", join(dir, "in.svg"), "--output", dir, ...wanted], { cwd: desktop, stdio: "pipe" });
  return (size) => join(dir, `${size}x${size}.png`);
}

/** As `png`, with the heavier drawing for the small sizes. */
function tiles(inset, sizes) {
  const [few, many] = [sizes.filter((s) => s <= 32), sizes.filter((s) => s > 32)];
  const smallFile = few.length ? png(onTile(small, inset), few) : undefined;
  const largeFile = many.length ? png(onTile(regular, inset), many) : undefined;
  return (size) => (size <= 32 ? smallFile(size) : largeFile(size));
}

/** A Windows .ico file holding PNG pictures. */
function ico(files) {
  const pictures = files.map(([size, file]) => [size, readFileSync(file)]);
  const head = Buffer.alloc(6 + 16 * pictures.length);
  head.writeUInt16LE(1, 2);
  head.writeUInt16LE(pictures.length, 4);
  let offset = head.length;
  pictures.forEach(([size, data], i) => {
    const at = 6 + 16 * i;
    head.writeUInt8(size % 256, at); // 0 means 256
    head.writeUInt8(size % 256, at + 1);
    head.writeUInt16LE(1, at + 4);
    head.writeUInt16LE(32, at + 6);
    head.writeUInt32LE(data.length, at + 8);
    head.writeUInt32LE(offset, at + 12);
    offset += data.length;
  });
  return Buffer.concat([head, ...pictures.map(([, data]) => data)]);
}

try {
  // macOS: Apple's frame, a tile of 824 in a picture of 1024.
  const mac = tiles((96 * 100) / 1024, [16, 32, 64, 128, 256, 512, 1024]);
  const iconset = join(work, "icon.iconset");
  mkdirSync(iconset);
  for (const s of [16, 32, 128, 256, 512]) {
    cpSync(mac(s), join(iconset, `icon_${s}x${s}.png`));
    cpSync(mac(2 * s), join(iconset, `icon_${s}x${s}@2x.png`));
  }
  execFileSync("iconutil", ["--convert", "icns", "--output", join(icons, "icon.icns"), iconset]);

  // The menu bar: a picture 22 points high, two pixels each, with the logo 15 points high, like
  // the system's own symbols. macOS colours it.
  const menu = png(svg(mark(regular, BLACK, 1, 48)), [44]);
  cpSync(menu(44), join(icons, "tray-template.png"));

  // Windows, Linux and the website: the tile fills the picture.
  const store = [30, 44, 71, 89, 107, 142, 150, 284, 310];
  const full = tiles(0, [16, 24, 32, 48, 50, 64, 128, 256, 512, ...store]);
  for (const s of [32, 64, 128]) cpSync(full(s), join(icons, `${s}x${s}.png`));
  cpSync(full(256), join(icons, "128x128@2x.png"));
  cpSync(full(512), join(icons, "icon.png"));
  for (const s of store) cpSync(full(s), join(icons, `Square${s}x${s}Logo.png`));
  cpSync(full(50), join(icons, "StoreLogo.png"));
  writeFileSync(join(icons, "icon.ico"), ico([16, 24, 32, 48, 64, 256].map((s) => [s, full(s)])));
  cpSync(full(256), join(website, "icon.png"));
  writeFileSync(join(website, "img/logo.svg"), onTile(regular, 0));

  // iOS: a full square without transparency; the system rounds it.
  const square = svg(`<path fill="${BLACK}" d="M0 0H96V96H0Z"/>${mark(regular, WHITE, ON_TILE, 48.8)}`);
  writeFileSync(join(work, "ios.svg"), square);
  const out = join(work, "all");
  execFileSync("npx", ["tauri", "icon", join(work, "ios.svg"), "--output", out, "--ios-color", BLACK], { cwd: desktop, stdio: "pipe" });
  cpSync(join(out, "ios"), ios, { recursive: true });

  // Android draws these itself, at any size.
  const vector = (size, view, scale, y, comment) => {
    const [dx, dy] = [view / 2 - 48 * scale, y - 48.5 * scale].map(round);
    const paths = regular.paths.map(
      (d) => `        <path
            android:pathData="${d}"
            android:strokeColor="#FFFFFFFF"
            android:strokeWidth="${regular.width}"
            android:strokeLineCap="round"
            android:strokeLineJoin="round" />
`,
    );
    return `<?xml version="1.0" encoding="utf-8"?>
<!-- ${comment} Made by apps/desktop/scripts/make-icons.mjs. -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="${size}dp"
    android:height="${size}dp"
    android:viewportWidth="${view}"
    android:viewportHeight="${view}">
    <group
        android:scaleX="${round(scale)}"
        android:scaleY="${round(scale)}"
        android:translateX="${dx}"
        android:translateY="${dy}">
${paths.join("")}    </group>
</vector>
`;
  };
  // The launcher shows the middle 72 of the picture's 108 units, cut to its own shape.
  const launcher = "The logo on the launcher's black ground, and alone as the themed icon.";
  writeFileSync(join(android, "drawable/ic_launcher_logo.xml"), vector(108, 108, 0.66, 54.5, launcher));
  const notification = "The logo in the status bar. Android uses only its shape.";
  writeFileSync(join(android, "drawable/ic_notification.xml"), vector(24, 76, 1, 38, notification));

  // The app and the website's pages carry the drawing in their own code.
  for (const file of [join(desktop, "src/ui.tsx"), join(website, "index.html"), join(website, "privacy.html")]) {
    const text = readFileSync(file, "utf8");
    if (!regular.paths.every((d) => text.includes(d))) console.warn(`${file} has another drawing: update it by hand`);
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
