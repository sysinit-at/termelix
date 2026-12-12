// The Phoenix endpoint serves assets from the origin root, including when a
// browser navigates directly to a nested client-side route. The desktop app's
// relative Vite base would resolve its bundles under the current URL instead.
import { readFileSync, statSync, writeFileSync } from "node:fs";
// npm ci skips lifecycle scripts. Apply the web terminal's IME fix explicitly.
import "./scripts/patch-xterm-android-ime.cjs";
import { build } from "vite";

const base = (process.env.VITE_BASE_PATH || "/").replace(/\/+$/, "") + "/";
await build({ base });

const entry = "dist/index.html";
const html = readFileSync(entry, "utf8");
const scripts = [...html.matchAll(/<script\b[^>]*\bsrc="([^"]+)"/g)];
if (!scripts.length) throw new Error("Missing SPA entry script");

for (const [, src] of scripts) {
  const file = src.slice(base.length);
  if (!src.startsWith(base) || !file.startsWith("assets/") || !statSync("dist/" + file).size) {
    throw new Error(`Invalid SPA entry script ${src}`);
  }
}

// Vite leaves the relative public icon and manifest links untouched.
const rooted = html.replace(/(<link\b[^>]*\bhref=")(?!(?:[a-z]+:|\/|#|\.\/))/gi, `$1${base}`);
writeFileSync(entry, rooted);
