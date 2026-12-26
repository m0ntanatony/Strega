// Runs in the web image right after `npm ci` (see deploy/web/Dockerfile), from
// the folder that holds node_modules.
//
// vite's build runs native parts that npm installs as optional dependencies,
// one package per platform: lightningcss, @tailwindcss/oxide, rollup and
// esbuild. When the download of one of them fails, `npm ci` still ends well and
// prints nothing. The build then fails a step later ("Cannot find module
// '../lightningcss.linux-arm64-gnu.node'"), and Docker keeps the half-done
// install in its cache, so every later update fails the same way.
//
// Loading each tool here fails the step that installed it instead: the message
// names what is missing, and nothing is cached.

import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

// [name, what loads it]. esbuild looks for its binary on first use, not when
// it is loaded, so it is asked for a little work.
// lightningcss is loaded with require: when its part is missing, the error of
// an import() comes back a second time as an uncaught one, which ends the
// process before this script can say what happened.
const tools = [
  ["lightningcss", () => require("lightningcss")],
  ["@tailwindcss/oxide", () => import("@tailwindcss/oxide")],
  ["rollup", () => import("rollup")],
  ["esbuild", () => require("esbuild").transformSync("let a = 1")],
];

const missing = [];
for (const [name, load] of tools) {
  try {
    await load();
  } catch (err) {
    // The first sentence only: the rest of rollup's message says to delete the
    // lockfile, which is the last thing to do in a deployment's checkout.
    const reason = String(err?.message ?? err).split("\n")[0].replace(/\.\s.*$/, ".");
    missing.push(`  ${name}: ${reason}`);
  }
}

if (missing.length > 0) {
  console.error(
    [
      "The UI build's native parts did not all install:",
      ...missing,
      "npm leaves one out without a word when its download fails.",
      "Nothing was cached: run the update again.",
    ].join("\n"),
  );
  process.exit(1);
}
