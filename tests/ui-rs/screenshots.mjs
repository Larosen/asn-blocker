// The README screenshots, taken from the offline demo (example data only): npm run screenshots
import { mkdirSync, readdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { open, start } from "./harness.mjs";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "docs", "screenshots");
const PAGES = [
  ["overview", "/"],
  ["networks", "/rules/networks"],
  ["allow-protect", "/rules/allow"],
  ["attackers", "/attackers"],
  ["run", "/runs/1"],
  ["settings", "/settings"],
];
const h = await start();
try {
  mkdirSync(OUT, { recursive: true });
  for (const f of readdirSync(OUT)) if (f.endsWith(".png")) rmSync(join(OUT, f));
  // the demo leaves one rule change unapplied; apply it so the apply bar does not cover the pictures
  const p0 = await h.page();
  await open(p0, h.base, "/runs");
  await p0.click("text=Apply now");
  await p0.click("#dialog button.solid");
  await p0.waitForSelector("#apply-bar .apply-bar[data-pending=false][data-running=false]", { state: "attached", timeout: 30000 });
  await p0.context().close();
  for (const theme of ["light", "dark"]) {
    for (const [name, path] of PAGES) {
      const p = await h.page({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2, colorScheme: theme });
      await open(p, h.base, path, theme);
      if (name === "overview") await p.waitForTimeout(1200);   // the map
      await p.screenshot({ path: join(OUT, `${name}-${theme}.png`) });
      if (p.errors.length) throw new Error(`${name}: ${p.errors.join("; ")}`);
      await p.context().close();
    }
  }
} finally {
  await h.stop();
}
