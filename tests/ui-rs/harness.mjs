// Starts `asn-blocker demo` (built with --features demo) and a browser; shared by all UI tests.
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { chromium } from "playwright";

const here = dirname(fileURLToPath(import.meta.url));
const axeSource = readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");
export const ARTIFACTS = join(here, "artifacts");
export const PASSWORD = "demo-password-1";
export const THEMES = ["light", "dark", "oled"];
export const PAGES = [
  "/", "/rules/networks", "/rules/allow", "/rules/allow/vpn/nordvpn", "/attackers", "/watched", "/runs", "/runs/1", "/log",
  "/settings", "/settings/crowdsec", "/settings/notifications", "/settings/data", "/settings/access",
];

function binary() {
  const found = [process.env.ASNB_BIN, join(here, "../../target/debug/asn-blocker"), join(here, "../../target/release/asn-blocker")]
    .filter(Boolean).find((p) => existsSync(p));
  if (!found) throw new Error("build the demo first: cargo build -p asn-blocker --features demo");
  return found;
}

const freePort = () => new Promise((resolve) => {
  const s = createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

export async function start({ env = {} } = {}) {
  const port = await freePort(), base = `http://127.0.0.1:${port}`;
  const proc = spawn(binary(), ["demo", "--data", mkdtempSync(join(tmpdir(), "asnb-ui-")), "--port", String(port)],
    { stdio: ["ignore", "inherit", "inherit"], env: { ...process.env, ...env } });
  for (let i = 0; ; i++) {
    try { if ((await fetch(base + "/healthz")).ok) break; } catch { /* not up yet */ }
    if (i > 300 || proc.exitCode !== null) throw new Error("demo server did not start");
    await new Promise((r) => setTimeout(r, 100));
  }
  const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {});
  const login = await browser.newContext();
  const lp = await login.newPage();
  await lp.goto(base + "/login");
  await lp.fill("input[name=username]", "admin");
  await lp.fill("input[name=password]", PASSWORD);
  await Promise.all([lp.waitForURL((u) => !u.pathname.startsWith("/login")), lp.click("button[type=submit]")]);
  const storageState = await login.storageState();
  await login.close();
  mkdirSync(ARTIFACTS, { recursive: true });
  const cookie = storageState.cookies.map((c) => `${c.name}=${c.value}`).join("; ");
  return {
    base, browser,
    // A signed-in page; errors (exceptions, console errors) are collected in page.errors
    async page(opts = {}) {
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, storageState, ...opts });
      const p = await ctx.newPage();
      p.errors = [];
      p.on("pageerror", (e) => p.errors.push(e.message));
      p.on("console", (m) => m.type() === "error" && p.errors.push(m.text()));
      return p;
    },
    // A plain GET with the session cookie, for facts the page does not show
    async get(path) { return (await fetch(base + path, { headers: { Cookie: cookie } })).text(); },
    async stop() { await browser.close(); proc.kill(); },
  };
}

// Opens a page and waits until it has rendered and its entrance animations are over.
export async function open(p, base, path, theme) {
  if (theme) await p.addInitScript((t) => localStorage.setItem("asnb-theme", t), theme);
  await p.goto(base + path);
  await p.waitForSelector("#main h1");
  await p.waitForTimeout(400);
}

export async function axe(p) {
  await p.addScriptTag({ content: axeSource });
  return p.evaluate(async () => (await window.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa", "best-practice"] }))
    .violations.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(", ")}`));
}
