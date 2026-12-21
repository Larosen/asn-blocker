// Key flows, the way a user clicks through them
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { open, start } from "./harness.mjs";

let h;
before(async () => { h = await start(); });
after(async () => { await h?.stop(); });

test("search an ASN and add it as a rule", async () => {
  const p = await h.page();
  await open(p, h.base, "/rules/networks");
  await p.fill("#asn-search", "bulletproof");
  await p.click("#hits button[aria-label='Block AS64507']");
  await p.waitForSelector("#rules tr:has-text('AS64507')");
  assert.equal(await p.getAttribute("#rules button[aria-label='Block AS64507']", "aria-pressed"), "true");
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("a rule keeps its lifetime when its action changes, and the note is saved", async () => {
  const p = await h.page();
  await open(p, h.base, "/rules/networks");
  await p.selectOption("select[aria-label='Expires for AS64501']", "30");
  await p.waitForSelector("#toasts .toast");
  await p.click("button[aria-label='Captcha AS64501']");
  await p.waitForSelector("button[aria-label='Captcha AS64501'][aria-pressed=true]");
  await p.fill("input[aria-label='Note for AS64501']", "partner traffic");
  await p.press("input[aria-label='Note for AS64501']", "Tab");
  await p.waitForTimeout(500);
  await p.reload();
  assert.equal(await p.getAttribute("button[aria-label='Captcha AS64501']", "aria-pressed"), "true");
  assert.equal(await p.inputValue("input[aria-label='Note for AS64501']"), "partner traffic");
  const exp = await p.locator("select[aria-label='Expires for AS64501'] option:checked").textContent();
  assert.match(exp, /29 d|30 d|in 3\d d/);
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("remove a rule and take it back", async () => {
  const p = await h.page();
  await open(p, h.base, "/rules/networks");
  await p.click("button[aria-label='Remove AS64503 EXAMPLE-TRANSIT']");
  await p.waitForSelector("#rules tr:has-text('AS64503')", { state: "detached" });
  await p.click("#toasts .toast button:has-text('Undo')");
  await p.waitForSelector("#rules tr:has-text('AS64503')");
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("arrow keys move between the rows of a table", async () => {
  const p = await h.page();
  await open(p, h.base, "/rules/networks");
  await p.focus("input[aria-label='Note for AS64500']");
  await p.keyboard.press("ArrowDown");
  assert.equal(await p.evaluate(() => document.activeElement.getAttribute("aria-label")), "Note for AS64501");
  await p.keyboard.press("ArrowUp");
  assert.equal(await p.evaluate(() => document.activeElement.getAttribute("aria-label")), "Note for AS64500");
  await p.context().close();
});

test("after a link to another page the focus is on its heading", async () => {
  const p = await h.page();
  await open(p, h.base, "/");
  await p.click("nav.side >> text=Runs");
  await p.waitForSelector("#main h1:has-text('Runs')");
  await p.waitForFunction(() => document.activeElement?.tagName === "H1");
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("the theme switch applies at once and is kept", async () => {
  const p = await h.page();
  await open(p, h.base, "/");
  await p.selectOption("#theme", "oled");
  assert.equal(await p.evaluate(() => document.documentElement.dataset.theme), "oled");
  await p.goto(h.base + "/runs");
  assert.equal(await p.evaluate(() => document.documentElement.dataset.theme), "oled");
  assert.equal(await p.inputValue("#theme"), "oled");
  await p.context().close();
});

test("command palette: jump to a page, then check an IP", async () => {
  const p = await h.page();
  await open(p, h.base, "/");
  await p.keyboard.press("Control+k");
  assert.equal(await p.evaluate(() => document.activeElement.id), "cmdk-input");
  await p.keyboard.type("runs");
  await p.keyboard.press("Enter");
  await p.waitForURL("**/runs");
  await p.keyboard.press("Control+k");
  await p.keyboard.type("203.0.113.10");
  await p.waitForSelector("#cmdk [aria-selected=true]:has-text('Check IP 203.0.113.10')");
  await p.keyboard.press("Enter");
  await p.waitForSelector("#dialog dialog[open]");
  assert.match(await p.textContent("#dlg-title"), /203\.0\.113\.10/);
  await p.waitForFunction(() => document.activeElement?.textContent === "Close", null, { timeout: 2000 });
  await p.keyboard.press("Escape");
  await p.waitForSelector("#dialog dialog", { state: "detached" });
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("Check IP explains which rule decides, and adds a rule from the dialog", async () => {
  const p = await h.page();
  await open(p, h.base, "/");
  const net = (await h.get("/runs/1/changes.txt")).split("\n").map((l) => l.match(/\d+\.\d+\.\d+\.\d+\/\d+/)?.[0]).find(Boolean);
  assert.ok(net, "the first run lists ranges");
  const ip = net.split("/")[0].replace(/\.0$/, ".1");
  await p.click(".palette-open");
  await p.keyboard.type(ip);
  await p.keyboard.press("Enter");
  await p.waitForSelector("#dialog dialog[open] tr.wins");
  assert.equal(await p.locator("#dialog tr.wins").count(), 1);
  assert.match(await p.textContent("#dialog"), /decides/);
  await p.click("#dialog button:has-text('Watch this IP')");
  await p.waitForSelector("#toasts .toast:has-text('is watched')");
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("allow & protect: switch the protection of an ASN", async () => {
  const p = await h.page();
  await open(p, h.base, "/rules/allow");
  await p.click("button[aria-pressed=false]:has-text('Never blocked')");
  await p.waitForSelector("#allow [aria-label='Protection of AS64504'] button[aria-pressed=true]:has-text('Never blocked')");
  await p.click("#toasts .toast button:has-text('Undo')");
  await p.waitForSelector("#allow [aria-label='Protection of AS64504'] button[aria-pressed=true]:has-text('At most captcha')");
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("attackers: a recommended network becomes a rule", async () => {
  const p = await h.page();
  await open(p, h.base, "/attackers");
  await p.click("button[aria-label='Block AS64508']");
  await p.waitForSelector("#toasts .toast");
  await p.waitForSelector("button[aria-label='Block AS64508']", { state: "detached" });
  await open(p, h.base, "/rules/networks");
  assert.equal(await p.locator("#rules tr:has-text('AS64508')").count(), 1);
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("VPN providers: filter the countries, toggle a continent, the count follows", async () => {
  const p = await h.page();
  await open(p, h.base, "/rules/allow/vpn/mullvad");
  await p.waitForSelector("form#vpn-countries .vpn-filter input");
  const before = await p.textContent("#vpn-countries [role=status]");
  assert.match(before, /^\d+ selected$/);
  await p.fill(".vpn-filter input", "united");
  assert.equal(await p.locator("#vpn-countries .countries label:visible").count(), 1);
  await p.fill(".vpn-filter input", "");
  await p.click("fieldset.continent >> nth=0 >> button:has-text('Toggle all')");
  assert.notEqual(await p.textContent("#vpn-countries [role=status]"), before);
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("the palette finds a network, and the add search opens with it", async () => {
  const p = await h.page();
  await open(p, h.base, "/runs");
  await p.keyboard.press("Control+k");
  await p.keyboard.type("example-cdn");
  await p.waitForSelector("#cmdk [aria-selected=true]:has-text('AS64509')");
  await p.keyboard.press("Enter");
  await p.waitForURL("**/rules/networks?add=AS64509");
  await p.waitForSelector("#hits button[aria-label='Block AS64509']");
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("the number of rules in the navigation follows a change", async () => {
  const p = await h.page();
  await open(p, h.base, "/rules/networks");
  const count = () => p.evaluate(() => parseInt(document.querySelector("#nav-networks .count").textContent, 10));
  const before = await count();
  await p.click("button[aria-label='Remove AS64502 EXAMPLE-VPS']");
  await p.waitForFunction((n) => parseInt(document.querySelector("#nav-networks .count").textContent, 10) === n - 1, before);
  await p.click("#toasts .toast button:has-text('Undo')");
  await p.waitForFunction((n) => parseInt(document.querySelector("#nav-networks .count").textContent, 10) === n, before);
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("the map opens a tile, narrows it down and goes back, by pointer and by keyboard", async () => {
  const p = await h.page();
  await open(p, h.base, "/");
  const net = (await h.get("/ranges/ban.txt")).split("\n").find((l) => /^\d+\.\d+\.\d+\.\d+\//.test(l));
  const [first, second] = net.split(".").map(Number);
  const box = await p.locator("#map").boundingBox();
  // clicks the tile of a number 0-255 on the Hilbert curve
  const pick = async (n) => {
    let [x, y, t] = [0, 0, n];
    for (let s = 1; s < 16; s *= 2) {
      const rx = 1 & (t >> 1), ry = 1 & (t ^ rx);
      if (ry === 0) { if (rx === 1) { x = s - 1 - x; y = s - 1 - y; } [x, y] = [y, x]; }
      x += s * rx; y += s * ry; t >>= 2;
    }
    await p.mouse.click(box.x + ((x + 0.5) / 16) * box.width, box.y + ((y + 0.5) / 16) * box.height);
  };
  await pick(first);
  await p.waitForSelector(`#cell h2:has-text('${first}.0.0.0/8')`);
  await p.waitForSelector(`#cell li:has-text('${net}')`);
  assert.equal(await p.locator(".summary").isVisible(), false);
  await p.waitForTimeout(300);
  await pick(second);
  await p.waitForSelector(`#cell h2:has-text('${first}.${second}.0.0/16')`);
  assert.match(await p.textContent("#readout"), new RegExp(`^${first}\\.${second}\\.0\\.0/16: .* blocked`));
  await p.click(`#cell li:has-text('${net}') button`);
  await p.waitForSelector("#dialog dialog[open] tr.wins");
  await p.keyboard.press("Escape");
  await p.click("#cell button:has-text('Show all networks')");
  await p.waitForSelector(".summary", { state: "visible" });
  assert.match(await p.textContent("#readout"), new RegExp(`^${first}\\.0\\.0\\.0/8: `));
  await p.keyboard.press("Enter");
  await p.waitForSelector(`#cell h2:has-text('${first}.0.0.0/8')`);
  await p.keyboard.press("Escape");
  await p.waitForSelector(".summary", { state: "visible" });
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("the list of attacking IPs opens beside the table; Escape closes it and returns the focus", async () => {
  const p = await h.page();
  await open(p, h.base, "/attackers");
  await p.click("button[aria-label^='Show the'][aria-label$='AS64508']");
  await p.waitForSelector(".drawer h2:has-text('AS64508')");
  await p.waitForFunction(() => document.activeElement?.tagName === "H2");
  await p.keyboard.press("Escape");
  assert.equal(await p.locator(".drawer").count(), 0);
  assert.match(await p.evaluate(() => document.activeElement.getAttribute("aria-label")), /AS64508$/);
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("the sign-in settings show only the fields of the chosen mode", async () => {
  const p = await h.page();
  await open(p, h.base, "/settings/access");
  const seen = async () => [await p.isVisible("#user_header"), await p.isVisible("#username"), await p.isVisible("#oidc_issuer")];
  assert.deepEqual(await seen(), [false, true, false]);
  await p.check("input[name=mode][value=oidc]");
  assert.deepEqual(await seen(), [false, false, true]);
  await p.check("input[name=oidc_local_fallback]");
  assert.deepEqual(await seen(), [false, true, true]);
  await p.context().close();
});
