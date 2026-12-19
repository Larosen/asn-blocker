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
  await p.fill("form.check input[name=ip]", ip);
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
