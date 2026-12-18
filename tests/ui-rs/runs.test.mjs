// Runs: apply from the bar, preview, and the run detail
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { open, start } from "./harness.mjs";

let h;
before(async () => { h = await start(); });
after(async () => { await h?.stop(); });

test("apply: the dialog asks first, the run finishes and the bar says everything is applied", async () => {
  const p = await h.page();
  await open(p, h.base, "/");
  await p.click("#apply-bar button:has-text('Apply')");
  await p.waitForSelector("#dialog dialog[open]");
  await p.waitForFunction(() => document.activeElement?.textContent === "Cancel");
  await p.click("#dialog button.solid");
  await p.waitForSelector("#apply-bar .apply-bar[data-pending=false][data-running=false]", { state: "attached", timeout: 20000 });
  await open(p, h.base, "/runs");
  assert.equal(await p.locator("tr.clickrow").count(), 2);
  assert.match(await p.locator("tr.clickrow").first().textContent(), /Apply/);
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("preview adds a run that changes nothing", async () => {
  const p = await h.page();
  await open(p, h.base, "/runs");
  await p.click("button:has-text('Preview')");
  await p.waitForURL(/\/runs\/\d+$/);
  await p.waitForSelector("#main h1:has-text('Preview')");
  assert.equal(await p.locator("#main h1").count(), 1);
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("a run page lists its changes and filters them", async () => {
  const p = await h.page();
  await open(p, h.base, "/runs/1");
  const all = await p.locator("#changes-list li, #changes-list tr").count();
  assert.ok(all > 0, "the first run has changes");
  await p.fill("#main input[type=search]", "no-such-range");
  await p.waitForFunction((n) => document.querySelectorAll("#changes-list li, #changes-list tr").length < n, all);
  assert.deepEqual(p.errors, []);
  await p.context().close();
});
