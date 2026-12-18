// Live updates: the event stream changes text and attributes, but does not replace the page's elements, the focused
// element, typed text or the scroll position
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { open, start } from "./harness.mjs";

let h;
before(async () => { h = await start(); });
after(async () => { await h?.stop(); });

test("an apply started elsewhere updates the bar and the run list, and leaves the page alone", async () => {
  const a = await h.page();
  await open(a, h.base, "/rules/networks");
  await a.waitForSelector("#apply-bar .apply-bar[data-pending=true]", { state: "attached" });
  await a.fill("input[aria-label='Note for AS64500']", "typed, not saved");
  await a.evaluate(() => {
    window.__keep = { bar: document.getElementById("bar"), table: document.querySelector("#rules table"), input: document.activeElement };
  });
  const c = await h.page();
  await open(c, h.base, "/runs");
  await c.evaluate(() => { window.__marker = true; });
  const b = await h.page();
  await open(b, h.base, "/runs");
  await b.waitForTimeout(500);
  await b.click("text=Apply now");
  await b.click("#dialog button:has-text('Apply')");
  await a.waitForSelector("#apply-bar .apply-bar[data-pending=false]", { state: "attached", timeout: 20000 });
  await c.waitForSelector("td:has-text('#2')", { timeout: 20000 });   // the run list of another page gained a row
  assert.equal(await c.evaluate(() => window.__marker), true, "no reload");
  const kept = await a.evaluate(() => ({
    bar: document.getElementById("bar") === window.__keep.bar,
    table: document.querySelector("#rules table") === window.__keep.table,
    focus: document.activeElement === window.__keep.input,
    value: document.activeElement.value,
  }));
  assert.deepEqual(kept, { bar: true, table: true, focus: true, value: "typed, not saved" });
  assert.deepEqual(a.errors, []);
  assert.deepEqual(b.errors, []);
  await a.context().close();
  await b.context().close();
  await c.context().close();
});
