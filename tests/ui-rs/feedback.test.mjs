// Feedback: a busy button keeps its size and sends one request, errors are shown and stay, Undo works,
// unsaved changes are announced
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { open, start } from "./harness.mjs";

let h;
before(async () => { h = await start(); });
after(async () => { await h?.stop(); });

test("a button shows its running request and a double click sends one request", async () => {
  const p = await h.page();
  await open(p, h.base, "/watched");
  let posts = 0;
  await p.route("**/watched", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    posts++;
    await new Promise((r) => setTimeout(r, 700));
    return route.continue();
  });
  await p.fill("form.inline input[name=ip]", "203.0.113.50");
  const btn = p.locator("form.inline button[type=submit]");
  const width = (await btn.boundingBox()).width;
  await btn.dblclick();
  await p.waitForSelector("form.inline.htmx-request button[type=submit]");
  assert.ok(Math.abs((await btn.boundingBox()).width - width) < 1, "the button keeps its width");
  await p.waitForSelector("#toasts .toast");
  await p.waitForSelector("form.inline:not(.htmx-request) button[type=submit]");
  assert.equal(posts, 1);
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("a refused request shows an error that stays, and the list is unchanged", async () => {
  const p = await h.page();
  await open(p, h.base, "/watched");
  const rows = await p.locator("#watched tbody tr").count();
  await p.fill("form.inline input[name=ip]", "not-an-address");
  await p.click("form.inline button[type=submit]");
  const toast = p.locator("#toasts .toast.error");
  await toast.waitFor();
  assert.match(await toast.textContent(), /Not a valid IP address/);
  await p.waitForTimeout(2500);
  assert.equal(await toast.count(), 1);
  assert.equal(await p.locator("#watched tbody tr").count(), rows);
  await p.context().close();
});

test("a lost connection reads plainly", async () => {
  const p = await h.page();
  await open(p, h.base, "/watched");
  await p.route("**/watched", (route) => (route.request().method() === "POST" ? route.abort() : route.continue()));
  await p.fill("form.inline input[name=ip]", "203.0.113.51");
  await p.click("form.inline button[type=submit]");
  const toast = p.locator("#toasts .toast.error");
  await toast.waitFor();
  assert.match(await toast.textContent(), /No connection/);
  await p.context().close();
});

test("Undo takes a change back", async () => {
  const p = await h.page();
  await open(p, h.base, "/watched");
  await p.fill("form.inline input[name=ip]", "203.0.113.52");
  await p.click("form.inline button[type=submit]");
  await p.waitForSelector("#watched td:has-text('203.0.113.52')");
  await p.click("#toasts .toast button:has-text('Undo')");
  await p.waitForSelector("#watched td:has-text('203.0.113.52')", { state: "detached" });
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("a form says when it has unsaved changes, and Save clears it", async () => {
  const p = await h.page();
  await open(p, h.base, "/settings");
  assert.equal(await p.locator("#schedule .unsaved").isVisible(), false);
  await p.fill("#interval_hours", "24");
  await p.waitForSelector("#schedule .unsaved", { state: "visible" });
  await p.click("#schedule button[type=submit]");
  await p.waitForSelector("#toasts .toast");
  await p.waitForSelector("#schedule .unsaved", { state: "hidden" });
  await p.reload();
  assert.equal(await p.inputValue("#interval_hours"), "24");
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

test("an open page reports an error from the server as a toast, not as page text", async () => {
  const p = await h.page();
  await open(p, h.base, "/rules/networks");
  await p.route("**/rules/networks/64501", (route) => route.fulfill({ status: 500, contentType: "text/plain", body: "boom" }));
  await p.click("button[aria-label='Captcha AS64501']");
  await p.waitForSelector("#toasts .toast.error");
  assert.equal(await p.locator("#rules tr:has-text('AS64501') button[aria-label='Block AS64501']").getAttribute("aria-pressed"), "true");
  await p.context().close();
});
