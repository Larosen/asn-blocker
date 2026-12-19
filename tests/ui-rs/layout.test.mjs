// Every page fits at phone, tablet and desktop width and keeps its editable columns
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { open, PAGES, start } from "./harness.mjs";

let h;
before(async () => { h = await start(); });
after(async () => { await h?.stop(); });

for (const width of [320, 768, 1280]) {
  test(`no horizontal scrolling at ${width} px`, async () => {
    const p = await h.page({ viewport: { width, height: 800 }, colorScheme: "dark" });
    const overflow = [];
    for (const path of PAGES) {
      await open(p, h.base, path);
      const o = await p.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
      if (o[0] > o[1]) overflow.push(`${path}: ${o[0]}/${o[1]}`);
    }
    assert.deepEqual(overflow, []);
    assert.deepEqual(p.errors, []);
    await p.context().close();
  });
}

test("at 320 px the editable columns of the rule list are still there", async () => {
  const p = await h.page({ viewport: { width: 320, height: 800 } });
  await open(p, h.base, "/rules/networks");
  for (const sel of ["select[aria-label='Expires for AS64501']", "input[aria-label='Note for AS64501']", "button[aria-label='Block AS64501']"]) {
    const box = await p.locator(sel).boundingBox();
    assert.ok(box && box.width > 20 && box.x >= 0 && box.x + box.width <= 320, `${sel} fits: ${JSON.stringify(box)}`);
  }
  await p.context().close();
});

test("the header keeps Check IP and the palette button reachable at 320 px", async () => {
  const p = await h.page({ viewport: { width: 320, height: 800 } });
  await open(p, h.base, "/");
  for (const sel of ["input[name=ip]", ".palette-open", "#theme"]) {
    const box = await p.locator(sel).boundingBox();
    assert.ok(box && box.x >= 0 && box.x + box.width <= 320, `${sel}: ${JSON.stringify(box)}`);
  }
  await p.context().close();
});
