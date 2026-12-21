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

test("at 320 px the search, the tab bar and, behind More, every page and the theme are reachable", async () => {
  const p = await h.page({ viewport: { width: 320, height: 800 } });
  await open(p, h.base, "/");
  const fits = async (sel) => {
    const box = await p.locator(sel).boundingBox();
    assert.ok(box && box.x >= 0 && box.x + box.width <= 320, `${sel}: ${JSON.stringify(box)}`);
  };
  await fits(".palette-open");
  assert.equal(await p.locator(".tabbar > *:visible").count(), 5);
  assert.equal(await p.locator("#theme").isVisible(), false);
  await p.click(".tabbar button");
  await fits("#theme");
  assert.equal(await p.locator("nav.side > a:visible").count(), 9);
  await p.click("nav.side >> text=Watched IPs");
  await p.waitForURL("**/watched");
  assert.equal(await p.locator(".tabbar .here").count(), 1, "More is marked for a page behind it");
  assert.deepEqual(p.errors, []);
  await p.context().close();
});

for (const width of [390, 1280]) {
  test(`the apply bar never covers the end of a page at ${width} px`, async () => {
    const p = await h.page({ viewport: { width, height: 700 } });
    for (const path of ["/", "/rules/allow", "/attackers", "/settings"]) {
      await open(p, h.base, path);
      await p.waitForSelector("#apply-bar .apply-bar[data-pending=true]");
      const gap = await p.evaluate(() => {
        window.scrollTo(0, document.documentElement.scrollHeight);
        const main = document.getElementById("main").getBoundingClientRect();
        return document.getElementById("apply-bar").getBoundingClientRect().top - main.bottom;
      });
      assert.ok(gap >= -1, `${path}: ${gap}`);
    }
    await p.context().close();
  });
}
