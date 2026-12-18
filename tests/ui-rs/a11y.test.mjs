// WCAG 2.2 AA and best practice (axe) on every page in every theme, and on the command palette and Check IP dialog
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { axe, open, PAGES, start, THEMES } from "./harness.mjs";

let h;
before(async () => { h = await start(); });
after(async () => { await h?.stop(); });

for (const theme of THEMES) {
  test(`axe: every page, ${theme}`, async () => {
    const p = await h.page({ bypassCSP: true, colorScheme: theme === "light" ? "light" : "dark" });
    const found = [];
    for (const path of PAGES) {
      await open(p, h.base, path, theme);
      found.push(...(await axe(p)).map((x) => `${path}: ${x}`));
    }
    assert.deepEqual(found, []);
    assert.deepEqual(p.errors, []);
    await p.context().close();
  });

  test(`axe: palette and Check IP dialog, ${theme}`, async () => {
    const p = await h.page({ bypassCSP: true, colorScheme: theme === "light" ? "light" : "dark" });
    await open(p, h.base, "/", theme);
    await p.keyboard.press("Control+k");
    await p.waitForSelector("#cmdk[open]");
    await p.keyboard.type("203.0.113.7");
    await p.waitForTimeout(300);
    const found = (await axe(p)).map((x) => `palette: ${x}`);
    await p.keyboard.press("Enter");
    await p.waitForSelector("#dialog dialog[open] .why");
    await p.waitForTimeout(300);
    found.push(...(await axe(p)).map((x) => `check: ${x}`));
    assert.deepEqual(found, []);
    assert.deepEqual(p.errors, []);
    await p.context().close();
  });
}
