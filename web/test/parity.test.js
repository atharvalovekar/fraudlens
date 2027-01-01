import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createAnalyzer } from "../fraudlens.js";

const load = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url)));
const an = createAnalyzer(load("../data/config.json"), load("../data/model.json"));
const rows = load("./parity.json");

test("browser version matches the Python version on every test message", () => {
  let exact = 0, level = 0, reasonsSame = 0;
  const off = [];
  for (const r of rows) {
    const v = an.analyze(r.text);
    if (v.score === r.score) exact++; else off.push([r.score, v.score, r.text.slice(0, 80)]);
    if (v.level === r.level) level++;
    if (JSON.stringify(v.reasons.map((x) => x.kind).sort()) === JSON.stringify(r.reasons)) reasonsSame++;
  }
  console.log(`messages ${rows.length}: same score ${exact}, same level ${level}, same reasons ${reasonsSame}`);
  if (off.length) console.log(off.slice(0, 15));
  assert.equal(level, rows.length);
  assert.equal(reasonsSame, rows.length);
  assert.ok(off.every(([a, b]) => Math.abs(a - b) <= 1));
});
