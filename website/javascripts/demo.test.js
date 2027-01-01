"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const source = fs.readFileSync(path.join(__dirname, "demo.js"), "utf8");

test("landing demo includes the four interactive views", () => {
  for (const key of ["catch", "pass", "ci", "wizard"]) {
    assert.match(source, new RegExp(`${key}:`));
  }
});

test("landing demo keeps HAWK001 through HAWK009 examples from the original site", () => {
  for (const code of ["HAWK001", "HAWK002", "HAWK005", "HAWK007", "HAWK008", "HAWK009"]) {
    assert.match(source, new RegExp(code));
  }
});

test("landing demo pins the v0.3.0 GitHub Action SHA", () => {
  assert.match(source, /michaelbrewer\/hawk@443b8dd095bb3d12f30d302724da7b125cfe377c/);
});
