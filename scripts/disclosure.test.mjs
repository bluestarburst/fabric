import { check, checkArtifact } from "./check-disclosure.mjs";
import assert from "node:assert/strict";
import test from "node:test";
test("sensitive files and credentials are rejected without emitting values", () => {
  for (const path of ["config/actual.json", "sub/.env.local", "audit.sqlite-wal", "owner.key", "credentials/data"]) {
    assert.equal(check(path, Buffer.from("")), "private path");
  }
  for (const value of ["ghp_" + "a".repeat(30), "password=" + JSON.stringify("b".repeat(32)), "C:" + "/Users/" + "someone"]) {
    assert.equal(check("sample.md", Buffer.from(value)), "sensitive literal");
  }
  assert.equal(check("data", Buffer.from([0])), "binary content");
  assert.equal(check(".github/workflows/x.yml", Buffer.from("uses: actions/checkout@main")), "privileged or unpinned workflow");
  assert.equal(check("config/providers/demo.example.json", Buffer.from("{}")), null);
});

test("release scans reject personal paths in native and wide strings", () => {
  const name = ["C:", "Users", "sample", "registry"].join("\\");
  for (const encoding of ["utf8", "utf16le"]) {
    for (const padding of [0, 1]) {
      const bytes = Buffer.concat([Buffer.alloc(padding), Buffer.from(name, encoding)]);
      assert.ok(checkArtifact(bytes));
    }
  }
  assert.equal(checkArtifact(Buffer.from("neutral/build/source")), null);
});
