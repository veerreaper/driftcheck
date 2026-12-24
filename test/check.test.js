import { test } from "node:test";
import assert from "node:assert/strict";
import { inspect, render } from "../server.js";
import { scan } from "../scan.js";
import { readFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const dir = "fixtures/broken";
test("snapshot and alias handling", () => {
  const result = inspect(dir);
  assert.deepEqual(
    result.issues.map((x) => x.rule).sort(),
    JSON.parse(readFileSync(dir + "/expected.json")),
  );
  assert.match(render(result, "html"), /Conflict/);
  assert.equal(JSON.parse(render(result, "sarif")).runs[0].results.length, 5);
  assert.match(render(result, "markdown"), /stale-command/);
});
test("patch only", () => {
  const before = readFileSync(dir + "/.env.example", "utf8");
  const patch = render(inspect(dir), "fix");
  assert.match(patch, /\+EXTRA_KEY=/);
  assert.match(patch, /-OLD_KEY=/);
  assert.equal(readFileSync(dir + "/.env.example", "utf8"), before);
});
test("cache invalidates and excludes raw values", () => {
  const src = mkdtempSync(join(tmpdir(), "drift-"));
  const value = "example-value-for-unit-test";
  writeFileSync(join(src, ".env"), "APP_TOKEN=" + value);
  const first = inspect(src, true);
  assert.ok(
    !readFileSync(join(src, ".driftcheck-cache.json"), "utf8").includes(value),
  );
  for (const f of ["json", "sarif", "fix", "html", "terminal", "markdown"])
    assert.ok(!render(first, f).includes(value));
  writeFileSync(join(src, ".env"), "FOO=123");
  assert.equal(inspect(src, true).rows[0].key, "FOO");
});
test("secrets are flagged without including values", () => {
  const row = scan(".env", "MY_SECRET=" + "z".repeat(24), "s")[0];
  assert.ok(row.secret);
  assert.equal(row.default, null);
});
test("Python AST skips comments", () => {
  assert.deepEqual(
    scan("a.py", '# os.getenv("FAKE")\nx=os.environ["GOOD"]', "").map(
      (r) => r.key,
    ),
    ["GOOD"],
  );
});
test("workflow, Kubernetes, Go, Dockerfile and JS", () => {
  for (const [file, text] of [
    [".github/workflows/test.yml", "env:\n  GOOD: true"],
    ["pod.yaml", "kind: Pod\nenv:\n  - name: GOOD\n    value: yes"],
    ["a.go", 'os.Getenv("GOOD")'],
    ["Dockerfile", "ENV GOOD=1"],
    ["b.js", "const {GOOD}=process.env"],
  ])
    assert.equal(scan(file, text, "")[0].key, "GOOD");
});
test("README flags, directory entry points and write-only env", () => {
  const root = mkdtempSync(join(tmpdir(), "drift-"));
  writeFileSync(
    join(root, "README.md"),
    "\x60\x60\x60sh\npython -m example\nnode .\nnode index\n\x60\x60\x60",
  );
  writeFileSync(join(root, "index.js"), "process.env.EXAMPLE = 'test'");
  assert.equal(inspect(root).issues.length, 0);
});
