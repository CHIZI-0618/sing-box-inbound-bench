// Run from the checkout root with Ajv 8 on NODE_PATH. Never run workloads here.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Ajv = require("ajv/dist/2020");

const read = (file) => JSON.parse(fs.readFileSync(file, "utf8"));
const ajv = new Ajv({ strictTypes: false });
for (const kind of ["config", "matrix", "android"]) {
  ajv.addSchema(read("schema/" + kind + ".schema.json"), kind);
}
function check(kind, data, name, expected = true) {
  const valid = ajv.validate(kind, data);
  assert.equal(valid, expected, name + ": " + ajv.errorsText());
}

for (const file of fs.readdirSync("configs").filter((f) => f.endsWith(".json"))) {
  const kind = file.startsWith("android-") ? "android" : file.startsWith("matrix-") ? "matrix" : "config";
  check(kind, read(path.join("configs", file)), file);
}

const device = read("configs/android-run.example.json");
function translation(overrides, expected) {
  device.target_translation = {
    virtual_target: "192.0.2.1:19090", physical_target: "192.0.2.2:19090",
    direct_mark: 1, direct_mark_mask: 255, ...overrides,
  };
  check("android", device, JSON.stringify(overrides), expected);
}
translation({}, true);
translation({ direct_mark: 4294967295, firewall_binary: "iptables" }, true);
for (const invalid of [
  { direct_mark: 0 }, { direct_mark_mask: 0 }, { direct_mark: 4294967296 },
  { virtual_target: "[::1]:19090" }, { physical_target: "192.0.2.1:65536" },
  { virtual_target: "300.0.0.1:53" }, { extra: true },
]) translation(invalid, false);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bench-schema-"));
try {
  const binary = path.join(tmp, "inbound-bench");
  execFileSync("go", ["build", "-o", binary, "./cmd/inbound-bench"]);
  const guide = fs.readFileSync("docs/quick-start.md", "utf8");
  for (const [preset, count] of Object.entries({ smoke: 22, core: 114, full: 168 })) {
    const output = path.join(tmp, preset + ".json");
    execFileSync(binary, [
      "generate-matrix", "--preset", preset, "--output", output,
      "--matrix-id", "schema-check", "--results", tmp, "--sing-box", "/example/sing-box",
      "--target", "192.0.2.2:19090", "--interface", "eth0", "--worker-uid", "2000",
    ]);
    const matrix = read(output);
    check("matrix", matrix, preset);
    assert.equal(matrix.cases.length, count, preset);
    assert.ok(guide.includes(preset + "` (" + count + ")") ||
      guide.includes(preset + "` (" + count + " cases)"), "update documented count for " + preset);
    console.log(preset, count);
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
