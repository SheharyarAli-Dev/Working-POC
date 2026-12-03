// Static checks of src/: subprocesses stay argument-array based; API traffic is limited to the guarded
// loopback reader; the extension stores no tokens or data, and its webview runs no script.
import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";

const SRC = path.join(__dirname, "..", "..", "..", "src");
const files = fs.readdirSync(SRC).filter((f) => f.endsWith(".ts"));
const code = (f: string) => fs.readFileSync(path.join(SRC, f), "utf8").replace(/^\s*\/\/.*$/gm, ""); // without line comments
const all = files.map((f) => [f, code(f)] as const);

describe("security properties of src/", () => {
  it("has the expected modules", () => {
    assert.deepStrictEqual(files.sort(), ["args.ts", "backend.ts", "check.ts", "cli.ts", "diagnostics.ts", "doctor.ts", "extension.ts", "githooks.ts", "html.ts", "notify.ts", "panel.ts", "report.ts"]);
  });

  it("processes are started only in cli.ts, only with spawn, and never through a shell", () => {
    for (const [f, text] of all) {
      assert.doesNotMatch(text, /shell:\s*true/, f);
      assert.doesNotMatch(text, /\b(exec|execSync|execFile|execFileSync|spawnSync|fork)\s*\(/, f);
      if (f !== "cli.ts") assert.doesNotMatch(text, /child_process|\bspawn\s*\(/, f);
    }
    assert.match(code("cli.ts"), /shell:\s*false/);
  });

  it("only backend.ts may use HTTP, and it restricts every request to loopback", () => {
    const imports: string[] = [];
    for (const [f, text] of all) {
      if (/from\s+["'](node:)?(http|https|http2|net|tls|dgram|undici)["']|require\(["'](node:)?(http|https|net|tls|dgram)["']\)/.test(text)) imports.push(f);
      assert.doesNotMatch(text, /\bfetch\s*\(|XMLHttpRequest|WebSocket/, f);
    }
    assert.deepStrictEqual(imports, ["backend.ts"]);
    const backend = code("backend.ts");
    assert.match(backend, /normalizeApiBase/);
    assert.match(backend, /url\.protocol !== "http:"/);
    assert.match(backend, /127\.0\.0\.1.*localhost.*\[::1\]/);
    assert.match(backend, /http\.get\(url/);
  });

  it("stores nothing: no SecretStorage, globalState, workspaceState or configuration writes", () => {
    for (const [f, text] of all) {
      assert.doesNotMatch(text, /\.secrets\b|SecretStorage|globalState|workspaceState|\.update\s*\(/, f);
    }
  });

  it("the webview never enables scripts, command URIs or local resources", () => {
    const panel = code("panel.ts");
    assert.match(panel, /enableScripts:\s*false/);
    assert.match(panel, /enableCommandUris:\s*false/);
    assert.match(panel, /localResourceRoots:\s*\[\]/);
    for (const [f, text] of all) assert.doesNotMatch(text, /enableScripts:\s*true|postMessage|onDidReceiveMessage/, f);
  });

  it("notifications put report and error text in only through notify.ts (no raw [label](uri) links)", () => {
    const text = code("extension.ts");
    const calls = [...text.matchAll(/show(?:Error|Warning|Information)Message\(([^\n]*)/g)].map((m) => m[1]);
    assert.ok(calls.length >= 10, `found ${calls.length} notification calls`);
    // Interpolations allowed in a notification template: cleaned text, or values the extension itself built or checked.
    const allowed = /^(notificationText\(|url$|where$|title$)/;
    for (const call of calls) {
      const template = call.match(/^`([^`]*)`/);
      for (const [, expr] of template ? template[1].matchAll(/\$\{([^}]*)\}/g) : []) assert.match(expr, allowed, call);
      const outsideCleaning = call.replace(/\$\{notificationText\([^}]*\)\}/g, "");
      assert.doesNotMatch(outsideCleaning, /\.message\b|\.reasons\b|\bjson\b|\berror\b|\bfiles\b|\bstderr\b/, call);
    }
    assert.match(text, /notify\(gateNotification\(report\)\)/);
  });

  it("only one place opens a URL, and only the dashboard's 127.0.0.1 address", () => {
    const uses = all.filter(([, text]) => /openExternal/.test(text));
    assert.deepStrictEqual(uses.map(([f]) => f), ["extension.ts"]);
    assert.strictEqual((code("extension.ts").match(/openExternal/g) ?? []).length, 1);
    assert.match(code("extension.ts"), /LOCAL_DASHBOARD = \/\^http:\\\/\\\/127\\\.0\\\.0\\\.1:\\d\{1,5\}\\\/\$\//);
  });
});
