// Trust-boundary probes for the Electron host: the `app://aa/` protocol (static file serving + control-plane proxy)
// and the renderer→main IPC surface.
//
// `app://aa/` is served to a renderer that also renders untrusted content (file previews, remote previews), and
// `window.aaDesktop` is reachable by anything running *on* that origin. Two things therefore have to hold at this
// boundary and are pinned here:
//
//   A. A request path can never resolve outside the bundled static export (path traversal), and the
//      `/api/remote` proxy only forwards to explicitly allowed http(s) origins (never loopback/link-local).
//   B. Every `ipcMain` handler authenticates its caller (`event.senderFrame.url` is `app://aa`), the preload that
//      exposes `window.aaDesktop` is attached to the trusted window only, and `isTrustedSender` fails closed.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  APP_CSP,
  APP_ORIGIN,
  controlProxyTarget,
  isLoopbackOrLinkLocalHost,
  resolveStaticFile,
  serveStatic,
} from "../src/main/app-protocol.js";

/** Project root: the tests run from `dist/tests/`, so walk up until the package manifest shows up. */
const ROOT = (() => {
  let dir = path.resolve(import.meta.dirname);
  for (let i = 0; i < 6; i += 1) {
    if (path.basename(dir) === "desktop-v3") return dir;
    dir = path.dirname(dir);
  }
  return path.resolve(import.meta.dirname, "..", "..");
})();

function readSource(rel: string): string {
  return readFileSync(path.join(ROOT, rel), "utf8");
}

function makeWebRoot(t: test.TestContext): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "aa-dsk-trust-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const write = (rel: string, content: string) => {
    const full = path.join(dir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, "utf8");
  };
  write("index.html", "<h1>Home</h1>");
  write("404.html", "<h1>404</h1>");
  write("_next/static/chunk.js", "console.log(1)");
  write("devices/_.html", "<h1>Dynamic Device</h1>");
  return dir;
}

// ── A. Static serving: path traversal ─────────────────────────────────────────────────────────────────────────────

test("resolveStaticFile never escapes the export root, whatever the path looks like", (t) => {
  const root = makeWebRoot(t);
  const escapes = [
    "/../etc/passwd",
    "/../../../../etc/passwd",
    "/devices/%2e%2e/secret",
    "/devices/..%2f..%2fetc%2fpasswd",
    "/devices/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "/%2e%2e/%2e%2e/etc/passwd",
    "/..%5c..%5cwindows%5csystem32",
    "/devices\\..\\..\\etc\\passwd",
    "/%00/index.html",
    "/index.html%00.png",
    "/sessions/..%2f..%2fetc/passwd",
    "/sessions/dev_1/..%2f..%2f..%2fetc%2fpasswd.txt",
    // Absolute-looking and drive-letter shapes must not be treated as filesystem paths.
    "/etc/passwd",
    "/C:/Windows/win.ini",
    "//etc/passwd",
  ];
  for (const probe of escapes) {
    const hit = resolveStaticFile(root, probe);
    // Either rejected outright, or resolved to the in-root 404 document.
    if (hit) {
      assert.ok(
        hit.file.startsWith(root + path.sep),
        `${probe} resolved outside the root: ${hit.file}`
      );
      assert.equal(hit.status, 404, `${probe} should not resolve to a real file (got ${hit.file})`);
    }
  }
  // Sanity: a legitimate path still works, so the rejections above are not "everything 404s".
  assert.equal(resolveStaticFile(root, "/")?.status, 200);
  assert.equal(resolveStaticFile(root, "/devices/dev_1")?.file, path.join(root, "devices/_.html"));
});

test("serveStatic answers traversal attempts without reading a file outside the root", async (t) => {
  const root = makeWebRoot(t);
  const res = await serveStatic(root, "/../../../../etc/passwd");
  const body = await res.text();
  assert.equal(body.includes("root:"), false);
  assert.ok(res.status === 404 || res.status === 200);
  // The served HTML (if any) is the in-root 404 document, never /etc/passwd.
  assert.equal(body.includes("Dynamic Device"), false);
});

test("app:// is the only origin the host serves, and its CSP pins frame-ancestors", () => {
  assert.equal(APP_ORIGIN, "app://aa");
  assert.match(APP_CSP, /frame-ancestors 'none'/);
  assert.match(APP_CSP, /object-src 'none'/);
});

// ── A. Control-plane proxy: SSRF allowlist ───────────────────────────────────────────────────────────────────────

test("/api/remote refuses loopback and link-local targets that are not the control origin", () => {
  // The production predicate (`isAllowedRemoteOrigin` in main.ts) only accepts a loopback target when it IS the
  // configured control origin; every other loopback/link-local destination is refused.
  const targets = [
    "http://127.0.0.1:11434/api/tags",
    "http://localhost:8080/",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1]:9000/",
    "http://0.0.0.0:2375/containers/json",
  ];
  for (const target of targets) {
    const url = new URL(`app://aa/api/remote?url=${encodeURIComponent(target)}`);
    assert.throws(
      () =>
        controlProxyTarget(url, "", {
          isAllowedRemoteOrigin: (_origin, parsed) => !isLoopbackOrLinkLocalHost(parsed.hostname),
        }),
      /not allowed/,
      target
    );
  }
  // And a non-loopback allow-listed origin still works, so the rejections are not "nothing is ever allowed".
  assert.equal(
    controlProxyTarget(
      new URL(`app://aa/api/remote?url=${encodeURIComponent("https://docs.example.test/x")}`),
      "",
      { isAllowedRemoteOrigin: (_origin, parsed) => !isLoopbackOrLinkLocalHost(parsed.hostname) }
    ),
    "https://docs.example.test/x"
  );
});

test("/api/remote only forwards http(s), and rejects scheme smuggling", () => {
  for (const target of [
    "file:///etc/passwd",
    "javascript:alert(1)",
    "data:text/html,<script>1</script>",
    "app://aa/index.html",
    "//evil.test/path",
  ]) {
    assert.throws(
      () => controlProxyTarget(new URL(`app://aa/api/remote?url=${encodeURIComponent(target)}`), "", {}),
      /invalid proxy target/
    );
  }
});

test("/api/remote resolves the target with the URL parser, so credentials cannot retarget the host", () => {
  // `https://allowed.test@evil.test/` is host `evil.test`: the allowlist predicate sees the real host, not the
  // userinfo prefix a string comparison might mistake for the host.
  const seen: string[] = [];
  assert.throws(
    () =>
      controlProxyTarget(
        new URL(`app://aa/api/remote?url=${encodeURIComponent("https://allowed.test@evil.test/x")}`),
        "",
        {
          isAllowedRemoteOrigin: (origin) => {
            seen.push(origin);
            return false;
          },
        }
      ),
    /not allowed/
  );
  assert.deepEqual(seen, ["https://evil.test"]);
});

test("/api/control requires a configured control server and appends the request path verbatim", () => {
  assert.throws(() => controlProxyTarget(new URL("app://aa/api/control/auth/me"), ""), /not set/);
  assert.equal(
    controlProxyTarget(new URL("app://aa/api/control/auth/me?x=1"), "https://aa.example.test/"),
    "https://aa.example.test/auth/me?x=1"
  );
  // Dot segments are normalised by the URL parser before the proxy mapping runs, so `/api/control/../../evil` is not
  // an `/api/control/*` request at all — it never becomes a proxy target on the control server.
  assert.equal(controlProxyTarget(new URL("app://aa/api/control/../../evil"), "https://aa.example.test"), null);
  // A path that keeps the prefix cannot change the upstream host either.
  const mapped = controlProxyTarget(
    new URL("app://aa/api/control/devices/..%2f../evil"),
    "https://aa.example.test"
  );
  assert.ok(mapped !== null);
  assert.equal(new URL(mapped).host, "aa.example.test");
});

// ── B. IPC: every handler is guarded, and the guard fails closed ─────────────────────────────────────────────────

test("every ipcMain registration in main.ts goes through the sender-authenticated wrapper", () => {
  const source = readSource("src/main/main.ts");
  const lines = source.split("\n");

  const registrations = lines
    .map((line, index) => ({ line, index }))
    .filter(({ line }) => /\bipcMain\.(handle|handleOnce|on)\s*\(/.test(line));
  assert.ok(registrations.length > 0, "expected at least one ipcMain registration");

  for (const { line, index } of registrations) {
    // The wrapper itself is the single legitimate unguarded site; it performs the check before calling through.
    const context = lines.slice(index, index + 3).join("\n");
    const guardedInline = /isTrustedSender\(event\)/.test(context);
    const isWrapper = /ipcMain\.handle\(channel,/.test(line);
    assert.ok(
      guardedInline || isWrapper,
      `unguarded ipcMain registration at main.ts:${index + 1}: ${line.trim()}`
    );
  }

  // There is exactly one wrapper definition, and it rejects on failure.
  assert.equal(
    (source.match(/function handleIpc</g) ?? []).length,
    1,
    "handleIpc wrapper should be defined exactly once"
  );
  const wrapper = source.slice(
    source.indexOf("function handleIpc<"),
    source.indexOf("function installIpc(")
  );
  assert.match(wrapper, /ipcMain\.handle\(channel/);
  assert.match(wrapper, /if \(!isTrustedSender\(event\)\) throw new Error\("untrusted sender"\)/);
});

test("the IPC guard compares the *sender frame* origin and fails closed on a missing frame", () => {
  const source = readSource("src/main/main.ts");
  // `senderFrame?.url ?? ""` → an absent frame yields "", which `isAppUrl` rejects instead of trusting.
  assert.match(source, /function isTrustedSender\(event: IpcMainInvokeEvent\): boolean \{\s*\n\s*return isAppUrl\(event\.senderFrame\?\.url \?\? ""\);/);
  const isAppUrl = source.slice(source.indexOf("function isAppUrl"), source.indexOf("function safeOpenExternal"));
  assert.match(isAppUrl, /url\.protocol === `\$\{APP_SCHEME\}:`/);
  assert.match(isAppUrl, /url\.host === APP_HOST/);
  // The predicate is origin-exact: no prefix/substring acceptance.
  assert.doesNotMatch(isAppUrl, /startsWith|includes|test\(/);
});

test("the preload bridge is attached to the trusted window only, and the side browser gets none", () => {
  const main = readSource("src/main/main.ts");
  const sideBrowser = readSource("src/main/side-browser.ts");

  const mainPrefs = main.slice(main.indexOf("webPreferences: {"), main.indexOf("webPreferences: {") + 700);
  assert.match(mainPrefs, /preload: path\.join\(__dirname, "\.\.", "preload", "preload\.cjs"\)/);
  assert.match(mainPrefs, /contextIsolation: true/);
  assert.match(mainPrefs, /sandbox: true/);
  assert.match(mainPrefs, /nodeIntegration: false/);

  const sidePrefs = sideBrowser.slice(
    sideBrowser.indexOf("webPreferences: {"),
    sideBrowser.indexOf("webPreferences: {") + 500
  );
  assert.doesNotMatch(sidePrefs, /preload:/, "the remote side browser must not load the desktop preload");
  assert.match(sidePrefs, /contextIsolation: true/);
  assert.match(sidePrefs, /sandbox: true/);
  assert.match(sidePrefs, /nodeIntegration: false/);
});

test("nothing outside the preload mentions contextBridge / ipcRenderer in a page-reachable place", () => {
  const preload = readSource("src/preload/preload.cts");
  assert.match(preload, /contextBridge\.exposeInMainWorld\("aaDesktop", Object\.freeze\(bridge\)\)/);
  // The exposed object is frozen, so page script cannot swap methods other parts of the app rely on.
  assert.match(preload, /const bridge: DesktopBridge = \{/);
  for (const rel of ["src/main/main.ts", "src/main/side-browser.ts", "src/main/app-protocol.ts"]) {
    assert.doesNotMatch(
      readSource(rel),
      /exposeInMainWorld/,
      `${rel} must not expose a bridge to any page`
    );
  }
});

test("no ipcMain handler is registered outside the guarded installer", () => {
  const source = readSource("src/main/main.ts");
  const installerStart = source.indexOf("function installIpc(");
  assert.ok(installerStart > 0);
  const beforeInstaller = source.slice(0, installerStart);
  const strayRegistrations = (beforeInstaller.match(/\bipcMain\.(handle|handleOnce|on)\s*\(/g) ?? []).length;
  // Only the wrapper's own registration may exist before installIpc, and the wrapper body is the guard.
  assert.equal(strayRegistrations, 1, "expected only the handleIpc wrapper registration");
});
