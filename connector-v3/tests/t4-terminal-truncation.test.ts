import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { LocalRouter, Mesh, MeshCallError, type RpcContext } from "meshcall";

import type { CallerIdentity } from "../src/common/caller.js";
import { execCommand } from "../src/runtime/terminal/exec-command.js";
import { TerminalManager, type TerminalInfo } from "../src/runtime/terminal/terminal-manager.js";
import {
  handleLocalMcpJsonRpc,
  type LocalMcpContext,
} from "../src/runtime/mcp/local-mcp-server.js";
import { TerminalsService } from "../src/services/terminals-service.js";

/**
 * Long-output truncation coverage (previously zero coverage for `max_chars` / `max_output_chars`).
 *
 * Semantics under test, as implemented:
 * - terminal reads (`screen` and `delta`) default to max_chars=16000, legal range 512..64000, and
 *   keep the TAIL of the output while reporting `truncated=true`;
 * - `exec_command` (`run_shell`) defaults to max_output_chars=16000, legal range 512..128000, and
 *   keeps the HEAD of stdout/stderr (documented asymmetry vs. terminal reads);
 * - both layers must never split a surrogate pair, or clients receive U+FFFD.
 */

const TERMINAL_MAX_CHARS_MIN = 512;
const TERMINAL_MAX_CHARS_MAX = 64_000;
const TERMINAL_DEFAULT_MAX_CHARS = 16_000;
const EXEC_MAX_CHARS_MIN = 512;
const EXEC_MAX_CHARS_MAX = 128_000;

const LONE_SURROGATE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function makeTempDir(t: test.TestContext): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "aa-t4-trunc-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function enableStrictMode(t: test.TestContext): void {
  const prev = process.env.MESHCALL_STRICT;
  process.env.MESHCALL_STRICT = "1";
  t.after(() => {
    if (prev === undefined) delete process.env.MESHCALL_STRICT;
    else process.env.MESHCALL_STRICT = prev;
  });
}

/** A truncated payload must be valid UTF-8: no lone surrogate, and a lossless encode/decode round-trip. */
function assertWellFormedTruncation(text: string, context: string): void {
  assert.equal(
    Buffer.from(text, "utf8").toString("utf8"),
    text,
    `${context}: truncated text does not survive a UTF-8 round-trip (surrogate pair was split)`,
  );
  assert.equal(
    LONE_SURROGATE.test(text),
    false,
    `${context}: truncated text contains a lone surrogate (would render as U+FFFD)`,
  );
  assert.equal(
    text.includes("\uFFFD"),
    false,
    `${context}: truncated text contains U+FFFD replacement characters`,
  );
}

interface PipeTerminalHarness {
  manager: TerminalManager;
  terminal: TerminalInfo;
  /** Run a command in the pipe-mode shell and wait until its completion marker shows up. */
  run: (command: string, marker: string) => Promise<void>;
  /** Read the delta since seq 0, polling until `marker` is visible. */
  waitFor: (marker: string) => Promise<void>;
}

/**
 * Spawn a real terminal in pipe mode with `/bin/sh` (deterministic on macOS and Linux, same pattern
 * as s2b-terminals.test.ts) so output can be produced by real shell commands.
 */
async function startPipeTerminal(t: test.TestContext): Promise<PipeTerminalHarness> {
  const workDir = makeTempDir(t);
  const manager = new TerminalManager({ loadPty: async () => undefined });
  t.after(async () => {
    await manager.disposeAll();
  });
  const terminal = await manager.create({ cwd: workDir, cols: 120, rows: 40, shell: "/bin/sh" });
  assert.equal(terminal.mode, "pipe");

  const waitFor = async (marker: string): Promise<void> => {
    const deadline = Date.now() + 20_000;
    let last = "";
    while (Date.now() < deadline) {
      const res = await manager.readOutput(terminal.id, {
        mode: "delta",
        afterSeq: 0,
        maxChars: TERMINAL_MAX_CHARS_MAX,
      });
      last = res.text;
      if (last.includes(marker)) return;
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error(`timed out waiting for ${marker}; tail=${JSON.stringify(last.slice(-200))}`);
  };

  return {
    manager,
    terminal,
    waitFor,
    run: async (command: string, marker: string) => {
      await manager.write(terminal.id, `${command}; echo ${marker}\n`);
      await waitFor(marker);
    },
  };
}

const LONG_OUTPUT_COMMAND = "seq 1 5000";
const LONG_OUTPUT_MARKER = "T4_LONG_OUTPUT_DONE";

function emojiSpamCommand(repeat: number): string {
  // Print astral-plane characters (4-byte UTF-8, 2 UTF-16 code units) followed by CJK text.
  return `${JSON.stringify(process.execPath)} -e "process.stdout.write('\\u{1F600}'.repeat(${repeat}))"; echo 中文结束`;
}

test("terminal readOutput screen keeps the tail of long output and flags truncated=true", { timeout: 60_000 }, async (t) => {
  enableStrictMode(t);
  const { manager, terminal, run } = await startPipeTerminal(t);
  await run(LONG_OUTPUT_COMMAND, LONG_OUTPUT_MARKER);

  const full = await manager.readOutput(terminal.id, {
    mode: "screen",
    maxChars: TERMINAL_MAX_CHARS_MAX,
  });
  assert.equal(full.truncated, false, "64000 chars must cover the rendered screen without truncation");
  assert.ok(full.text.includes(`5000`), "full screen text must end with the last output line");
  assert.ok(full.text.includes(LONG_OUTPUT_MARKER), "full screen text must contain the completion marker");

  const small = await manager.readOutput(terminal.id, {
    mode: "screen",
    maxChars: TERMINAL_MAX_CHARS_MIN,
  });
  assert.equal(small.truncated, true);
  assert.ok(
    small.text.length <= TERMINAL_MAX_CHARS_MIN,
    `screen text length ${small.text.length} exceeds max_chars=${TERMINAL_MAX_CHARS_MIN}`,
  );
  // Tail, not head: newest lines survive, the earliest lines of the 5000-line output are gone.
  assert.ok(small.text.includes("5000"), "tail must contain the last output line");
  assert.ok(small.text.includes(LONG_OUTPUT_MARKER), "tail must contain the completion marker");
  assert.ok(!small.text.includes("\n1\n"), "head of the output must have been dropped");
  assert.ok(!small.text.includes("\n2\n"), "head of the output must have been dropped");
  // Strong tail invariant: the truncated payload is exactly a suffix of the untruncated one.
  assert.ok(
    full.text.endsWith(small.text),
    "screen truncation must return a contiguous suffix of the rendered screen",
  );
  assertWellFormedTruncation(small.text, "screen tail");
});

test("terminal readOutput delta keeps the tail, stays resumable, and honors max_chars", { timeout: 60_000 }, async (t) => {
  enableStrictMode(t);
  const { manager, terminal, run } = await startPipeTerminal(t);
  await run(LONG_OUTPUT_COMMAND, LONG_OUTPUT_MARKER);

  const full = await manager.readOutput(terminal.id, {
    mode: "delta",
    afterSeq: 0,
    maxChars: TERMINAL_MAX_CHARS_MAX,
  });
  assert.equal(full.truncated, false);
  assert.equal(full.resumed, true, "after_seq=0 must resolve from the retained chunk log");
  assert.ok(
    full.text.includes("1\n2\n3\n"),
    "untruncated delta must still contain the first output lines",
  );
  assert.ok(full.text.includes("5000"));
  const fullLength = full.text.length;
  assert.ok(
    fullLength > TERMINAL_MAX_CHARS_MIN && fullLength < TERMINAL_MAX_CHARS_MAX,
    `fixture must be long enough to truncate but fit the upper bound, got ${fullLength}`,
  );

  const small = await manager.readOutput(terminal.id, {
    mode: "delta",
    afterSeq: 0,
    maxChars: TERMINAL_MAX_CHARS_MIN,
  });
  assert.equal(small.truncated, true);
  assert.equal(small.resumed, true);
  assert.ok(small.text.length <= TERMINAL_MAX_CHARS_MIN);
  assert.equal(
    small.text,
    full.text.slice(fullLength - TERMINAL_MAX_CHARS_MIN),
    "delta truncation must return the last max_chars characters of the full delta",
  );
  assert.ok(small.text.includes("5000"), "delta tail must contain the last output line");
  assert.ok(!small.text.includes("1\n2\n3\n"), "delta head must have been dropped");
  assertWellFormedTruncation(small.text, "delta tail");

  // screen and delta agree on direction and flag for the same content.
  const screenSmall = await manager.readOutput(terminal.id, {
    mode: "screen",
    maxChars: TERMINAL_MAX_CHARS_MIN,
  });
  assert.equal(screenSmall.truncated, small.truncated);
  assert.ok(screenSmall.text.length <= TERMINAL_MAX_CHARS_MIN);
  assert.ok(screenSmall.text.includes("5000"));
  assert.ok(!screenSmall.text.includes("1\n2\n3\n"));
  // Both paths keep the same newest lines, so their tails agree.
  assert.equal(
    screenSmall.text.slice(-60),
    small.text.slice(-60),
    "screen and delta truncation must keep the same terminal tail",
  );
});

test("terminal readOutput boundaries: default budget, exact-length budget, upper bound", { timeout: 60_000 }, async (t) => {
  enableStrictMode(t);
  const { manager, terminal, run } = await startPipeTerminal(t);
  await run(LONG_OUTPUT_COMMAND, LONG_OUTPUT_MARKER);

  const full = await manager.readOutput(terminal.id, {
    mode: "delta",
    afterSeq: 0,
    maxChars: TERMINAL_MAX_CHARS_MAX,
  });
  const fullLength = full.text.length;

  // Default budget (no max_chars given) is 16000 and does truncate this 24k-char delta.
  const withDefault = await manager.readOutput(terminal.id, { mode: "delta", afterSeq: 0 });
  assert.equal(withDefault.truncated, true, "default max_chars=16000 must truncate a longer delta");
  assert.ok(withDefault.text.length <= TERMINAL_DEFAULT_MAX_CHARS);
  assert.ok(withDefault.text.includes("5000"));
  assert.ok(!withDefault.text.includes("1\n2\n3\n"));

  // max_chars exactly equal to the output length: nothing is cut, flag stays false.
  const exact = await manager.readOutput(terminal.id, {
    mode: "delta",
    afterSeq: 0,
    maxChars: fullLength,
  });
  assert.equal(exact.truncated, false, "max_chars === output length must not report truncation");
  assert.equal(exact.text, full.text);

  // One character under the output length: exactly one character is dropped.
  const oneShort = await manager.readOutput(terminal.id, {
    mode: "delta",
    afterSeq: 0,
    maxChars: fullLength - 1,
  });
  assert.equal(oneShort.truncated, true);
  assert.equal(oneShort.text.length, fullLength - 1);

  // Lower bound again, but asserted as the exact ceiling of what a caller can ask for.
  const atLowerBound = await manager.readOutput(terminal.id, {
    mode: "delta",
    afterSeq: 0,
    maxChars: TERMINAL_MAX_CHARS_MIN,
  });
  assert.equal(atLowerBound.truncated, true);
  assert.ok(atLowerBound.text.length <= TERMINAL_MAX_CHARS_MIN);
});

test("exec_command keeps the head, caps stdout at max_output_chars, and never loses the truncated flag", { timeout: 60_000 }, async (t) => {
  const workDir = makeTempDir(t);

  const full = await execCommand({
    command: LONG_OUTPUT_COMMAND,
    cwd: workDir,
    maxOutputChars: EXEC_MAX_CHARS_MAX,
  });
  assert.equal(full.truncated, false);
  assert.ok(full.stdout.includes("\n5000\n"), "untouched exec output must contain the last line");
  assert.ok(full.stdout.length > TERMINAL_MAX_CHARS_MIN);

  const capped = await execCommand({
    command: LONG_OUTPUT_COMMAND,
    cwd: workDir,
    maxOutputChars: EXEC_MAX_CHARS_MIN,
  });
  assert.equal(capped.truncated, true);
  assert.ok(
    capped.stdout.length <= EXEC_MAX_CHARS_MIN,
    `exec stdout length ${capped.stdout.length} exceeds max_output_chars=${EXEC_MAX_CHARS_MIN}`,
  );
  // Characterization of current behavior: exec_command keeps the HEAD (terminal reads keep the tail).
  assert.ok(capped.stdout.startsWith("1\n2\n"), "exec_command captures the head of stdout");
  assert.ok(!capped.stdout.includes("5000"), "exec_command drops the tail of stdout");
  assert.equal(
    capped.stdout,
    full.stdout.slice(0, capped.stdout.length),
    "capped stdout must be a contiguous prefix of the full stdout",
  );
  assertWellFormedTruncation(capped.stdout, "exec stdout head");

  // stderr shares the character budget through the same code path.
  const stderrOnly = await execCommand({
    command: `${LONG_OUTPUT_COMMAND} >&2`,
    cwd: workDir,
    maxOutputChars: EXEC_MAX_CHARS_MIN,
  });
  assert.equal(stderrOnly.truncated, true);
  assert.equal(stderrOnly.stdout, "");
  assert.ok(stderrOnly.stderr.length <= EXEC_MAX_CHARS_MIN);
  assert.ok(stderrOnly.stderr.startsWith("1\n2\n"));
  assert.ok(!stderrOnly.stderr.includes("5000"));
});

test("TerminalsService RPC boundary rejects out-of-range budgets and honors in-range ones", { timeout: 90_000 }, async (t) => {
  enableStrictMode(t);
  const workDir = makeTempDir(t);
  const manager = new TerminalManager({ loadPty: async () => undefined });
  t.after(async () => {
    await manager.disposeAll();
  });
  const resolveCaller = (ctx: RpcContext): CallerIdentity => {
    const client = ctx.metadata["x-client-id"] ?? "client-a";
    return { surface: "remote", kind: "remote_plain_client", clientId: `principal:${client}` };
  };
  const svc = new TerminalsService({ terminals: manager, resolveCaller });
  const instanceId = "t4-trunc-rpc";

  await using router = await LocalRouter.start({ port: 0 });
  const serverMesh = new Mesh(router).mount(svc, { instanceId, accessLog: false, strict: true });
  await using _serving = await serverMesh.startServing({ instanceId, accessLog: false, strict: true });
  await using clientMesh = await Mesh.connect(router);
  const meta = { instance: instanceId, metadata: { "x-client-id": "client-a" } };

  const created = await clientMesh.unary<
    { cwd?: string; cols?: number; rows?: number; shell?: string },
    TerminalInfo
  >("aa.v3.Terminals", "create", { cwd: workDir, cols: 120, rows: 40, shell: "/bin/sh" }, meta);

  await clientMesh.unary("aa.v3.Terminals", "write_input", {
    terminal_id: created.id,
    data: LONG_OUTPUT_COMMAND,
    press_enter: true,
    wait_ms: 2000,
  }, meta);

  const readDelta = async (maxChars?: number): Promise<{ text: string; truncated: boolean }> =>
    clientMesh.unary<Record<string, unknown>, { text: string; truncated: boolean }>(
      "aa.v3.Terminals",
      "read_output",
      {
        terminal_id: created.id,
        mode: "delta",
        after_seq: 0,
        ...(maxChars !== undefined ? { max_chars: maxChars } : {}),
      },
      meta,
    );

  // Wait until the fixture command finished before measuring budgets.
  const deadline = Date.now() + 20_000;
  let settled = await readDelta();
  while (!settled.text.includes("5000") && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
    settled = await readDelta();
  }
  assert.ok(settled.text.includes("5000"), "fixture command must finish before assertions");

  const expectRejected = async (field: string, call: () => Promise<unknown>): Promise<void> => {
    await assert.rejects(call, (err: unknown) => {
      assert.ok(err instanceof MeshCallError, `expected MeshCallError, got ${String(err)}`);
      assert.equal(err.code, "invalid_argument");
      const violations =
        (err.details as { violations?: Array<{ path?: string; code?: string }> } | undefined)
          ?.violations ?? [];
      assert.ok(
        violations.some((v) => v.path === field),
        `expected a schema violation on ${field}, got: ${JSON.stringify(err.details)}`,
      );
      return true;
    });
  };

  for (const bad of [0, -1, TERMINAL_MAX_CHARS_MIN - 1, TERMINAL_MAX_CHARS_MAX + 1]) {
    await expectRejected("max_chars", () => readDelta(bad));
  }
  for (const bad of [0, EXEC_MAX_CHARS_MIN - 1, EXEC_MAX_CHARS_MAX + 1]) {
    await expectRejected("max_output_chars", () =>
      clientMesh.unary("aa.v3.Terminals", "exec_command", {
        command: LONG_OUTPUT_COMMAND,
        cwd: workDir,
        max_output_chars: bad,
      }, meta),
    );
  }

  const atMin = await readDelta(TERMINAL_MAX_CHARS_MIN);
  assert.equal(atMin.truncated, true);
  assert.ok(atMin.text.length <= TERMINAL_MAX_CHARS_MIN);
  assert.ok(atMin.text.includes("5000"));

  const atMax = await readDelta(TERMINAL_MAX_CHARS_MAX);
  assert.equal(atMax.truncated, false, "upper bound must accept the whole 24k-char delta");
  assert.ok(atMax.text.includes("1\n2\n3\n"));

  const execAtMin = await clientMesh.unary<Record<string, unknown>, { stdout: string; truncated: boolean }>(
    "aa.v3.Terminals",
    "exec_command",
    { command: LONG_OUTPUT_COMMAND, cwd: workDir, max_output_chars: EXEC_MAX_CHARS_MIN },
    meta,
  );
  assert.equal(execAtMin.truncated, true);
  assert.ok(execAtMin.stdout.length <= EXEC_MAX_CHARS_MIN);

  const execAtMax = await clientMesh.unary<Record<string, unknown>, { stdout: string; truncated: boolean }>(
    "aa.v3.Terminals",
    "exec_command",
    { command: LONG_OUTPUT_COMMAND, cwd: workDir, max_output_chars: EXEC_MAX_CHARS_MAX },
    meta,
  );
  assert.equal(execAtMax.truncated, false);
  assert.ok(execAtMax.stdout.includes("\n5000\n"));
});

test("local MCP terminal_read/run_shell propagate truncation end-to-end and clamp out-of-range budgets", { timeout: 90_000 }, async (t) => {
  const workDir = makeTempDir(t);
  const manager = new TerminalManager({ loadPty: async () => undefined });
  t.after(async () => {
    await manager.disposeAll();
  });
  const terminal = await manager.create({ cwd: workDir, cols: 120, rows: 40, shell: "/bin/sh" });
  await manager.write(terminal.id, `${LONG_OUTPUT_COMMAND}; echo ${LONG_OUTPUT_MARKER}\n`);

  // Minimal wiring: MCP tool dispatch only needs the device identity, the policy gate and a real
  // TerminalManager; state/hub members are irrelevant for run_shell and terminal_read.
  const ctx = {
    dataDir: workDir,
    connectorVersion: "test",
    terminals: manager,
    getDeviceId: () => "dev_t4_local",
    getDeviceName: () => "t4-local",
    getMode: () => null,
    isMcpAllowed: () => true,
    getToken: () => "test-token",
  } as unknown as LocalMcpContext;

  const callTool = async (
    name: string,
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const res = await handleLocalMcpJsonRpc(ctx, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name, arguments: args },
    });
    assert.ok(res && res.result, `MCP tools/call returned no result: ${JSON.stringify(res)}`);
    const result = res.result as { isError: boolean; structuredContent?: Record<string, unknown> };
    assert.equal(result.isError, false, `MCP ${name} failed: ${JSON.stringify(result)}`);
    assert.ok(result.structuredContent, `MCP ${name} returned no structuredContent`);
    return result.structuredContent;
  };

  // Wait for the fixture through MCP itself (this is the path clients actually use).
  const deadline = Date.now() + 20_000;
  let readPayload = await callTool("terminal_read", {
    terminal_id: terminal.id,
    mode: "delta",
    after_seq: 0,
    max_chars: TERMINAL_MAX_CHARS_MIN,
  });
  while (!String(readPayload.text).includes("5000") && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
    readPayload = await callTool("terminal_read", {
      terminal_id: terminal.id,
      mode: "delta",
      after_seq: 0,
      max_chars: TERMINAL_MAX_CHARS_MIN,
    });
  }

  assert.equal(readPayload.truncated, true, "terminal_read must surface truncated=true over MCP");
  assert.ok(String(readPayload.text).length <= TERMINAL_MAX_CHARS_MIN);
  assert.ok(String(readPayload.text).includes("5000"));

  const screenPayload = await callTool("terminal_read", {
    terminal_id: terminal.id,
    mode: "screen",
    max_chars: TERMINAL_MAX_CHARS_MIN,
  });
  assert.equal(screenPayload.truncated, true);
  assert.ok(String(screenPayload.text).length <= TERMINAL_MAX_CHARS_MIN);
  assert.ok(String(screenPayload.text).includes("5000"));

  const shellPayload = await callTool("run_shell", {
    command: LONG_OUTPUT_COMMAND,
    cwd: workDir,
    max_output_chars: EXEC_MAX_CHARS_MIN,
  });
  assert.equal(shellPayload.truncated, true, "run_shell must surface truncated=true over MCP");
  assert.ok(String(shellPayload.stdout).length <= EXEC_MAX_CHARS_MIN);

  // Out-of-range MCP budgets are clamped (invalid_argument validation only happens at the RPC
  // boundary); a too-small budget must therefore behave like the 512 minimum.
  const clampedLow = await callTool("terminal_read", {
    terminal_id: terminal.id,
    mode: "delta",
    after_seq: 0,
    max_chars: 100,
  });
  assert.equal(String(clampedLow.text).length, TERMINAL_MAX_CHARS_MIN);
  assert.equal(clampedLow.truncated, true);

  const clampedHigh = await callTool("terminal_read", {
    terminal_id: terminal.id,
    mode: "delta",
    after_seq: 0,
    max_chars: 1_000_000,
  });
  assert.equal(clampedHigh.truncated, false);

  const shellClamped = await callTool("run_shell", {
    command: LONG_OUTPUT_COMMAND,
    cwd: workDir,
    max_output_chars: 1,
  });
  assert.equal(shellClamped.truncated, true);
  assert.equal(String(shellClamped.stdout).length, EXEC_MAX_CHARS_MIN);

  // terminal_write returns both the rendered screen tail and the ANSI-stripped delta tail, and
  // applies the same max_chars budget to each of them.
  const writePayload = await callTool("terminal_write", {
    terminal_id: terminal.id,
    data: "seq 1 3000",
    press_enter: true,
    wait_ms: 15_000,
    max_chars: TERMINAL_MAX_CHARS_MIN,
  });
  assert.equal(writePayload.truncated, true);
  assert.ok(String(writePayload.text).length <= TERMINAL_MAX_CHARS_MIN);
  assert.ok(String(writePayload.delta_text).length <= TERMINAL_MAX_CHARS_MIN);
  assert.ok(String(writePayload.text).includes("3000"), "screen tail must contain the newest line");
  assert.ok(
    String(writePayload.delta_text).includes("3000"),
    "delta tail must contain the newest line",
  );
  assertWellFormedTruncation(String(writePayload.delta_text), "terminal_write delta tail");
});

test("truncation never splits a surrogate pair (emoji/CJK stay valid UTF-8 on screen, delta and exec)", { timeout: 120_000 }, async (t) => {
  enableStrictMode(t);
  const { manager, terminal, run } = await startPipeTerminal(t);
  const marker = "T4_EMOJI_DONE";
  await run(emojiSpamCommand(1000), marker);

  const fullScreen = await manager.readOutput(terminal.id, {
    mode: "screen",
    maxChars: TERMINAL_MAX_CHARS_MAX,
  });
  const fullDelta = await manager.readOutput(terminal.id, {
    mode: "delta",
    afterSeq: 0,
    maxChars: TERMINAL_MAX_CHARS_MAX,
  });
  assert.ok(fullDelta.text.includes("中文结束"), "fixture must emit multi-byte CJK text");
  assert.ok(
    fullScreen.text.length > TERMINAL_MAX_CHARS_MIN + 80,
    `fixture must be longer than the sweep range, got ${fullScreen.text.length}`,
  );
  assertWellFormedTruncation(fullScreen.text, "untruncated screen");

  // Sweep the cut position across the astral characters: roughly half of these offsets used to
  // land inside a surrogate pair and produced a lone surrogate (U+FFFD at the client).
  const sweepEnd = Math.min(fullScreen.text.length, TERMINAL_MAX_CHARS_MIN + 80);
  let screenCases = 0;
  for (let maxChars = TERMINAL_MAX_CHARS_MIN; maxChars <= sweepEnd; maxChars += 1) {
    const res = await manager.readOutput(terminal.id, { mode: "screen", maxChars });
    assert.ok(res.text.length <= maxChars, `screen length ${res.text.length} > max_chars=${maxChars}`);
    assert.equal(res.truncated, true, `screen read with max_chars=${maxChars} must be truncated`);
    assertWellFormedTruncation(res.text, `screen max_chars=${maxChars}`);
    screenCases += 1;
  }
  assert.ok(screenCases > 40, `expected a meaningful sweep, only ran ${screenCases} cases`);

  let deltaCases = 0;
  for (let maxChars = TERMINAL_MAX_CHARS_MIN; maxChars <= sweepEnd; maxChars += 1) {
    const res = await manager.readOutput(terminal.id, {
      mode: "delta",
      afterSeq: 0,
      maxChars,
    });
    assert.ok(res.text.length <= maxChars, `delta length ${res.text.length} > max_chars=${maxChars}`);
    assert.equal(res.truncated, true);
    assertWellFormedTruncation(res.text, `delta max_chars=${maxChars}`);
    deltaCases += 1;
  }
  assert.ok(deltaCases > 40);

  // exec_command head-truncation: previously max_output_chars=513 left a lone high surrogate.
  const workDir = makeTempDir(t);
  const execEmoji = `${JSON.stringify(process.execPath)} -e "process.stdout.write('\\u{1F600}'.repeat(20000))"`;
  for (const maxOutputChars of [512, 513, 514, 1000, 1001, 16_000]) {
    const res = await execCommand({ command: execEmoji, cwd: workDir, maxOutputChars });
    assert.equal(res.truncated, true, `exec max_output_chars=${maxOutputChars} must be truncated`);
    assert.ok(
      res.stdout.length <= maxOutputChars,
      `exec stdout length ${res.stdout.length} > max_output_chars=${maxOutputChars}`,
    );
    assert.ok(res.stdout.length >= maxOutputChars - 1);
    assertWellFormedTruncation(res.stdout, `exec max_output_chars=${maxOutputChars}`);
  }

  // Byte-cap path: 4-byte code points hit `maxOutputChars * 4` bytes before the char budget.
  const byteCapped = await execCommand({ command: execEmoji, cwd: workDir, maxOutputChars: 1024 });
  assert.equal(byteCapped.truncated, true);
  assert.ok(byteCapped.stdout.length <= 1024);
  assertWellFormedTruncation(byteCapped.stdout, "exec byte-capped stdout");
});
