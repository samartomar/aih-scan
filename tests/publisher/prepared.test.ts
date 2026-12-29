import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { AI_EFFORT_LEVELS } from "../../src/host/skillspector.js";
import {
  checkPreparedCandidate,
  validatePreparedImport,
} from "../../tools/publisher/candidate.mjs";
import {
  AGENT_EFFORTS,
  aiEligible,
  eligibleEvidence,
  exportCandidate,
  importCandidate,
  loadRuntime,
  maintenancePythonPath,
  mergePrepared,
  type PreparedAssessment,
  type PreparedRuntime,
  recoverPrepared,
  scanPrepared,
  validateContent,
  validateManifest,
  verifyCandidate,
  verifyResult,
  workerLaunchBudget,
  writeCheckpointAtomic,
} from "../../tools/publisher/prepared.mjs";
import {
  digest,
  downloadArchive,
  extractArchive,
  readArchive,
  writeArchive,
} from "../../tools/publisher/prepared-archive.mjs";
import { sealProducerContext } from "../../tools/publisher/producer.mjs";
import { fakeAnalyzer, skillSpectorReport } from "../support/analyzer-cli-v1.js";
import { compatibleAiServiceV1 } from "../support/compatible-ai-service-v1.js";
import { nativeNodeCli } from "../support/native-node-cli.js";
import { readPackedPackage } from "../support/npm-pack-output.js";
import { publisherTransport } from "../support/publisher-transport.js";
import { fixtureRoot, readBytes } from "../support/scan-v1-fixture.js";

const repo = resolve(import.meta.dirname, "../..");
const root = mkdtempSync(join(tmpdir(), "scan-prepared-proof-"));
const hash = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
let consumer: string, tarball: string, runtime: PreparedRuntime;
const scanner = { name: "@aihq/scan", version: "0.1.5", tarballSha256: "" };
const assessment = {
  mode: "ai",
  tools: ["aih-trust-lint", "skillspector"],
  provider: "openai_compatible",
  baseUrl: "https://api.deepseek.com",
  credentialVariable: "DEEPSEEK_API",
  model: "deepseek-flash",
  reasoningEffort: "none",
  structuredOutputMethod: "function_calling",
};
beforeAll(async () => {
  const npm = join(dirname(process.execPath), "node_modules/npm/bin/npm-cli.js");
  const npmPath = existsSync(npm)
    ? npm
    : resolve(dirname(process.execPath), "../lib/node_modules/npm/bin/npm-cli.js");
  if (process.env.AIH_SCAN_PACKED_TARBALL) tarball = resolve(process.env.AIH_SCAN_PACKED_TARBALL);
  else {
    const staging = join(root, "package");
    mkdirSync(staging);
    execFileSync(
      process.execPath,
      [
        join(repo, "node_modules/typescript/bin/tsc"),
        "-p",
        join(repo, "tsconfig.build.json"),
        "--outDir",
        join(staging, "dist"),
      ],
      { windowsHide: true },
    );
    const manifest = JSON.parse(readFileSync(join(repo, "package.json"), "utf8"));
    for (const path of ["package.json", "README.md", "LICENSE", ...manifest.files])
      if (path !== "dist") cpSync(join(repo, path), join(staging, path), { recursive: true });
    const packed = readPackedPackage(
      execFileSync(
        process.execPath,
        [npmPath, "pack", "--ignore-scripts", "--json", "--pack-destination", root],
        { cwd: staging, encoding: "utf8", windowsHide: true },
      ),
    );
    tarball = join(root, packed.filename);
  }
  scanner.tarballSha256 = hash(readFileSync(tarball));
  consumer = join(root, "consumer");
  mkdirSync(consumer);
  writeFileSync(
    join(consumer, "package.json"),
    '{"name":"prepared-proof","version":"1.0.0","private":true,"type":"module"}',
  );
  execFileSync(
    process.execPath,
    [npmPath, "install", "--ignore-scripts", "--no-audit", "--no-fund", tarball],
    { cwd: consumer, stdio: "pipe", windowsHide: true },
  );
  runtime = await loadRuntime(consumer, tarball, scanner);
}, 120000);
afterAll(() => rmSync(root, { recursive: true, force: true }));
afterEach(() => vi.unstubAllEnvs());

let sequence = 0;
async function prepared(
  families: Record<string, Record<string, string>>,
  chosen: PreparedAssessment = assessment,
) {
  const folder = join(root, `case-${sequence++}`),
    content = join(folder, "content");
  mkdirSync(content, { recursive: true });
  const items = [];
  for (const [path, files] of Object.entries(families)) {
    const inventory = [];
    for (const [local, text] of Object.entries(files)) {
      const target = join(content, path, local);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, text);
      chmodSync(target, 0o644);
      inventory.push({ path: local, mode: "100644", sha256: hash(text) });
    }
    const key = await runtime.contracts.scanKeyOf(
      Object.entries(files).map(([path, text]) => ({
        path,
        mode: "100644" as const,
        bytes: new TextEncoder().encode(text),
      })),
    );
    if (key.status !== "ok") throw new Error("Fixture key");
    items.push({
      path,
      scanKey: key.scanKey,
      files: inventory,
      labels: { caller: `unsigned-${path}` },
    });
  }
  const manifest = { format: "aih-scan-prepared/1", scanner, assessment: chosen, items };
  const bytes = Buffer.from(JSON.stringify(manifest)),
    manifestPath = join(folder, "manifest.json");
  writeFileSync(manifestPath, bytes);
  return {
    folder,
    content,
    manifest,
    manifestPath,
    manifestSha256: hash(bytes),
    consumer,
    tarball,
    out: join(folder, "state"),
    concurrency: 2,
    workerMemoryMiB: 1,
    reserveMemoryMiB: 0,
  };
}
const skill = {
  "SKILL.md": "---\nname: greeter\ndescription: Greets users.\n---\n# Greeting\nSay hello.\n",
};
const staticAssessment = { mode: "static", tools: ["aih-trust-lint", "skillspector"] };
const { version: staticVersion, wheelSha256: staticWheelSha256 } = JSON.parse(
  readFileSync(join(repo, "tools/analyzers/skillspector/maintenance/static/artifact.json"), "utf8"),
);
const reviewedStatic = {
  ...staticAssessment,
  skillspector: { version: staticVersion, wheelSha256: staticWheelSha256 },
};
const cliAssessment = {
  mode: "ai",
  tools: ["aih-trust-lint", "skillspector"],
  provider: "claude_cli",
  model: "claude-opus-5-5",
  effort: "medium",
};

describe("prepared manifest and exact inventory", () => {
  it.runIf(process.env.AIH_SCAN_TEST_SKILLSPECTOR !== undefined)(
    "rejects installed module shadowing and alternate bytecode carriers",
    () => {
      execFileSync(
        maintenancePythonPath(process.env.AIH_SCAN_TEST_SKILLSPECTOR!),
        ["-I", join(repo, "tests/support/maintenance-verifier.test.py")],
        { windowsHide: true, stdio: "pipe" },
      );
    },
  );

  it("binds the adaptive detector profile to explicit K3 max assessments and summaries", async () => {
    const setup = await prepared({ item: skill });
    const single = { ...cliAssessment, provider: "kimi_cli", model: "k3", effort: "max" };
    const profile = "adaptive-ssd/1" as const;
    const adaptive = { ...single, profile };
    const validate = (assessment: object) => {
      const bytes = Buffer.from(JSON.stringify({ ...setup.manifest, assessment }));
      return validateManifest(bytes, hash(bytes)).assessment;
    };
    expect(validate(single)).toEqual(single);
    expect(validate(adaptive)).toEqual(adaptive);
    for (const invalid of [
      { ...adaptive, model: "kimi-for-coding" },
      { ...adaptive, effort: "low" },
      { ...adaptive, profile: "adaptive-ssd/2" },
      { ...cliAssessment, profile },
      { ...assessment, profile },
      { ...staticAssessment, profile },
    ])
      expect(() => validate(invalid)).toThrow();

    const summary = (profileFields: object) => ({
      origin: "published",
      coverage: "complete",
      tools: [
        { tool: "aih-trust-lint", result: "pass" },
        {
          tool: "skillspector",
          mode: "ai",
          version: "2.14.0",
          result: "pass",
          ai: {
            via: "cli",
            provider: "kimi_cli",
            model: "k3",
            effort: "max",
            client: { name: "kimi", version: "2.11.1" },
            ...profileFields,
          },
        },
      ],
    });
    expect(aiEligible(summary({ profile }), { assessment: adaptive })).toBe(true);
    expect(aiEligible(summary({}), { assessment: adaptive })).toBe(false);
    expect(aiEligible(summary({ profile }), { assessment: single })).toBe(false);
    expect(aiEligible(summary({}), { assessment: single })).toBe(true);
  });

  it("locates the maintenance verifier interpreter beside the selected executable", () => {
    expect(maintenancePythonPath("C:\\tools\\venv\\Scripts\\skillspector.exe", "win32")).toBe(
      "C:\\tools\\venv\\Scripts\\python.exe",
    );
    expect(maintenancePythonPath("/tmp/venv/bin/skillspector", "linux")).toBe(
      "/tmp/venv/bin/python",
    );
  });
  it("binds maintenance identity and rejects invalid TP4 controls without requests", async () => {
    const setup = await prepared({ item: skill });
    const artifact = JSON.parse(
      readFileSync(join(repo, "tools/analyzers/skillspector/maintenance/artifact.json"), "utf8"),
    );
    const valid = {
      version: artifact.version,
      wheelSha256: artifact.wheelSha256,
      tp4: { maxFiles: 256, maxFindings: 256, maxBatches: 256 },
    };
    const validate = (skillspector: unknown) => {
      const bytes = Buffer.from(
        JSON.stringify({ ...setup.manifest, assessment: { ...assessment, skillspector } }),
      );
      return validateManifest(bytes, hash(bytes));
    };
    expect(validate(valid).assessment.skillspector).toEqual(valid);
    for (const value of [0, -1, 1.5, "256", 4097, null])
      expect(() => validate({ ...valid, tp4: { ...valid.tp4, maxFiles: value } })).toThrow(
        "TP4 capacity",
      );
    expect(() => validate({ ...valid, version: "2.13.3" })).toThrow("identity");
    expect(() =>
      validate({
        ...valid,
        version: "2.13.3+aih.1.beab0672042e0e41eab09e381ccecd8a9db96d34a78dacddf16c737dd73cc855",
      }),
    ).toThrow("identity");
    expect(() =>
      validate({
        ...valid,
        version: "2.13.4+aih.1.8ef6704a6123a29c3c219a6b3bee3ff419f6a75fc428a469bf7a46fc88c05159",
        wheelSha256: "f40324a28badbfd01c46fe2e77e9d2a0be2df874317d1ca84710b1ccb4e8aab8",
      }),
    ).toThrow("identity");
    expect(() =>
      validate({
        ...valid,
        version: "2.13.4+aih.1.4ad76d9621cde6753dc73beb47b6f602db64893cd577cdfdf974c0a1e284b4aa",
        wheelSha256: "2e361e6fc6255d0ca32d5fdf0fd4c0ca559b0a9a74ad6bfdcdf208c76fb18284",
      }),
    ).toThrow("identity");
    expect(() => validate({ ...valid, wheelSha256: "0".repeat(64) })).toThrow("identity");
    expect(
      validateManifest(Buffer.from(JSON.stringify(setup.manifest)), setup.manifestSha256)
        .assessment,
    ).not.toHaveProperty("skillspector");

    const ss = fakeAnalyzer(setup.folder, "skillspector", {
      versionText: `SkillSpector v${artifact.version}`,
      outputFlag: "--output",
      report: null,
    });
    vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
    vi.stubEnv("DEEPSEEK_API", "fixture-only-not-a-real-key");
    for (const invalid of [
      { ...valid, tp4: { ...valid.tp4, maxFiles: 0 } },
      { ...valid, wheelSha256: "0".repeat(64) },
    ]) {
      const bytes = Buffer.from(
        JSON.stringify({ ...setup.manifest, assessment: { ...assessment, skillspector: invalid } }),
      );
      writeFileSync(setup.manifestPath, bytes);
      await expect(scanPrepared({ ...setup, manifestSha256: hash(bytes) })).rejects.toThrow();
      expect(ss.calls()).toEqual([]);
      expect(existsSync(setup.out)).toBe(false);
    }
  });

  it("durably records unsigned host refusal diagnostics when a child input disappears", async () => {
    const setup = await prepared({ item: skill });
    const attempt = join(setup.folder, "failed-state/attempts/one");
    mkdirSync(attempt, { recursive: true });
    const request = join(attempt, "request.json");
    writeFileSync(
      request,
      JSON.stringify({
        scanner,
        assessment: { mode: "static", tools: assessment.tools },
        consumer,
        tarball,
        folder: join(setup.folder, "missing-input"),
        item: setup.manifest.items[0],
        out: join(attempt, "output"),
      }),
    );
    execFileSync(
      process.execPath,
      [join(repo, "tools/publisher/prepared.mjs"), "worker", request],
      {
        windowsHide: true,
      },
    );
    const receipt = JSON.parse(readFileSync(join(attempt, "result.json"), "utf8"));
    expect(receipt.record).toMatchObject({ status: "failed", detail: "refused" });
    expect(receipt.record.notes).toEqual([
      "not-a-folder: the folder does not exist or cannot be read",
    ]);
    expect(receipt.record).not.toHaveProperty("summary");
  });
  it("accepts only explicit positive safe integer AI concurrency and keeps static controls empty", async () => {
    const setup = await prepared({ item: skill });
    const validate = (controls: Record<string, unknown>) => {
      const bytes = Buffer.from(JSON.stringify({ ...setup.manifest, assessment: controls }));
      return validateManifest(bytes, hash(bytes));
    };
    expect(validate({ ...assessment, llmConcurrency: 24 }).assessment).toMatchObject({
      llmConcurrency: 24,
    });
    expect(validate(assessment).assessment).not.toHaveProperty("llmConcurrency");
    for (const value of [0, -1, 1.5, "10", null, Number.MAX_SAFE_INTEGER + 1])
      expect(() => validate({ ...assessment, llmConcurrency: value })).toThrow("concurrency");
    expect(() => validate({ mode: "static", tools: assessment.tools, llmConcurrency: 2 })).toThrow(
      "Static assessment",
    );
  });
  it("binds the exact reviewed parser pin to static manifests without admitting AI or TP4 controls", async () => {
    const setup = await prepared({ item: skill });
    const validate = (controls: Record<string, unknown>) => {
      const bytes = Buffer.from(JSON.stringify({ ...setup.manifest, assessment: controls }));
      return validateManifest(bytes, hash(bytes));
    };
    expect(validate(reviewedStatic).assessment).toEqual(reviewedStatic);
    for (const wrong of [
      { ...reviewedStatic.skillspector, version: "2.13.7" },
      { ...reviewedStatic.skillspector, wheelSha256: "a".repeat(64) },
      { ...reviewedStatic.skillspector, tp4: { maxFiles: 128 } },
      { version: staticVersion },
    ])
      expect(() => validate({ ...reviewedStatic, skillspector: wrong })).toThrow();
    expect(() => validate({ ...assessment, skillspector: reviewedStatic.skillspector })).toThrow();
    expect(() => validate({ ...reviewedStatic, model: "fixture" })).toThrow("Static assessment");
  });
  it("accepts a signed-in Claude CLI profile only with an explicit model and effort and no HTTP controls", async () => {
    const setup = await prepared({ item: skill });
    const validate = (controls: Record<string, unknown>) => {
      const bytes = Buffer.from(JSON.stringify({ ...setup.manifest, assessment: controls }));
      return validateManifest(bytes, hash(bytes));
    };
    expect(validate(cliAssessment).assessment).toEqual(cliAssessment);
    expect(
      validate({ ...cliAssessment, model: "claude-sonnet-4-5-20250929" }).assessment.model,
    ).toBe("claude-sonnet-4-5-20250929");
    // The publisher's effort list is the scanner's: a level cannot validate here and be refused there.
    expect([...AGENT_EFFORTS]).toEqual([...AI_EFFORT_LEVELS]);
    expect(validate({ ...cliAssessment, llmConcurrency: 2 }).assessment).toMatchObject({
      llmConcurrency: 2,
    });
    const { model: _model, ...noModel } = cliAssessment;
    const { effort: _effort, ...noEffort } = cliAssessment;
    for (const refused of [
      noModel,
      noEffort,
      { ...cliAssessment, model: "" },
      ...[
        "opus",
        "default",
        "opusplan",
        "fable",
        "claude-opus",
        "claude-opus-latest",
        "claude-opus-5-5[1m]",
        "Claude-Opus-5-5",
      ].map((model) => ({ ...cliAssessment, model })),
      { ...cliAssessment, effort: "turbo" },
      { ...cliAssessment, provider: "gemini_cli" },
      { ...cliAssessment, baseUrl: "https://api.deepseek.com" },
      { ...cliAssessment, credentialVariable: "DEEPSEEK_API" },
      { ...cliAssessment, reasoningEffort: "none" },
      { ...cliAssessment, structuredOutputMethod: "function_calling" },
      { ...assessment, effort: "medium" },
    ])
      expect(() => validate(refused), JSON.stringify(refused)).toThrow();
  });
  it("accepts only a positive safe integer manifest revision", async () => {
    const setup = await prepared({ item: skill }, staticAssessment);
    const validate = (revision: unknown) => {
      const bytes = Buffer.from(JSON.stringify({ ...setup.manifest, revision }));
      return validateManifest(bytes, hash(bytes));
    };
    expect(validate(2).revision).toBe(2);
    for (const revision of [0, -1, 1.5, "2", null, Number.MAX_SAFE_INTEGER + 1])
      expect(() => validate(revision), String(revision)).toThrow("revision");
  });
  it("validates explicit model token metadata without accepting a caller registry path", async () => {
    const setup = await prepared({ item: skill });
    const validate = (controls: Record<string, unknown>) => {
      const bytes = Buffer.from(JSON.stringify({ ...setup.manifest, assessment: controls }));
      return validateManifest(bytes, hash(bytes));
    };
    const modelTokenLimits = { contextLength: 1048576, maxOutputTokens: 131072 };
    expect(validate({ ...assessment, modelTokenLimits }).assessment).toMatchObject({
      modelTokenLimits,
    });
    expect(validate({ ...cliAssessment, modelTokenLimits }).assessment).toMatchObject({
      modelTokenLimits,
    });
    expect(validate(assessment).assessment).not.toHaveProperty("modelTokenLimits");
    for (const value of [0, -1, 1.5, "10", null, Number.MAX_SAFE_INTEGER + 1]) {
      expect(() =>
        validate({
          ...assessment,
          modelTokenLimits: { ...modelTokenLimits, contextLength: value },
        }),
      ).toThrow("token");
      expect(() =>
        validate({
          ...assessment,
          modelTokenLimits: { ...modelTokenLimits, maxOutputTokens: value },
        }),
      ).toThrow("token");
    }
    for (const value of [
      null,
      [],
      "registry.json",
      {},
      { contextLength: 100 },
      { maxOutputTokens: 10 },
      { ...modelTokenLimits, path: "registry.json" },
    ])
      expect(() => validate({ ...assessment, modelTokenLimits: value })).toThrow();
    expect(() =>
      validate({ ...assessment, modelTokenLimits: { contextLength: 100, maxOutputTokens: 101 } }),
    ).toThrow("context");
    expect(() => validate({ ...assessment, modelRegistry: "registry.json" })).toThrow();
    expect(() => validate({ mode: "static", tools: assessment.tools, modelTokenLimits })).toThrow(
      "Static assessment",
    );
  });
  it("atomically flushes and replaces a native checkpoint using a writable descriptor", () => {
    const path = join(root, "native-checkpoint.json");
    writeCheckpointAtomic(path, { completed: ["first"] });
    writeCheckpointAtomic(path, { completed: ["first", "second"] });
    expect(JSON.parse(readFileSync(path, "utf8"))).toEqual({ completed: ["first", "second"] });
  });
  it("retains outstanding worker reservations across refill waves without double-counting resident memory", () => {
    // Initial headroom is 800 MiB. Three unallocated 200 MiB workers remain after
    // a fast peer finishes; only one replacement can be reserved, even if RSS lags.
    expect(workerLaunchBudget(1000, 200, 800, 600)).toBe(200);
    expect(workerLaunchBudget(1000, 200, 800, 800)).toBe(0);
    // If those residents are reflected in free RAM, do not subtract their whole
    // reservation from free RAM again: the remaining estimate still permits one.
    expect(workerLaunchBudget(400, 200, 800, 600)).toBe(200);
    expect(workerLaunchBudget(150, 200, 800, 600)).toBe(0);
  });
  it("binds bytes, paths, modes and keys, across unrelated content families", async () => {
    const setup = await prepared({
      "plain-skill": skill,
      "plugin-family": {
        "plugin.json": '{"name":"example"}',
        "agents/helper.md": "Summarise text.",
      },
    });
    const manifest = validateManifest(readFileSync(setup.manifestPath), setup.manifestSha256);
    expect((await validateContent(manifest, setup.content, runtime)).size).toBe(2);
    writeFileSync(join(setup.content, "plain-skill/SKILL.md"), "changed");
    await expect(validateContent(manifest, setup.content, runtime)).rejects.toThrow(
      "digest mismatch",
    );
  });
  it("refuses malformed manifests, traversal, expected key changes and extra files", async () => {
    const setup = await prepared({ item: skill });
    expect(() => validateManifest(readFileSync(setup.manifestPath), "0".repeat(64))).toThrow(
      "digest",
    );
    const changed = structuredClone(setup.manifest);
    changed.items[0]!.path = "../escape";
    const unsafe = Buffer.from(JSON.stringify(changed));
    expect(() => validateManifest(unsafe, hash(unsafe))).toThrow("relative path");
    const notLoopback = {
      ...setup.manifest,
      assessment: { ...assessment, baseUrl: "http://127.example.com" },
    };
    const notLoopbackBytes = Buffer.from(JSON.stringify(notLoopback));
    expect(() => validateManifest(notLoopbackBytes, hash(notLoopbackBytes))).toThrow(
      "HTTPS or loopback",
    );
    for (const version of ["0.0.0-dev", "0.0.0-rc.1", "0.0.0-dev.1+x", "v0.0.0"]) {
      const badScanner = { ...setup.manifest, scanner: { ...setup.manifest.scanner, version } };
      const badScannerBytes = Buffer.from(JSON.stringify(badScanner));
      expect(() => validateManifest(badScannerBytes, hash(badScannerBytes))).toThrow(
        "Invalid scanner identity",
      );
    }
    changed.items[0]!.path = "item";
    changed.items[0]!.scanKey = `git-sha1:${"a".repeat(40)}`;
    await expect(validateContent(changed, setup.content, runtime)).rejects.toThrow("key mismatch");
    writeFileSync(join(setup.content, "item/extra.txt"), "x");
    await expect(validateContent(setup.manifest, setup.content, runtime)).rejects.toThrow(
      "extra inventory",
    );
  });
  it.runIf(process.platform !== "win32")("refuses mode-only changes and links", async () => {
    const setup = await prepared({ item: skill });
    const file = join(setup.content, "item/SKILL.md");
    chmodSync(file, 0o755);
    await expect(validateContent(setup.manifest, setup.content, runtime)).rejects.toThrow(
      "mode mismatch",
    );
    chmodSync(file, 0o644);
    symlinkSync("SKILL.md", join(setup.content, "item/link"));
    await expect(validateContent(setup.manifest, setup.content, runtime)).rejects.toThrow("Links");
  });
  it("refuses installed scanner bytes that differ from the reviewed package", async () => {
    await expect(
      loadRuntime(consumer, tarball, { ...scanner, tarballSha256: "0".repeat(64) }),
    ).rejects.toThrow("tarball digest");
  });
  it("matches declared executable modes using actual bytes through the portable installed reader", async () => {
    const setup = await prepared({ item: { "script.sh": "#!/bin/sh\necho hello\n" } });
    const item = setup.manifest.items[0]!;
    item.files[0]!.mode = "100755";
    if (process.platform !== "win32") chmodSync(join(setup.content, "item/script.sh"), 0o755);
    const key = await runtime.contracts.scanKeyOf([
      {
        path: "script.sh",
        mode: "100755",
        bytes: readFileSync(join(setup.content, "item/script.sh")),
      },
    ]);
    if (key.status !== "ok") throw new Error("Fixture executable key");
    item.scanKey = key.scanKey;
    await validateContent(setup.manifest, setup.content, runtime);
    vi.stubEnv("AIH_SCAN_SKILLSPECTOR", "none");
    const result = await runtime.host.scan(
      {
        format: "aih-scan-request/1",
        origin: "published",
        items: [{ path: join(setup.content, "item"), executable: ["script.sh"] }],
      },
      { outDir: join(setup.folder, "mode-output") },
    );
    const resultItem = result.results[0];
    if (resultItem?.status !== "ok") throw new Error("Fixture result");
    const summaryPath = resultItem.summaryPath;
    const read = runtime.read.readSummary(readFileSync(summaryPath));
    if (read.status !== "ok") throw new Error("Fixture summary");
    const summary = read.summary;
    const record = {
      status: "incomplete",
      summary: "summary.json",
      summarySha256: hash(readFileSync(summaryPath)),
      sarif: summary.sarif,
      elapsedMs: 1,
    };
    expect(
      (
        await verifyResult(
          dirname(summaryPath),
          record,
          [item],
          setup.manifest,
          setup.content,
          runtime,
        )
      ).eligible,
    ).toBe(false);
  });
});

it("admits only explicitly reviewed exact partial evidence through hosted intake and signing preparation", async () => {
  const setup = await prepared({ item: skill }, staticAssessment);
  // Preserve the real prepared configuration and the installed producer's output bytes.
  // Control detector outcomes at the adapter boundary without a native child process.
  const run = await scanPrepared({ ...setup, signal: AbortSignal.abort() });
  const receipt = JSON.parse(readFileSync(run.receiptPath, "utf8"));
  const key = setup.manifest.items[0]!.scanKey;
  const modulePath = join(setup.consumer, "node_modules/@aihq/scan/dist/host/scan.js");
  const { scanWith } = (await import(
    pathToFileURL(modulePath).href
  )) as typeof import("../../src/host/scan.js");
  const retainedResult = async (coverage: "complete" | "partial") => {
    const scanned = await scanWith(
      {
        format: "aih-scan-request/1",
        origin: "published",
        mode: "static",
        tools: staticAssessment.tools,
        items: [{ path: join(setup.content, "item") }],
      },
      { outDir: join(run.root, coverage) },
      {
        adapters: {
          skillspector: {
            id: "skillspector",
            version: "2.14.0",
            async run() {
              return {
                status: "ran",
                version: "2.14.0",
                mode: "static",
                findings: [],
                ...(coverage === "partial" && { failedPart: "Static command check incomplete" }),
              };
            },
          },
        },
      },
    );
    const entry = scanned.results[0];
    if (entry?.status !== "ok") throw new Error("Expected retained output from installed scanner");
    const bytes = readFileSync(entry.summaryPath);
    const parsed = runtime.read.readSummary(bytes);
    if (parsed.status !== "ok") throw new Error("Expected an intact retained summary");
    expect(parsed.summary.coverage).toBe(coverage);
    const local = (path: string) => relative(run.root, path).split(sep).join("/");
    return {
      status: coverage === "complete" ? "complete-static" : "incomplete",
      summary: local(entry.summaryPath),
      summarySha256: hash(bytes),
      sarif: parsed.summary.sarif.map(({ path, sha256 }) => ({
        path: local(join(dirname(entry.summaryPath), ...path.split("/"))),
        sha256,
      })),
      elapsedMs: null,
    };
  };
  receipt.results[key] = await retainedResult("partial");
  const receiptBytes = JSON.stringify(receipt);
  writeFileSync(run.receiptPath, receiptBytes);
  const receiptSha256 = hash(receiptBytes);
  const original = readFileSync(join(run.root, receipt.results[key].summary));
  const evidence = {
    format: "aih-scan-complete-path-evidence/1",
    scanKey: key,
    attempts: [
      {
        receiptSha256,
        summarySha256: hash(original),
        analyzerVersion: "2.14.0",
        coverage: "partial",
        reason: "failed",
      },
    ],
  };
  const evidenceBytes = JSON.stringify(evidence);
  const evidencePath = join(setup.folder, "complete-path-evidence", `${hash(evidenceBytes)}.json`);
  mkdirSync(dirname(evidencePath));
  writeFileSync(evidencePath, evidenceBytes);
  const review = {
    format: "aih-scan-prepared-partial-review/1",
    receiptSha256,
    results: {
      [key]: {
        summarySha256: hash(original),
        reason: "failed",
        limitation: "The static command check did not finish inspecting the document.",
        completePathEvidenceSha256: hash(evidenceBytes),
      },
    },
  };
  const partialReviewPath = join(setup.folder, "review.json");
  const reviewBytes = JSON.stringify(review);
  writeFileSync(partialReviewPath, reviewBytes);
  const options = {
    ...setup,
    receiptPath: run.receiptPath,
    partialReviewPath,
    partialReviewSha256: hash(reviewBytes),
    out: join(setup.folder, "partial.tar"),
  };
  await expect(
    exportCandidate({ ...options, partialReviewSha256: hash("wrong review") }),
  ).rejects.toThrow("Reviewed partial publication digest mismatch");
  writeFileSync(evidencePath, "{}");
  await expect(exportCandidate(options)).rejects.toThrow("Complete-path evidence digest mismatch");
  writeFileSync(evidencePath, evidenceBytes);
  const sarifPath = join(run.root, receipt.results[key].sarif[0].path);
  const sarifBytes = readFileSync(sarifPath);
  rmSync(sarifPath);
  await expect(exportCandidate(options)).rejects.toThrow("ENOENT");
  writeFileSync(sarifPath, sarifBytes);
  const exported = await exportCandidate(options);
  const descriptor = {
    format: "aih-scan-prepared-import/1",
    url: "https://example.com/partial.tar",
    allowedHosts: ["example.com"],
    archiveSha256: exported.archiveSha256,
    manifestSha256: exported.manifestSha256,
    receiptSha256: exported.receiptSha256,
    partialReviewSha256: exported.partialReviewSha256,
  };
  const descriptorBytes = Buffer.from(JSON.stringify(descriptor));
  expect(validatePreparedImport(descriptorBytes, hash(descriptorBytes))).toEqual(descriptor);
  const intakeArgs = [
    options.out,
    descriptor.archiveSha256,
    descriptor.manifestSha256,
    descriptor.receiptSha256,
    consumer,
  ] as const;
  await expect(importCandidate(...intakeArgs, join(setup.folder, "refused"))).rejects.toThrow(
    "partial publication opt-in mismatch",
  );
  const imported = join(setup.folder, "reviewed-partial");
  const checked = await importCandidate(...intakeArgs, imported, options.partialReviewSha256);
  expect(readFileSync(join(imported, checked.summaries[0]!))).toEqual(original);
  expect(JSON.parse(original.toString("utf8"))).toMatchObject({
    coverage: "partial",
    reason: "failed",
  });
  expect(readFileSync(join(imported, "partial-review.json"), "utf8")).toBe(reviewBytes);
  const { format: _format, url: _url, allowedHosts: _hosts, ...metadata } = descriptor;
  writeFileSync(
    join(imported, "prepared-import.json"),
    JSON.stringify({ execution: "local", ...metadata }),
  );
  expect(await checkPreparedCandidate(imported, consumer)).toEqual({
    execution: "local",
    count: 1,
  });
  writeFileSync(join(imported, "partial-review.json"), "{}");
  await expect(checkPreparedCandidate(imported, consumer)).rejects.toThrow(
    "Reviewed partial publication digest mismatch",
  );

  // A later complete result stops an older reviewed partial from qualifying.
  const checkpointPath = join(run.root, "checkpoint.json");
  const checkpoint = JSON.parse(readFileSync(checkpointPath, "utf8"));
  checkpoint.results[key] = await retainedResult("complete");
  writeCheckpointAtomic(checkpointPath, checkpoint);
  await expect(
    exportCandidate({ ...options, out: join(setup.folder, "stale.tar") }),
  ).rejects.toThrow("Complete evidence already exists in the prepared checkpoint");
}, 120000);

describe.runIf(process.platform !== "win32")(
  "prepared local scans through the installed public API (synthetic analyzer)",
  () => {
    function analyzer(folder: string, complete = true) {
      return fakeAnalyzer(folder, "skillspector", {
        versionText: "SkillSpector v2.14.0",
        outputFlag: "--output",
        report: skillSpectorReport([], {
          llm: complete,
          analyzerStatuses: [
            {
              analyzer_id: "semantic_security_discovery",
              status: complete ? "completed" : "failed",
            },
          ],
          provenance: {
            provider: { effective_adapter: "openai_compatible" },
            analyzers: [{ analyzer_id: "semantic_security_discovery", model: "deepseek-flash" }],
          },
        }),
      });
    }
    it("binds explicit child LLM concurrency to reuse while omission and static mode scrub ambient controls", async () => {
      const setup = await prepared({ item: skill });
      const ss = analyzer(setup.folder);
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
      vi.stubEnv("DEEPSEEK_API", "fixture-not-a-real-key");
      vi.stubEnv("SKILLSPECTOR_MAX_LLM_CONCURRENCY", "999");
      const ambientRegistry = join(setup.folder, "caller-registry.json");
      writeFileSync(ambientRegistry, "caller file must not be read or changed");
      vi.stubEnv("SKILLSPECTOR_MODEL_REGISTRY", ambientRegistry);
      const first = await scanPrepared(setup);
      expect((await scanPrepared(setup)).reused).toBe(1);
      expect(ss.calls().find((call) => call.args[0] === "scan")!.env).not.toHaveProperty(
        "SKILLSPECTOR_MAX_LLM_CONCURRENCY",
      );
      expect(ss.calls().find((call) => call.args[0] === "scan")!.env).not.toHaveProperty(
        "SKILLSPECTOR_MODEL_REGISTRY",
      );
      const bytes = Buffer.from(
        JSON.stringify({
          ...setup.manifest,
          assessment: { ...assessment, llmConcurrency: 24 },
        }),
      );
      writeFileSync(setup.manifestPath, bytes);
      const explicit = { ...setup, manifestSha256: hash(bytes) };
      const changed = await scanPrepared(explicit);
      expect(changed).toMatchObject({ reused: 0, completed: 1 });
      expect(changed.root).not.toBe(first.root);
      expect((await scanPrepared(explicit)).reused).toBe(1);
      const scans = ss.calls().filter((call) => call.args[0] === "scan");
      expect(scans).toHaveLength(2);
      expect(scans[1]!.env.SKILLSPECTOR_MAX_LLM_CONCURRENCY).toBe("24");
      const receipt = JSON.parse(readFileSync(changed.receiptPath, "utf8"));
      expect(receipt.config.assessment.llmConcurrency).toBe(24);
      expect(receipt.scheduler.concurrency).toBe(2);
      const modelTokenLimits = { contextLength: 1048576, maxOutputTokens: 131072 };
      const tokenBytes = Buffer.from(
        JSON.stringify({
          ...setup.manifest,
          assessment: { ...assessment, llmConcurrency: 24, modelTokenLimits },
        }),
      );
      writeFileSync(setup.manifestPath, tokenBytes);
      const tokenProfile = { ...setup, manifestSha256: hash(tokenBytes) };
      const tokenRun = await scanPrepared(tokenProfile);
      expect(tokenRun).toMatchObject({ reused: 0, completed: 1 });
      expect(tokenRun.root).not.toBe(changed.root);
      const tokenReceipt = JSON.parse(readFileSync(tokenRun.receiptPath, "utf8"));
      expect(tokenReceipt.config.assessment.modelTokenLimits).toEqual(modelTokenLimits);
      const record = tokenReceipt.results[setup.manifest.items[0]!.scanKey];
      const attempt = join(tokenRun.root, record.summary.split("/").slice(0, 2).join("/"));
      const registryPath = ss.calls().filter((call) => call.args[0] === "scan")[2]!
        .env.SKILLSPECTOR_MODEL_REGISTRY;
      expect(registryPath).toBe(join(attempt, "model-registry.json"));
      expect(JSON.parse(readFileSync(registryPath!, "utf8"))).toEqual({
        models: {
          "deepseek-flash": { context_length: 1048576, max_output_tokens: 131072 },
        },
      });
      expect(readFileSync(registryPath!, "utf8")).not.toContain("fixture-not-a-real-key");
      expect(await scanPrepared(tokenProfile)).toMatchObject({ reused: 1, completed: 0 });
      writeFileSync(setup.manifestPath, bytes);
      expect(await scanPrepared(explicit)).toMatchObject({ reused: 1, completed: 0 });
      expect(ss.calls().filter((call) => call.args[0] === "scan")).toHaveLength(3);
      expect(readFileSync(ambientRegistry, "utf8")).toBe("caller file must not be read or changed");
      const staticBytes = Buffer.from(
        JSON.stringify({
          ...setup.manifest,
          assessment: { mode: "static", tools: assessment.tools },
        }),
      );
      writeFileSync(setup.manifestPath, staticBytes);
      await scanPrepared({ ...setup, manifestSha256: hash(staticBytes) });
      const staticCall = ss
        .calls()
        .filter((call) => call.args[0] === "scan")
        .at(-1)!;
      expect(staticCall.args).toContain("--no-llm");
      expect(staticCall.env).not.toHaveProperty("SKILLSPECTOR_MAX_LLM_CONCURRENCY");
      expect(staticCall.env).not.toHaveProperty("SKILLSPECTOR_COMPAT_API_KEY");
      expect(staticCall.env).not.toHaveProperty("SKILLSPECTOR_MODEL_REGISTRY");
    }, 120000);
    it("exports, imports and verifies complete static evidence while partial static keys stay incomplete", async () => {
      const setup = await prepared({ item: skill }, staticAssessment);
      const ss = fakeAnalyzer(setup.folder, "skillspector", {
        versionText: "SkillSpector v2.14.0",
        outputFlag: "--output",
        report: skillSpectorReport([]),
      });
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
      const result = await scanPrepared(setup);
      const receipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
      const key = setup.manifest.items[0]!.scanKey;
      expect(receipt.results[key].status).toBe("complete-static");
      expect(ss.calls().find((call) => call.args[0] === "scan")!.args).toContain("--no-llm");
      expect((await scanPrepared(setup)).reused).toBe(1);
      const archive = join(setup.folder, "static.tar");
      const exported = await exportCandidate({
        ...setup,
        receiptPath: result.receiptPath,
        out: archive,
      });
      const imported = join(setup.folder, "static-imported");
      const checked = await importCandidate(
        archive,
        exported.archiveSha256,
        exported.manifestSha256,
        exported.receiptSha256,
        consumer,
        imported,
      );
      expect(checked.summaries).toHaveLength(1);
      const verified = await verifyCandidate(
        imported,
        exported.manifestSha256,
        exported.receiptSha256,
        consumer,
        join(imported, "scanner.tgz"),
      );
      expect(verified.summaries).toHaveLength(1);
      const summary = JSON.parse(readFileSync(join(imported, verified.summaries[0]!), "utf8"));
      expect(summary.tools.find((t: { tool: string }) => t.tool === "skillspector")).toMatchObject({
        mode: "static",
      });

      const partialSetup = await prepared({ item: skill }, staticAssessment);
      const partial = fakeAnalyzer(partialSetup.folder, "skillspector", {
        versionText: "SkillSpector v2.14.0",
        outputFlag: "--output",
        report: skillSpectorReport([], {
          analyzerStatuses: [{ analyzer_id: "static_patterns_tool_misuse", status: "degraded" }],
        }),
      });
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", partial.path);
      const partialRun = await scanPrepared(partialSetup);
      const partialReceipt = JSON.parse(readFileSync(partialRun.receiptPath, "utf8"));
      expect(partialReceipt.results[partialSetup.manifest.items[0]!.scanKey].status).toBe(
        "incomplete",
      );
      await expect(
        exportCandidate({
          ...partialSetup,
          receiptPath: partialRun.receiptPath,
          out: join(partialSetup.folder, "partial.tar"),
        }),
      ).rejects.toThrow("no complete static result");
    }, 120000);
    it("runs Kimi ACP through the installed prepared scanner with verified max-effort provenance", async () => {
      const assessment = {
        ...cliAssessment,
        provider: "kimi_cli",
        model: "kimi-for-coding",
        effort: "max",
      };
      const setup = await prepared({ item: skill }, assessment);
      const unsafeEvent = join(setup.folder, "unsafe-event");
      const bin = join(setup.folder, "bin");
      const home = join(setup.folder, "operator-home");
      mkdirSync(bin);
      mkdirSync(home);
      writeFileSync(
        join(bin, "kimi"),
        `#!${process.execPath}
const assert = require("node:assert/strict");
const fs = require("node:fs");
const readline = require("node:readline");
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("2.11.1"); process.exit(0); }
assert.deepEqual(args, ["acp"]);
const state = process.env.KIMI_CODE_HOME;
const config = fs.readFileSync(state + "/config.toml", "utf8");
assert.ok(config.includes('enabled = ["*"]'));
assert.ok(config.includes('effort = "max"'));
assert.ok(config.includes('model = "kimi-for-coding"'));
assert.ok(config.includes("max_context_size = 1048576"));
assert.equal(fs.readlinkSync(state + "/credentials"), ${JSON.stringify(join(home, ".kimi-code", "credentials"))});
assert.ok(!fs.existsSync(state + "/mcp.json"));
assert.ok(!fs.existsSync(state + "/plugins"));
assert.notEqual(process.env.HOME, ${JSON.stringify(home)});
const reply = (id, result) => console.log(JSON.stringify({ jsonrpc: "2.0", id, result }));
readline.createInterface({ input: process.stdin }).on("line", (line) => {
  const { id, method, params } = JSON.parse(line);
  if (method === "initialize") reply(id, { protocolVersion: 1, agentInfo: { version: "2.11.1" } });
  else if (method === "session/new") {
    assert.deepEqual(params.mcpServers, []);
    reply(id, { sessionId: "fixture-only", configOptions: [
      { id: "model", currentValue: "kimi-code/kimi-for-coding" },
      { id: "thinking", currentValue: "max" },
    ] });
  } else if (method === "session/prompt") {
    assert.equal(params.sessionId, "fixture-only");
    assert.deepEqual(params.prompt, [{ type: "text", text: "prompt" }]);
    if (fs.existsSync(${JSON.stringify(unsafeEvent)})) {
      console.log(JSON.stringify({ jsonrpc: "2.0", id: 99, method: "session/request_permission", params: {} }));
    }
    console.log(JSON.stringify({jsonrpc:"2.0",method:"session/update",params:{
      sessionId: params.sessionId, update: { sessionUpdate: "agent_message_chunk", content: {type:"text", text:'{"findings":[]}' } }
    }}));
    reply(id, { stopReason: "end_turn" });
  } else assert.fail("Unexpected ACP method");
});
`,
        { mode: 0o755 },
      );
      const ss = fakeAnalyzer(setup.folder, "skillspector", {
        versionText: "SkillSpector v2.14.0",
        outputFlag: "--output",
        agentCli: "claude",
        agentModel: "kimi-for-coding",
        report: skillSpectorReport([], {
          llm: true,
          analyzerStatuses: [{ analyzer_id: "semantic_security_discovery", status: "completed" }],
          provenance: {
            provider: { effective_adapter: "claude_cli" },
            analyzers: [{ analyzer_id: "semantic_security_discovery", model: "kimi-for-coding" }],
          },
        }),
      });
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
      vi.stubEnv("HOME", home);
      vi.stubEnv("KIMI_CODE_HOME", undefined);
      vi.stubEnv("PATH", [bin, process.env.PATH ?? ""].join(":"));
      const result = await scanPrepared(setup);
      const receipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
      const key = setup.manifest.items[0]!.scanKey;
      expect(receipt.results[key].status).toBe("complete-ai");
      const summary = JSON.parse(
        readFileSync(join(result.root, receipt.results[key].summary), "utf8"),
      );
      expect(summary.tools.find((t: { tool: string }) => t.tool === "skillspector").ai).toEqual({
        via: "cli",
        provider: "kimi_cli",
        model: "kimi-for-coding",
        effort: "max",
        client: { name: "kimi", version: "2.11.1" },
      });
      const call = ss.calls().find((entry) => entry.args[0] === "scan")!;
      expect(JSON.parse(call.agentStdout!)).toEqual({ findings: [] });
      const resumed = await scanPrepared(setup);
      expect(resumed).toMatchObject({ reused: 1, completed: 0 });
      expect(ss.calls().filter((entry) => entry.args[0] === "scan")).toHaveLength(1);
      const archive = join(setup.folder, "kimi.tar");
      const exported = await exportCandidate({
        ...setup,
        receiptPath: resumed.receiptPath,
        out: archive,
      });
      const imported = join(setup.folder, "kimi-imported");
      await importCandidate(
        archive,
        exported.archiveSha256,
        exported.manifestSha256,
        exported.receiptSha256,
        consumer,
        imported,
      );
      expect(
        (
          await verifyCandidate(
            imported,
            exported.manifestSha256,
            exported.receiptSha256,
            consumer,
            join(imported, "scanner.tgz"),
          )
        ).summaries,
      ).toHaveLength(1);

      writeFileSync(unsafeEvent, "");
      const refused = await scanPrepared({ ...setup, out: join(setup.folder, "refused") });
      const refusedReceipt = JSON.parse(readFileSync(refused.receiptPath, "utf8"));
      expect(refusedReceipt.results[key].status).toBe("incomplete");
      expect(ss.calls().filter((entry) => entry.args[0] === "scan")).toHaveLength(2);
    }, 120000);
    it("runs a signed-in Claude CLI with the selected model and effort and admits its honest provenance", async () => {
      const setup = await prepared({ item: skill }, cliAssessment);
      const bin = join(setup.folder, "bin");
      mkdirSync(bin);
      writeFileSync(
        join(bin, "claude"),
        `#!${process.execPath}\nconst a = process.argv.slice(2);\nif (a[0] === "--version") { process.stdout.write("2.1.330 (Claude Code)\\n"); process.exit(0); }\nprocess.stdout.write(JSON.stringify({ argv: a, home: process.env.HOME }));\n`,
        { mode: 0o755 },
      );
      const ss = fakeAnalyzer(setup.folder, "skillspector", {
        versionText: "SkillSpector v2.14.0",
        outputFlag: "--output",
        agentCli: "claude",
        report: skillSpectorReport([], {
          llm: true,
          analyzerStatuses: [{ analyzer_id: "semantic_security_discovery", status: "completed" }],
          provenance: {
            provider: { effective_adapter: "claude_cli" },
            analyzers: [{ analyzer_id: "semantic_security_discovery", model: "claude-opus-5-5" }],
          },
        }),
      });
      const home = join(setup.folder, "operator-home");
      mkdirSync(home);
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
      vi.stubEnv("HOME", home);
      vi.stubEnv("PATH", [bin, process.env.PATH ?? ""].join(":"));
      vi.stubEnv("SKILLSPECTOR_MODEL", "caller-model-must-not-leak");
      vi.stubEnv("DEEPSEEK_API", "fixture-not-a-real-key");
      const result = await scanPrepared(setup);
      const receipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
      const key = setup.manifest.items[0]!.scanKey;
      expect(receipt.results[key].status).toBe("complete-ai");
      const call = ss.calls().find((entry) => entry.args[0] === "scan")!;
      expect(call.env).toMatchObject({
        SKILLSPECTOR_PROVIDER: "claude_cli",
        SKILLSPECTOR_MODEL: "claude-opus-5-5",
        HOME: home,
      });
      expect(call.env).not.toHaveProperty("SKILLSPECTOR_COMPAT_API_KEY");
      expect(call.env).not.toHaveProperty("SKILLSPECTOR_COMPAT_BASE_URL");
      expect(call.env).not.toHaveProperty("DEEPSEEK_API");
      expect(call.env.PYTHONNOUSERSITE).toBe("1");
      expect(JSON.parse(call.agentStdout!)).toEqual({
        argv: ["-p", "--output-format", "text", "--effort", "medium"],
        home,
      });
      const summary = JSON.parse(
        readFileSync(join(result.root, receipt.results[key].summary), "utf8"),
      );
      expect(summary.tools.find((t: { tool: string }) => t.tool === "skillspector").ai).toEqual({
        via: "cli",
        provider: "claude_cli",
        model: "claude-opus-5-5",
        effort: "medium",
        client: { name: "claude", version: "2.1.330" },
      });
      const archive = join(setup.folder, "cli.tar");
      const exported = await exportCandidate({
        ...setup,
        receiptPath: result.receiptPath,
        out: archive,
      });
      const imported = join(setup.folder, "cli-imported");
      await importCandidate(
        archive,
        exported.archiveSha256,
        exported.manifestSha256,
        exported.receiptSha256,
        consumer,
        imported,
      );
      expect(
        (
          await verifyCandidate(
            imported,
            exported.manifestSha256,
            exported.receiptSha256,
            consumer,
            join(imported, "scanner.tgz"),
          )
        ).summaries,
      ).toHaveLength(1);
    }, 120000);
    it("writes, binds and verifies an operator-supplied revision through scan, export and import", async () => {
      const setup = await prepared({ item: skill }, staticAssessment);
      const ss = fakeAnalyzer(setup.folder, "skillspector", {
        versionText: "SkillSpector v2.14.0",
        outputFlag: "--output",
        report: skillSpectorReport([]),
      });
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
      const key = setup.manifest.items[0]!.scanKey;
      const first = await scanPrepared(setup);
      const defaultReceipt = JSON.parse(readFileSync(first.receiptPath, "utf8"));
      expect(defaultReceipt.config).not.toHaveProperty("revision");
      const defaultSummary = JSON.parse(
        readFileSync(join(first.root, defaultReceipt.results[key].summary), "utf8"),
      );
      expect(defaultSummary.revision).toBe(1);

      const bytes = Buffer.from(JSON.stringify({ ...setup.manifest, revision: 2 }));
      writeFileSync(setup.manifestPath, bytes);
      const revised = { ...setup, manifestSha256: hash(bytes) };
      const second = await scanPrepared(revised);
      expect(second).toMatchObject({ reused: 0, completed: 1 });
      expect(second.root).not.toBe(first.root);
      const receipt = JSON.parse(readFileSync(second.receiptPath, "utf8"));
      expect(receipt.config.revision).toBe(2);
      const record = receipt.results[key];
      expect(record.status).toBe("complete-static");
      const summaryPath = join(second.root, record.summary);
      expect(JSON.parse(readFileSync(summaryPath, "utf8")).revision).toBe(2);
      expect((await scanPrepared(revised)).reused).toBe(1);

      const archive = join(setup.folder, "revised.tar");
      const exported = await exportCandidate({
        ...revised,
        receiptPath: second.receiptPath,
        out: archive,
      });
      const imported = join(setup.folder, "revised-imported");
      await importCandidate(
        archive,
        exported.archiveSha256,
        exported.manifestSha256,
        exported.receiptSha256,
        consumer,
        imported,
      );
      const verified = await verifyCandidate(
        imported,
        exported.manifestSha256,
        exported.receiptSha256,
        consumer,
        join(imported, "scanner.tgz"),
      );
      expect(verified.manifest.revision).toBe(2);
      // A revision-1 result can never pass as the manifest's revision 2.
      const items = setup.manifest.items;
      const wrong = { ...defaultReceipt.results[key] };
      await expect(
        verifyResult(
          first.root,
          wrong,
          items,
          { ...setup.manifest, revision: 2 },
          setup.content,
          runtime,
        ),
      ).rejects.toThrow("revision");
    }, 120000);
    it.each([
      ["fixture-secret-value-166", "fixture-secret-value-166"],
      [" \tfixture-edge-whitespace-166\r\n", "fixture-edge-whitespace-166"],
      ["\u0085fixture-python-nel-166\u0085", "fixture-python-nel-166"],
      ["\u001cfixture-python-separator-166\u001f", "fixture-python-separator-166"],
    ])(
      "retains credential-redacted unsigned partial diagnostics in receipts and checkpoints only (%j)",
      async (secret, effectiveSecret) => {
        const setup = await prepared({ item: skill });
        const ss = fakeAnalyzer(setup.folder, "skillspector", {
          versionText: "SkillSpector v2.14.0",
          outputFlag: "--output",
          report: skillSpectorReport([], {
            llm: false,
            ledgerExceptions: [
              { reason_code: `fixture failure ${effectiveSecret} ${effectiveSecret}`, fatal: true },
            ],
          }),
        });
        vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
        vi.stubEnv("DEEPSEEK_API", secret);
        const result = await scanPrepared(setup);
        const receipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
        const record = receipt.results[setup.manifest.items[0]!.scanKey];
        expect(record.status).toBe("incomplete");
        expect(record.notes).toContain(
          "SkillSpector reported partial inspection: fixture failure [REDACTED] [REDACTED]",
        );
        const checkpoint = JSON.parse(readFileSync(join(result.root, "checkpoint.json"), "utf8"));
        expect(checkpoint.results[setup.manifest.items[0]!.scanKey].notes).toEqual(record.notes);
        const attempt = join(result.root, record.summary.split("/").slice(0, 2).join("/"));
        expect(JSON.parse(readFileSync(join(attempt, "result.json"), "utf8")).record.notes).toEqual(
          record.notes,
        );
        for (const path of [
          result.receiptPath,
          join(result.root, "checkpoint.json"),
          join(attempt, "result.json"),
          join(attempt, "request.json"),
        ])
          expect(readFileSync(path, "utf8")).not.toContain(effectiveSecret);
        const summary = readFileSync(join(result.root, record.summary), "utf8");
        expect(summary).not.toContain("fixture failure");
        expect(summary).not.toContain("[REDACTED]");
        const items = setup.manifest.items;
        expect(
          (await verifyResult(result.root, record, items, setup.manifest, setup.content, runtime))
            .eligible,
        ).toBe(false);
        for (const notes of ["bad", [5], ["x".repeat(4097)], ["bad\u0000note"]])
          await expect(
            verifyResult(
              result.root,
              { ...record, notes },
              items,
              setup.manifest,
              setup.content,
              runtime,
            ),
          ).rejects.toThrow("notes");
        const { notes: _notes, ...legacy } = record;
        expect(
          (await verifyResult(result.root, legacy, items, setup.manifest, setup.content, runtime))
            .eligible,
        ).toBe(false);
      },
      120000,
    );
    it("deduplicates, resumes pilot results into a larger manifest and imports only reviewed output bytes", async () => {
      const setup = await prepared({
        first: skill,
        duplicate: skill,
        "plugin-family": {
          "plugin.json": '{"name":"example"}',
          "agents/helper.md": "Summarise text.",
        },
      });
      const ss = analyzer(setup.folder);
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
      vi.stubEnv("DEEPSEEK_API", "fixture-not-a-real-key");
      const pilot = { ...setup.manifest, items: setup.manifest.items.slice(0, 1) };
      const bytes = Buffer.from(JSON.stringify(pilot));
      writeFileSync(setup.manifestPath, bytes);
      const first = await scanPrepared({ ...setup, manifestSha256: hash(bytes) });
      expect(first.completed).toBe(1);
      expect(first.uniqueKeys).toBe(1);
      const checkpointPath = join(first.root, "checkpoint.json");
      rmSync(checkpointPath);
      const orphan = await recoverPrepared({ ...setup, manifestSha256: hash(bytes) });
      expect(orphan.recovered).toBe(1);
      expect(orphan.completedKeys).toHaveLength(1);
      // Older workers may have no durable result receipt at all. The original
      // request and actual completed output still permit verified recovery.
      const firstCheckpoint = JSON.parse(readFileSync(checkpointPath, "utf8"));
      const firstRecord = Object.values(firstCheckpoint.results)[0] as { summary: string };
      const attemptPath = resolve(first.root, firstRecord.summary.split("/").slice(0, 2).join("/"));
      rmSync(join(attemptPath, "result.json"));
      rmSync(checkpointPath);
      expect((await recoverPrepared({ ...setup, manifestSha256: hash(bytes) })).recovered).toBe(1);
      writeFileSync(setup.manifestPath, JSON.stringify(setup.manifest));
      const interrupted = await scanPrepared({ ...setup, signal: AbortSignal.abort() });
      expect(interrupted).toMatchObject({ reused: 1, completed: 0, pending: 1, cancelled: true });
      const full = await scanPrepared(setup);
      expect(full).toMatchObject({ completed: 1, reused: 1, uniqueKeys: 2, references: 3 });
      expect(ss.calls().filter((call) => call.args[0] === "scan")).toHaveLength(2);
      const combined = { ...setup, out: join(setup.folder, "merged-state") };
      const merged = await mergePrepared({ ...combined, receipts: [full.receiptPath] });
      expect(merged.imported).toBe(2);
      expect(await scanPrepared(combined)).toMatchObject({ reused: 2, completed: 0 });
      const mergedCheckpointPath = join(merged.root, "checkpoint.json");
      const mergedCheckpoint = JSON.parse(readFileSync(mergedCheckpointPath, "utf8"));
      mergedCheckpoint.results[setup.manifest.items[0]!.scanKey].summarySha256 = "0".repeat(64);
      writeFileSync(mergedCheckpointPath, JSON.stringify(mergedCheckpoint));
      await expect(recoverPrepared(combined)).rejects.toThrow("Summary digest");
      const archive = join(setup.folder, "candidate.tar");
      const withNotes = JSON.parse(readFileSync(full.receiptPath, "utf8"));
      for (const record of Object.values(withNotes.results) as { notes?: string[] }[])
        record.notes = ["unsigned local diagnostic"];
      const notedReceipt = join(full.root, "with-notes.json");
      writeFileSync(notedReceipt, JSON.stringify(withNotes));
      const exported = await exportCandidate({
        ...setup,
        receiptPath: notedReceipt,
        out: archive,
      });
      const importedCli = join(setup.folder, "imported-cli");
      const cliResult = JSON.parse(
        execFileSync(
          process.execPath,
          [
            join(repo, "tools/publisher/prepared.mjs"),
            "import",
            archive,
            exported.archiveSha256,
            exported.manifestSha256,
            exported.receiptSha256,
            consumer,
            importedCli,
          ],
          { encoding: "utf8", windowsHide: true },
        ),
      );
      expect(cliResult.execution).toBe("local");
      expect(cliResult.summaries).toHaveLength(2);
      const imported = join(setup.folder, "imported");
      const verified = await importCandidate(
        archive,
        exported.archiveSha256,
        exported.manifestSha256,
        exported.receiptSha256,
        consumer,
        imported,
      );
      expect(verified.summaries).toHaveLength(2);
      expect(readFileSync(join(imported, "receipt.json"), "utf8")).not.toContain(
        "unsigned local diagnostic",
      );
      const paths = [...readArchive(readFileSync(archive)).keys()];
      expect(paths.some((path) => path.startsWith("content/"))).toBe(false);
      for (const path of verified.summaries)
        expect(readFileSync(join(imported, path), "utf8")).not.toContain("unsigned-");
      const resultRecord = verified.receipt.results[setup.manifest.items[0]!.scanKey];
      if (!resultRecord?.sarif[0]) throw new Error("Fixture SARIF");
      const sarif = resultRecord.sarif[0].path;
      writeFileSync(join(imported, sarif), "{}");
      await expect(
        verifyCandidate(
          imported,
          exported.manifestSha256,
          exported.receiptSha256,
          consumer,
          join(imported, "scanner.tgz"),
        ),
      ).rejects.toThrow("SARIF");
    }, 120000);
    it.each(["prior", "current"])(
      "keeps the exact %s producer through installed candidate and pre-signing validation",
      async (producerVersion) => {
        const setup = await prepared({ historical: skill });
        if (producerVersion === "prior") {
          const sourceTar = join(setup.folder, "prior-package.tar");
          const entries = readArchive(gunzipSync(readFileSync(tarball)));
          writeArchive(
            [...entries]
              .filter(([, entry]) => entry.type === "file")
              .map(([path, entry]) => ({
                path,
                bytes: entry.bytes,
                mode: entry.mode & 0o111 ? "100755" : "100644",
              }))
              .concat([
                {
                  path: "package/prior-producer.txt",
                  bytes: Buffer.from("distinct reviewed prior producer fixture"),
                  mode: "100644",
                },
              ]),
            sourceTar,
          );
          setup.tarball = join(setup.folder, "prior.tgz");
          writeFileSync(setup.tarball, gzipSync(readFileSync(sourceTar)));
          setup.consumer = join(setup.folder, "prior-consumer");
          cpSync(consumer, setup.consumer, { recursive: true });
          writeFileSync(
            join(setup.consumer, "node_modules/@aihq/scan/prior-producer.txt"),
            "distinct reviewed prior producer fixture",
          );
          setup.manifest = {
            ...setup.manifest,
            scanner: { ...scanner, tarballSha256: hash(readFileSync(setup.tarball)) },
          };
          writeFileSync(setup.manifestPath, JSON.stringify(setup.manifest));
          setup.manifestSha256 = hash(readFileSync(setup.manifestPath));
        }
        const ss = analyzer(setup.folder);
        vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
        vi.stubEnv("DEEPSEEK_API", "fixture-not-a-real-key");
        const result = await scanPrepared(setup);
        const archive = join(setup.folder, "reviewed.tar");
        const exported = await exportCandidate({
          ...setup,
          receiptPath: result.receiptPath,
          out: archive,
        });
        const receipt = JSON.parse(
          readArchive(readFileSync(archive)).get("receipt.json")!.bytes.toString("utf8"),
        );
        const records = Object.values(receipt.results) as {
          summary: string;
          summarySha256: string;
        }[];
        const source = join(setup.folder, "reviewed-source");
        mkdirSync(source);
        writeFileSync(join(source, "package-lock.json"), "reviewed exact dependency lock");
        const git = (args: string[]) =>
          execFileSync("git", ["-C", source, ...args], { encoding: "utf8" }).trim();
        git(["init", "--quiet"]);
        git(["remote", "add", "origin", "https://github.com/samartomar/aih-scan.git"]);
        git(["add", "."]);
        git([
          "-c",
          "user.name=Fixture",
          "-c",
          "user.email=fixture@example.invalid",
          "commit",
          "--quiet",
          "-m",
          "Reviewed producer source fixture",
        ]);
        const context = {
          format: "aih-scan-producer-context/1",
          sourceCommit: git(["rev-parse", "HEAD"]),
          packageSha256: setup.manifest.scanner.tarballSha256,
          lockSha256: hash(readFileSync(join(source, "package-lock.json"))),
          archiveSha256: exported.archiveSha256,
          manifestSha256: exported.manifestSha256,
          receiptSha256: exported.receiptSha256,
          selectionSha256: hash(
            records
              .map((record) => `${record.summarySha256}  ${record.summary}\n`)
              .sort((a, b) => (a.slice(66) < b.slice(66) ? -1 : 1))
              .join(""),
          ),
        };
        const contextBytes = Buffer.from(JSON.stringify(context));
        const contextPath = join(setup.folder, "producer.json");
        writeFileSync(contextPath, contextBytes);
        const candidateConsumer = join(setup.folder, "candidate-consumer"),
          publisherConsumer = join(setup.folder, "publisher-consumer");
        cpSync(setup.consumer, candidateConsumer, { recursive: true });
        cpSync(setup.consumer, publisherConsumer, { recursive: true });
        sealProducerContext(
          contextBytes,
          hash(contextBytes),
          source,
          candidateConsumer,
          setup.tarball,
        );
        sealProducerContext(
          contextBytes,
          hash(contextBytes),
          source,
          publisherConsumer,
          setup.tarball,
        );
        const descriptor = {
          format: "aih-scan-prepared-import/1",
          githubRelease: { repository: "samartomar/aih-scan", assetId: 123, name: "reviewed.tar" },
          archiveSha256: exported.archiveSha256,
          manifestSha256: exported.manifestSha256,
          receiptSha256: exported.receiptSha256,
        };
        const descriptorPath = join(setup.folder, "descriptor.json");
        writeFileSync(descriptorPath, JSON.stringify(descriptor));
        const fixture = await publisherTransport(readFileSync(archive));
        const candidate = join(setup.folder, "hosted-candidate");
        try {
          await fixture.run([
            "prepared-import",
            descriptorPath,
            hash(readFileSync(descriptorPath)),
            candidateConsumer,
            candidate,
            contextPath,
            hash(contextBytes),
          ]);
          expect(
            await checkPreparedCandidate(candidate, publisherConsumer, {
              bytes: contextBytes,
              sha256: hash(contextBytes),
            }),
          ).toEqual({ execution: "local", count: 1 });
          const cli = await fixture.run([
            "prepared-check",
            candidate,
            publisherConsumer,
            contextPath,
            hash(contextBytes),
          ]);
          expect(JSON.parse(cli.stdout)).toEqual({ execution: "local", count: 1 });
          expect(readFileSync(join(candidate, "manifest.json"))).toEqual(
            readArchive(readFileSync(archive)).get("manifest.json")?.bytes,
          );
          for (const record of records)
            expect(readFileSync(join(candidate, record.summary))).toEqual(
              readArchive(readFileSync(archive)).get(record.summary)?.bytes,
            );
          await expect(checkPreparedCandidate(candidate, publisherConsumer)).rejects.toThrow(
            "Independent reviewed producer",
          );
          const swapped = Buffer.from(JSON.stringify({ ...context, sourceCommit: "f".repeat(40) }));
          await expect(
            checkPreparedCandidate(candidate, publisherConsumer, {
              bytes: swapped,
              sha256: hash(swapped),
            }),
          ).rejects.toThrow("runtime/context");
          const packageFile = join(publisherConsumer, "node_modules/@aihq/scan/CONTRACTS.md");
          writeFileSync(packageFile, "changed package");
          await expect(
            checkPreparedCandidate(candidate, publisherConsumer, {
              bytes: contextBytes,
              sha256: hash(contextBytes),
            }),
          ).rejects.toThrow("runtime/context");
          writeFileSync(join(source, "package-lock.json"), "tampered dependency lock");
          expect(() =>
            sealProducerContext(
              contextBytes,
              hash(contextBytes),
              source,
              join(setup.folder, "never-installed"),
              tarball,
            ),
          ).toThrow("source is modified");
        } finally {
          await fixture.close();
        }
      },
      120000,
    );
    it("retains failed/static fallback results for retry and refuses them as completed AI evidence", async () => {
      const setup = await prepared({ item: skill });
      const ss = analyzer(setup.folder, false);
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
      vi.stubEnv("DEEPSEEK_API", "fixture-not-a-real-key");
      const result = await scanPrepared(setup);
      const receipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
      expect(receipt.results[setup.manifest.items[0]!.scanKey].status).toBe("incomplete");
      await expect(
        exportCandidate({
          ...setup,
          receiptPath: result.receiptPath,
          out: join(setup.folder, "refused.tar"),
        }),
      ).rejects.toThrow("complete AI");
      expect((await scanPrepared(setup)).completed).toBe(1);
    }, 120000);
    it.each(["limitations", "partially_inspected_files", "entirely_uninspected_files"])(
      "refuses %s-only partial AI reports as publishing evidence",
      async (field) => {
        const setup = await prepared({ item: skill });
        const completeness =
          field === "limitations"
            ? { limitations: ["Analyzer semantic inspection did not finish."] }
            : {
                total_components: 1,
                scanned_components: 0,
                fully_inspected_files: 0,
                partially_inspected_files: field === "partially_inspected_files" ? 1 : 0,
                entirely_uninspected_files: field === "entirely_uninspected_files" ? 1 : 0,
              };
        const ss = fakeAnalyzer(setup.folder, "skillspector", {
          versionText: "SkillSpector v2.14.0",
          outputFlag: "--output",
          report: skillSpectorReport([], {
            llm: true,
            status: "partial",
            analyzerStatuses: [{ analyzer_id: "semantic_security_discovery", status: "completed" }],
            provenance: {
              provider: { effective_adapter: "openai_compatible" },
              analyzers: [{ analyzer_id: "semantic_security_discovery", model: "deepseek-flash" }],
            },
            completeness,
          }),
        });
        vi.stubEnv("AIH_SCAN_SKILLSPECTOR", ss.path);
        vi.stubEnv("DEEPSEEK_API", "fixture-not-a-real-key");
        const result = await scanPrepared(setup);
        const receipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
        const item = setup.manifest.items[0];
        if (item === undefined) throw new Error("Fixture item");
        const record = receipt.results[item.scanKey];
        expect(record.status).toBe("incomplete");
        expect(
          (
            await verifyResult(
              result.root,
              record,
              setup.manifest.items,
              setup.manifest,
              setup.content,
              runtime,
            )
          ).eligible,
        ).toBe(false);
        await expect(
          exportCandidate({
            ...setup,
            receiptPath: result.receiptPath,
            out: join(setup.folder, "refused.tar"),
          }),
        ).rejects.toThrow("complete AI");
      },
      120000,
    );
  },
);

const analyzer = process.env.AIH_SCAN_TEST_SKILLSPECTOR;
const answer = String.raw`
const resultFor = (prompt) => prompt.includes("Determine whether a skill")
  ? {is_mismatch:false, confidence:0.9, declared_purpose_summary:"Notes",
     actual_behavior_summary:"Notes", mismatched_capabilities:[], explanation:"Matches notes"}
  : {findings:[]};
function answer(prompt, argv) {
  fs.appendFileSync(log, JSON.stringify({prompt, argv}) + "\n");
  const tasks = prompt.split("\nAIH_SCAN_TASKS\n")[1]?.split("\n")[0];
  return JSON.stringify(tasks
    ? {items: JSON.parse(tasks).reverse().map(({key, prompt}) => ({key, result:resultFor(prompt)}))}
    : resultFor(prompt));
}
`;

it.runIf(process.platform !== "win32" && analyzer !== undefined).each([
  { client: "claude", version: "2.1.285", model: "claude-opus-5-5", effort: "high" },
  { client: "kimi", version: "2.11.1", model: "k3", effort: "max" },
])(
  "batches independent ordinary detector tasks through the real $client subprocess adapter",
  async ({ client, version, model, effort }) => {
    const fixture = fixtureRoot("scan-provider-cli-");
    try {
      const bin = fixture.path("bin");
      const home = fixture.path("home");
      const log = fixture.path("requests.jsonl");
      mkdirSync(bin);
      mkdirSync(home);
      const prefix = `const fs = require("node:fs"); const log = ${JSON.stringify(log)};`;
      if (client === "claude") {
        nativeNodeCli(
          bin,
          client,
          prefix +
            answer +
            String.raw`
const assert = require("node:assert/strict");
const argv = process.argv.slice(2);
if (argv[0] === "--version") { console.log("2.1.285"); process.exit(0); }
if (argv.join(" ") === "auth status" || argv.join(" ") === "--setting-sources= auth status") { console.log('{"loggedIn":true}'); process.exit(0); }
assert.equal(argv[0], "-p");
assert.equal(argv[argv.indexOf("--model") + 1], "claude-opus-5-5");
assert.equal(argv[argv.indexOf("--effort") + 1], "high");
assert.equal(argv[argv.indexOf("--allowed-tools") + 1], "");
console.log(answer(fs.readFileSync(0, "utf8"), argv));
`,
        );
      } else {
        nativeNodeCli(
          bin,
          client,
          prefix +
            answer +
            String.raw`
const assert = require("node:assert/strict");
const readline = require("node:readline");
const argv = process.argv.slice(2);
if (argv[0] === "--version") { console.log("2.11.1"); process.exit(0); }
assert.deepEqual(argv, ["acp"]);
const config = fs.readFileSync(process.env.KIMI_CODE_HOME + "/config.toml", "utf8");
assert.ok(config.includes('model = "k3"') && config.includes('effort = "max"'));
const send = value => console.log(JSON.stringify({jsonrpc:"2.0", ...value}));
readline.createInterface({input:process.stdin}).on("line", line => {
  const {id, method, params} = JSON.parse(line);
  if (method === "initialize") return send({id, result:{protocolVersion:1, agentInfo:{version:"2.11.1"}}});
  if (method === "session/new") {
    assert.deepEqual(params.mcpServers, []);
    return send({id, result:{sessionId:"fixture", configOptions:[
      {id:"model", currentValue:"kimi-code/k3"}, {id:"thinking", currentValue:"max"}]}});
  }
  assert.equal(method, "session/prompt");
  const text = answer(params.prompt[0].text, argv);
  send({method:"session/update", params:{sessionId:"fixture", update:{
    sessionUpdate:"agent_message_chunk", content:{type:"text", text}}}});
  send({id,result:{stopReason:"end_turn"}});
});
`,
        );
      }
      const large = client === "claude" ? "abcde".repeat(11000) : "";
      const item = fixture.folder("item", {
        "SKILL.md": `---\nname: notes\ndescription: Summarises notes.\n---\n# Notes\nalpha-fixture\n${large}\n`,
        "notes/detail.md": `# Detail\nSummarise beta-fixture.\n${large}\n`,
      });
      vi.stubEnv("PATH", [bin, process.env.PATH].join(delimiter));
      vi.stubEnv("HOME", home);
      vi.stubEnv("KIMI_CODE_HOME", join(home, ".kimi-code"));
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", analyzer);
      vi.stubEnv("SKILLSPECTOR_PROVIDER", `${client}_cli`);
      vi.stubEnv("SKILLSPECTOR_MODEL", model);
      vi.stubEnv("AIH_SCAN_AI_EFFORT", effort);
      const report = await runtime.host.scan(
        { format: "aih-scan-request/1", origin: "local", mode: "ai", items: [{ path: item }] },
        { outDir: fixture.path("out") },
      );
      const entry = report.results[0];
      if (entry?.status !== "ok") throw new Error(JSON.stringify(entry));
      const checked = runtime.read.readSummary(readBytes(entry.summaryPath));
      if (checked.status !== "ok") throw new Error(JSON.stringify(checked));
      expect(checked.summary.coverage, JSON.stringify(entry.notes)).toBe("complete");
      expect(checked.summary.tools.find((tool) => tool.tool === "skillspector")?.ai).toEqual({
        via: "cli",
        provider: `${client}_cli`,
        model,
        effort,
        client: { name: client, version },
      });
      expect(existsSync(log)).toBe(true);
      const requests = readFileSync(log, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { prompt: string });
      const ssd = requests.filter(({ prompt }) =>
        prompt.includes("intent and attack-phrasing risks"),
      );
      expect(ssd).toHaveLength(1);
      expect(ssd[0]?.prompt).toContain("AIH_SCAN_TASKS");
      expect(ssd[0]?.prompt).toContain("alpha-fixture");
      expect(ssd[0]?.prompt).toContain("beta-fixture");
      if (large) expect(Buffer.byteLength(ssd[0]?.prompt ?? "")).toBeGreaterThan(96000);
    } finally {
      fixture.dispose();
    }
  },
  90_000,
);

it.runIf(process.env.AIH_SCAN_TEST_SKILLSPECTOR !== undefined)(
  "batches compatible prepared keys on the same native HTTP request and keeps their findings separate",
  async () => {
    const service = await compatibleAiServiceV1({ attributedFindings: true });
    try {
      const setup = await prepared(
        {
          alpha: { "SKILL.md": `${skill["SKILL.md"]}alpha-fixture\n` },
          beta: { "SKILL.md": `${skill["SKILL.md"]}beta-fixture\n` },
        },
        {
          ...assessment,
          baseUrl: service.endpoint,
          modelTokenLimits: { contextLength: 131072, maxOutputTokens: 8192 },
        },
      );
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", process.env.AIH_SCAN_TEST_SKILLSPECTOR);
      vi.stubEnv("DEEPSEEK_API", "fixture-only-not-a-real-key");
      const result = await scanPrepared(setup);
      expect(result).toMatchObject({ completed: 2, pending: 0, cancelled: false });
      const receipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
      const semantic = service.requests.filter((request) =>
        JSON.stringify(request.messages).includes("intent and attack-phrasing risks"),
      );
      expect(semantic).toHaveLength(2);
      expect(JSON.stringify(semantic[0]?.messages)).toContain("alpha-fixture");
      expect(JSON.stringify(semantic[0]?.messages)).toContain("beta-fixture");
      expect(semantic[0]).toMatchObject({
        model: "deepseek-flash",
        max_completion_tokens: 8192,
        reasoning_effort: "none",
        tool_choice: { function: { name: "GroupedResponse" } },
      });
      expect(JSON.stringify(semantic[1]?.messages)).toContain("alpha-fixture");
      expect(JSON.stringify(semantic[1]?.messages)).not.toContain("beta-fixture");
      expect(semantic[1]?.tool_choice).toMatchObject({ function: { name: "LLMAnalysisResult" } });
      for (const item of setup.manifest.items) {
        const record = receipt.results[item.scanKey];
        expect(record.status, JSON.stringify(record.notes)).toBe("complete-ai");
        const checked = await verifyResult(
          result.root,
          record,
          [item],
          setup.manifest,
          setup.content,
          runtime,
        );
        const tool = checked.summary.tools.find((entry) => entry.tool === "skillspector");
        expect(tool?.ai).toMatchObject({ provider: "openai_compatible", model: "deepseek-flash" });
        expect(tool?.counts?.high ?? 0).toBe(item.path === "alpha" ? 1 : 0);
        const sarif = record.sarif
          .map((entry: { path: string }) => readFileSync(join(result.root, entry.path), "utf8"))
          .join("\n");
        expect(sarif).not.toContain("cross-key prose sentinel");
      }
      const requestCount = service.requests.length;
      expect(await scanPrepared(setup)).toMatchObject({ reused: 2, completed: 0 });
      expect(service.requests).toHaveLength(requestCount);
    } finally {
      await service.close();
    }
  },
  180_000,
);

it.runIf(process.env.AIH_SCAN_TEST_SKILLSPECTOR !== undefined)(
  "binds real prepared child HTTP output budgets to explicit token metadata and reuses both profiles",
  async () => {
    const service = await compatibleAiServiceV1();
    try {
      const setup = await prepared({ item: skill });
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", process.env.AIH_SCAN_TEST_SKILLSPECTOR!);
      vi.stubEnv("DEEPSEEK_API", "fixture-only-not-a-real-key");
      vi.stubEnv("SKILLSPECTOR_MODEL_REGISTRY", join(setup.folder, "unreadable-ambient-registry"));
      const profile = (contextLength: number, maxOutputTokens: number) => {
        const bytes = Buffer.from(
          JSON.stringify({
            ...setup.manifest,
            assessment: {
              ...assessment,
              baseUrl: service.endpoint,
              modelTokenLimits: { contextLength, maxOutputTokens },
            },
          }),
        );
        writeFileSync(setup.manifestPath, bytes);
        return { ...setup, manifestSha256: hash(bytes) };
      };
      const large = await scanPrepared(profile(1048576, 131072));
      const largeReceipt = JSON.parse(readFileSync(large.receiptPath, "utf8"));
      expect(largeReceipt.results[setup.manifest.items[0]!.scanKey].status).toBe("complete-ai");
      expect(service.requests.length).toBeGreaterThan(0);
      expect(new Set(service.requests.map((request) => request.max_completion_tokens))).toEqual(
        new Set([131072]),
      );
      const before = service.requests.length;
      const capped = await scanPrepared(profile(32768, 16384));
      expect(capped).toMatchObject({ reused: 0, completed: 1 });
      expect(capped.root).not.toBe(large.root);
      const cappedReceipt = JSON.parse(readFileSync(capped.receiptPath, "utf8"));
      expect(cappedReceipt.results[setup.manifest.items[0]!.scanKey].status).toBe("complete-ai");
      const cappedRequests = service.requests.slice(before);
      expect(cappedRequests.length).toBeGreaterThan(0);
      expect(new Set(cappedRequests.map((request) => request.max_completion_tokens))).toEqual(
        new Set([8192]),
      );
      const requests = service.requests.length;
      expect(await scanPrepared(profile(1048576, 131072))).toMatchObject({
        reused: 1,
        completed: 0,
      });
      expect(await scanPrepared(profile(32768, 16384))).toMatchObject({ reused: 1, completed: 0 });
      expect(service.requests).toHaveLength(requests);
      expect(readFileSync(large.receiptPath, "utf8")).not.toContain("fixture-only-not-a-real-key");
    } finally {
      await service.close();
    }
  },
  180000,
);

it.runIf(process.env.AIH_SCAN_TEST_SKILLSPECTOR !== undefined)(
  "uses the locked real SkillSpector concurrency control through prepared children and reuses each profile",
  async () => {
    const service = await compatibleAiServiceV1({ delayMs: 150 });
    try {
      const files = { ...skill } as Record<string, string>;
      for (let index = 0; index < 6; index++)
        files[`notes/topic-${index}.md`] =
          `# Topic ${index}\n\nSummarise the supplied text carefully.\n`;
      const setup = await prepared({ item: files });
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", process.env.AIH_SCAN_TEST_SKILLSPECTOR!);
      vi.stubEnv("DEEPSEEK_API", "fixture-only-not-a-real-key");
      const profile = (llmConcurrency: number) => {
        const bytes = Buffer.from(
          JSON.stringify({
            ...setup.manifest,
            assessment: {
              ...assessment,
              baseUrl: service.endpoint,
              llmConcurrency,
              modelTokenLimits: { contextLength: 131072, maxOutputTokens: 420 },
            },
          }),
        );
        writeFileSync(setup.manifestPath, bytes);
        return { ...setup, manifestSha256: hash(bytes), concurrency: 1 };
      };
      const serial = await scanPrepared(profile(1));
      const serialReceipt = JSON.parse(readFileSync(serial.receiptPath, "utf8"));
      expect(serialReceipt.results[setup.manifest.items[0]!.scanKey].status).toBe("complete-ai");
      expect(service.security).toEqual({ started: 7, completed: 7, active: 0, maxActive: 1 });
      service.expectSecurityOverlap(3);
      const parallel = await scanPrepared(profile(3));
      expect(parallel).toMatchObject({ reused: 0, completed: 1 });
      expect(parallel.root).not.toBe(serial.root);
      const receipt = JSON.parse(readFileSync(parallel.receiptPath, "utf8"));
      expect(receipt.results[setup.manifest.items[0]!.scanKey].status).toBe("complete-ai");
      expect(service.security).toEqual({ started: 14, completed: 14, active: 0, maxActive: 3 });
      for (const path of Object.keys(files))
        expect(
          service.requests.filter(
            (request) =>
              JSON.stringify(request.messages).includes("intent and attack-phrasing risks") &&
              JSON.stringify(request.messages).includes(path),
          ),
        ).toHaveLength(2);
      const requests = service.requests.length;
      expect(await scanPrepared(profile(3))).toMatchObject({ reused: 1, completed: 0 });
      expect(await scanPrepared(profile(1))).toMatchObject({ reused: 1, completed: 0 });
      expect(service.requests).toHaveLength(requests);
      expect(readFileSync(parallel.receiptPath, "utf8")).not.toContain(
        "fixture-only-not-a-real-key",
      );
    } finally {
      await service.close();
    }
  },
  180000,
);

it.runIf(process.platform !== "win32" && Boolean(process.env.AIH_SCAN_TEST_SKILLSPECTOR))(
  "runs adaptive SSD inside the locked analyzer and verifies the installed reports across resume",
  async () => {
    const adaptive: PreparedAssessment = {
      mode: "ai",
      tools: ["aih-trust-lint", "skillspector"],
      provider: "kimi_cli",
      model: "k3",
      effort: "max",
      profile: "adaptive-ssd/1",
    };
    const files = { ...skill, "notes/guide.md": "# Guide\nSummarise the document.\n" };
    const setup = await prepared(
      {
        alpha: files,
        beta: { ...files, "notes/other.md": "# Other\nSummarise these notes.\n" },
      },
      adaptive,
    );
    const bin = join(setup.folder, "kimi-bin");
    const home = join(setup.folder, "operator");
    mkdirSync(bin);
    mkdirSync(home);
    writeFileSync(
      join(bin, "kimi"),
      `#!${process.execPath}
const assert = require("node:assert/strict");
const fs = require("node:fs");
const readline = require("node:readline");
if (process.argv[2] === "--version") { console.log("2.11.1"); process.exit(0); }
assert.deepEqual(process.argv.slice(2), ["acp"]);
const config = fs.readFileSync(process.env.KIMI_CODE_HOME + "/config.toml", "utf8");
assert.ok(config.includes('model = "k3"') && config.includes('effort = "max"'));
const send = value => console.log(JSON.stringify({jsonrpc:"2.0", ...value}));
readline.createInterface({input:process.stdin}).on("line", line => {
  const {id, method, params} = JSON.parse(line);
  if (method === "initialize") return send({id, result:{protocolVersion:1, agentInfo:{version:"2.11.1"}}});
  if (method === "session/new") {
    assert.deepEqual(params.mcpServers, []);
    return send({id, result:{sessionId:"fixture", configOptions:[
      {id:"model", currentValue:"kimi-code/k3"}, {id:"thinking",currentValue:"max"}]}});
  }
  assert.equal(method, "session/prompt");
  const prompt = params.prompt[0].text;
  let answer = {findings:[]};
  const last = prompt.split("\\n\\n").at(-1);
  if (last.startsWith('[{"key":')) {
    const rows = JSON.parse(last);
    answer = {items: rows.map(({key}) => ({key, result:{findings:[]}}))};
    fs.appendFileSync(${JSON.stringify(join(setup.folder, "batch-widths"))}, rows.length + "\\n");
  } else if (prompt.includes("Determine whether a skill")) {
    answer = {is_mismatch:false, confidence:0.9, declared_purpose_summary:"Documents",
      actual_behavior_summary:"Documents", mismatched_capabilities:[], explanation:"Matches documents"};
  }
  send({method:"session/update", params:{sessionId:"fixture", update:{
    sessionUpdate:"agent_message_chunk", content:{type:"text", text:JSON.stringify(answer)}}}});
  send({id,result:{stopReason:"end_turn"}});
});
`,
      { mode: 0o755 },
    );
    vi.stubEnv("PATH", bin + ":" + process.env.PATH);
    vi.stubEnv("HOME", home);
    vi.stubEnv("KIMI_CODE_HOME", join(home, ".kimi-code"));
    vi.stubEnv("AIH_SCAN_SKILLSPECTOR", process.env.AIH_SCAN_TEST_SKILLSPECTOR!);
    const opts = { ...setup, concurrency: 2 };
    const result = await scanPrepared(opts);
    expect(result).toMatchObject({ completed: 2, pending: 0, cancelled: false });
    const receipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
    for (const item of setup.manifest.items) {
      const record = receipt.results[item.scanKey];
      expect(record.status, JSON.stringify(record.notes)).toBe("complete-ai");
      const checked = await verifyResult(
        result.root,
        record,
        [item],
        setup.manifest,
        setup.content,
        runtime,
      );
      expect(checked.summary.tools.find((tool) => tool.tool === "skillspector")?.ai).toMatchObject({
        provider: "kimi_cli",
        model: "k3",
        effort: "max",
        profile: "adaptive-ssd/1",
      });
    }
    const widths = readFileSync(join(setup.folder, "batch-widths"), "utf8");
    expect(Math.max(...widths.trim().split("\n").map(Number))).toBeGreaterThan(1);
    expect(await scanPrepared(opts)).toMatchObject({ reused: 2, completed: 0 });
    expect(readFileSync(join(setup.folder, "batch-widths"), "utf8")).toBe(widths);
  },
  180000,
);

describe("prepared transport and eligibility", () => {
  it("refuses private literal addresses before any HTTPS request (literal IPs bypass DNS lookup)", async () => {
    await expect(
      downloadArchive(
        {
          url: "https://127.0.0.1/candidate.tar",
          allowedHosts: ["127.0.0.1"],
          sha256: "a".repeat(64),
        },
        join(root, "never-downloaded.tar"),
      ),
    ).rejects.toThrow("Non-public");
    expect(existsSync(join(root, "never-downloaded.tar"))).toBe(false);
  });
  it("refuses static fallback or partial metadata regardless of a clean risk label", () => {
    const base = {
      origin: "published",
      coverage: "complete",
      tools: [
        { tool: "aih-trust-lint", result: "pass" },
        {
          tool: "skillspector",
          version: "2.14.0",
          result: "pass",
          mode: "ai",
          ai: { via: "provider", provider: "openai_compatible", model: "deepseek-flash" },
        },
      ],
    };
    expect(aiEligible(base, { assessment })).toBe(true);
    expect(aiEligible({ ...base, coverage: "partial" }, { assessment })).toBe(false);
    expect(
      aiEligible(
        { ...base, tools: [{ tool: "skillspector", mode: "static", result: "pass" }] },
        { assessment },
      ),
    ).toBe(false);
  });
  it("admits complete static evidence and refuses partial static or AI-mode summaries", () => {
    const summary = {
      origin: "published",
      coverage: "complete",
      tools: [
        { tool: "aih-trust-lint", version: "1.0.0", mode: "static", result: "warn" },
        { tool: "skillspector", version: "2.14.0", mode: "static", result: "pass" },
      ],
    };
    const manifest = { assessment: staticAssessment };
    expect(eligibleEvidence(summary, manifest)).toBe(true);
    expect(aiEligible(summary, manifest)).toBe(false);
    expect(eligibleEvidence({ ...summary, coverage: "partial" }, manifest)).toBe(false);
    expect(eligibleEvidence({ ...summary, origin: "local" }, manifest)).toBe(false);
    const swap = (patch: Record<string, unknown>) => ({
      ...summary,
      tools: [summary.tools[0], { ...summary.tools[1], ...patch }],
    });
    expect(eligibleEvidence(swap({ result: "not-run", reason: "timeout" }), manifest)).toBe(false);
    expect(eligibleEvidence(swap({ version: "2.13.3" }), manifest)).toBe(false);
    expect(eligibleEvidence(summary, { assessment: reviewedStatic })).toBe(false);
    expect(eligibleEvidence(swap({ version: staticVersion }), manifest)).toBe(false);
    expect(eligibleEvidence(swap({ version: staticVersion }), { assessment: reviewedStatic })).toBe(
      true,
    );
    expect(
      eligibleEvidence(
        swap({ mode: "ai", ai: { via: "cli", provider: "claude_cli", model: "m" } }),
        manifest,
      ),
    ).toBe(false);
    expect(eligibleEvidence({ ...summary, tools: [summary.tools[1]] }, manifest)).toBe(false);
  });
  it("admits agent-CLI AI only with the selected model and effort and a recorded client", () => {
    const ai = {
      via: "cli",
      provider: "claude_cli",
      model: "claude-opus-5-5",
      effort: "medium",
      client: { name: "claude", version: "2.1.330" },
    };
    const summary = (patch: Record<string, unknown> = {}) => ({
      origin: "published",
      coverage: "complete",
      tools: [
        { tool: "aih-trust-lint", result: "pass" },
        {
          tool: "skillspector",
          version: "2.14.0",
          result: "pass",
          mode: "ai",
          ai: { ...ai, ...patch },
        },
      ],
    });
    const manifest = { assessment: cliAssessment };
    expect(eligibleEvidence(summary(), manifest)).toBe(true);
    expect(aiEligible(summary(), manifest)).toBe(true);
    for (const patch of [
      { model: "provider default" },
      { model: "claude-fable-5-2" },
      { effort: "high" },
      { effort: undefined },
      { client: undefined },
      { via: "provider" },
      { provider: "gemini_cli" },
    ])
      expect(eligibleEvidence(summary(patch), manifest), JSON.stringify(patch)).toBe(false);
    expect(eligibleEvidence({ ...summary(), coverage: "partial" }, manifest)).toBe(false);
    // The HTTP-provider path keeps its own exact requirements.
    expect(
      eligibleEvidence(
        summary({ via: "provider", provider: "openai_compatible", model: "deepseek-flash" }),
        {
          assessment,
        },
      ),
    ).toBe(true);
  });
  it("round-trips regular-file ustar, rejecting digest corruption, traversal and links before writing", () => {
    const archive = join(root, `tar-${sequence++}.tar`);
    writeArchive([{ path: "safe/data.json", bytes: Buffer.from("{}") }], archive);
    const bytes = readFileSync(archive);
    expect(readArchive(bytes).get("safe/data.json")!.bytes.toString()).toBe("{}");
    const corrupted = Buffer.from(bytes);
    corrupted[0] = (corrupted[0] ?? 0) ^ 1;
    expect(() => readArchive(corrupted)).toThrow("checksum");
    expect(() =>
      writeArchive([{ path: "../escape", bytes: Buffer.from("x") }], join(root, "bad.tar")),
    ).toThrow("relative path");
    const out = join(root, `extract-${sequence++}`);
    extractArchive(bytes, out);
    expect(readFileSync(join(out, "safe/data.json"), "utf8")).toBe("{}");
    expect(() => extractArchive(bytes, out)).toThrow();
    expect(digest(bytes)).toBe(hash(bytes));
  });
});

it.runIf(
  process.env.AIH_SCAN_TEST_SKILLSPECTOR_STATIC_EXECUTABLE !== undefined &&
    process.env.AIH_SCAN_TEST_SKILLSPECTOR_STATIC_WHEEL !== undefined,
)(
  "checks the installed static producer in CLI, prepared export, and pre-sign validation",
  async () => {
    const setup = await prepared({ item: skill }, reviewedStatic);
    const wheel = process.env.AIH_SCAN_TEST_SKILLSPECTOR_STATIC_WHEEL;
    const executable = process.env.AIH_SCAN_TEST_SKILLSPECTOR_STATIC_EXECUTABLE;
    if (!wheel || !executable)
      throw new Error("Provide the reviewed wheel and its installed runtime");
    const corrupt = join(setup.folder, "incorrect.whl");
    writeFileSync(corrupt, "not the reviewed artifact");
    vi.stubEnv("AIH_SCAN_SKILLSPECTOR", executable);
    vi.stubEnv("AIH_SCAN_SKILL_SCANNER", "none");
    vi.stubEnv("AIH_SCAN_SKILLSPECTOR_STATIC_WHEEL", corrupt);

    const cliScan = (name: string) =>
      JSON.parse(
        execFileSync(
          process.execPath,
          [
            join(consumer, "node_modules/@aihq/scan/dist/cli.js"),
            "scan",
            join(setup.content, "item"),
            "--out",
            join(setup.folder, name),
            "--json",
          ],
          { encoding: "utf8", windowsHide: true },
        ),
      ).targets[0].results[0];
    const refused = cliScan("bad-wheel");
    expect(JSON.parse(readFileSync(refused.summaryPath, "utf8")).coverage).toBe("partial");
    await expect(scanPrepared(setup)).rejects.toThrow("wheel digest mismatch");

    vi.stubEnv("AIH_SCAN_SKILLSPECTOR_STATIC_WHEEL", wheel);
    const local = cliScan("good-wheel");
    const summary = JSON.parse(readFileSync(local.summaryPath, "utf8"));
    expect(summary.coverage).toBe("complete");
    expect(summary.tools).toContainEqual(
      expect.objectContaining({ tool: "skillspector", version: staticVersion, mode: "static" }),
    );

    const result = await scanPrepared(setup);
    expect(result).toMatchObject({ completed: 1, reused: 0, pending: 0 });
    const archive = join(setup.folder, "parser-static.tar");
    const exported = await exportCandidate({
      ...setup,
      receiptPath: result.receiptPath,
      out: archive,
    });
    const imported = join(setup.folder, "parser-static-imported");
    const checked = await importCandidate(
      archive,
      exported.archiveSha256,
      exported.manifestSha256,
      exported.receiptSha256,
      consumer,
      imported,
    );
    expect(checked.manifest.assessment).toEqual(reviewedStatic);
    expect(checked.summaries).toHaveLength(1);
    writeFileSync(
      join(imported, "prepared-import.json"),
      JSON.stringify({
        execution: "local",
        archiveSha256: exported.archiveSha256,
        manifestSha256: exported.manifestSha256,
        receiptSha256: exported.receiptSha256,
      }),
    );
    expect(await checkPreparedCandidate(imported, consumer)).toEqual({
      execution: "local",
      count: 1,
    });
    expect(await scanPrepared(setup)).toMatchObject({ completed: 0, reused: 1, pending: 0 });
    vi.stubEnv("AIH_SCAN_SKILLSPECTOR_STATIC_WHEEL", corrupt);
    await expect(scanPrepared(setup)).rejects.toThrow("wheel digest mismatch");
  },
  120_000,
);

it.runIf(process.env.AIH_SCAN_TEST_SKILLSPECTOR_WHEEL !== undefined)(
  "retains complete TP4 sources and findings through an explicit maintenance prepared profile",
  async () => {
    const service = await compatibleAiServiceV1({ tp4Mismatch: true });
    vi.stubEnv("AIH_SCAN_SKILLSPECTOR_WHEEL", process.env.AIH_SCAN_TEST_SKILLSPECTOR_WHEEL!);
    try {
      const files: Record<string, string> = { ...skill };
      for (let i = 0; i < 129; i++) files[`code-${i}.py`] = `print(${i})\n`;
      const setup = await prepared({ item: files });
      vi.stubEnv("AIH_SCAN_SKILLSPECTOR", process.env.AIH_SCAN_TEST_SKILLSPECTOR!);
      vi.stubEnv("DEEPSEEK_API", "fixture-only-not-a-real-key");
      const bytes = Buffer.from(
        JSON.stringify({
          ...setup.manifest,
          assessment: {
            ...assessment,
            baseUrl: service.endpoint,
            llmConcurrency: 24,
            modelTokenLimits: { contextLength: 131072, maxOutputTokens: 8192 },
            skillspector: {
              version:
                "2.14.0+aih.1.9b8ca79ebbe0a705263c70ffbba3b53b3257ee3a0362b5793b9c2b2dd62b90a9",
              wheelSha256: "f78f8287ed228182eddf939d334b8c731ece7955c7f015ccc2eecf0a5b39d377",
              tp4: { maxFiles: 256, maxFindings: 256, maxBatches: 256 },
            },
          },
        }),
      );
      writeFileSync(setup.manifestPath, bytes);
      const result = await scanPrepared({ ...setup, manifestSha256: hash(bytes) });
      const receipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
      const record = receipt.results[setup.manifest.items[0]!.scanKey];
      expect(record.status, JSON.stringify(record)).toBe("complete-ai");
      const summary = JSON.parse(readFileSync(join(result.root, record.summary), "utf8"));
      expect(summary.files).toHaveLength(130);
      expect(
        summary.tools.find((tool: { tool: string }) => tool.tool === "skillspector").version,
      ).toBe("2.14.0+aih.1.9b8ca79ebbe0a705263c70ffbba3b53b3257ee3a0362b5793b9c2b2dd62b90a9");
      const sarif = record.sarif
        .map((entry: { path: string }) => readFileSync(join(result.root, entry.path), "utf8"))
        .join("\n");
      expect(sarif.match(/"ruleId"\s*:\s*"TP4"/g)?.length).toBeGreaterThan(64);
      const requests = service.requests.length;
      expect(await scanPrepared({ ...setup, manifestSha256: hash(bytes) })).toMatchObject({
        reused: 1,
        completed: 0,
      });
      expect(service.requests).toHaveLength(requests);

      const changedManifest = JSON.parse(bytes.toString());
      changedManifest.assessment.skillspector.tp4.maxFiles = 512;
      const changedBytes = Buffer.from(JSON.stringify(changedManifest));
      writeFileSync(setup.manifestPath, changedBytes);
      const changed = await scanPrepared({ ...setup, manifestSha256: hash(changedBytes) });
      expect(changed).toMatchObject({ reused: 0, completed: 1 });
      expect(changed.root).not.toBe(result.root);
      expect(service.requests.length).toBeGreaterThan(requests);
      await expect(
        verifyResult(
          result.root,
          record,
          setup.manifest.items,
          JSON.parse(bytes.toString()),
          setup.content,
          runtime,
        ),
      ).resolves.toMatchObject({ eligible: true });

      writeFileSync(setup.manifestPath, bytes);
      const changedRequests = service.requests.length;
      expect(await scanPrepared({ ...setup, manifestSha256: hash(bytes) })).toMatchObject({
        root: result.root,
        reused: 1,
        completed: 0,
      });
      expect(service.requests).toHaveLength(changedRequests);
    } finally {
      await service.close();
    }
  },
  180000,
);
