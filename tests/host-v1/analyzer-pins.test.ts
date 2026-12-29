import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CISCO_VERSION } from "../../src/host/cisco.js";
import {
  SKILLSPECTOR_MAINTENANCE_VERSION,
  SKILLSPECTOR_VERSION,
} from "../../src/host/skillspector.js";

const read = (path: string) => readFileSync(new URL(`../../${path}`, import.meta.url), "utf8");
const maintenanceSource = process.env.AIH_SCAN_TEST_SKILLSPECTOR_SOURCE;

describe("pinned analyzer runtimes", () => {
  it("locks SkillSpector to the v2.14.0 tag commit the adapter requires", () => {
    expect(SKILLSPECTOR_VERSION).toBe("2.14.0");
    const commit = "507556b02a3025923859f9e6bc3b539d46ef8c4e";
    expect(read("tools/analyzers/skillspector/pyproject.toml")).toContain(
      `skillspector @ git+https://github.com/NVIDIA/SkillSpector@${commit}`,
    );
    const lock = read("tools/analyzers/skillspector/uv.lock");
    expect(lock).toMatch(
      new RegExp(
        `name = "skillspector"\\nversion = "2\\.14\\.0"\\nsource = \\{ git = "https://github\\.com/NVIDIA/SkillSpector\\?rev=${commit}#${commit}" \\}`,
      ),
    );
  });

  it("binds the maintenance builder, artifact and adapter to the same 2.14.0 inputs", () => {
    const builder = JSON.parse(
      execFileSync(
        process.platform === "win32" ? "python" : "python3",
        ["tools/analyzers/skillspector/maintenance/build.py", "--identity"],
        { encoding: "utf8" },
      ),
    );
    const artifact = JSON.parse(read("tools/analyzers/skillspector/maintenance/artifact.json"));
    const builderRecipeSha256 = createHash("sha256")
      .update(read("tools/analyzers/skillspector/maintenance/build.py").replace(/\r\n/gu, "\n"))
      .digest("hex");
    expect(builderRecipeSha256).toBe(
      "76fcb4b5ca0e092de10f73c3761a13cf756a074bf6b17380b3bc9259c255bc0e",
    );
    expect(builder).toEqual({
      upstream: "507556b02a3025923859f9e6bc3b539d46ef8c4e",
      sourceSha256: "9f71ca25b81d51d9c7cc21ee3cdf43cb385685462247bd71b37b41f7b660e8ff",
      patchSha256: "08375d9323ee040d02ce904e60aafe49a5371f0a64578174ac7e641f6b55562f",
      runtimeLockSha256: "9311ff747760a4d95be8dd58c989f6f23c410e12c0b6e89972106969a3a07247",
      buildLockSha256: "fc67be910f0b84c4e85dfc787e60df1991d52b1f882fdfdf90136d96ddf12e09",
      builderRecipeSha256,
      version: "2.14.0+aih.1.9b8ca79ebbe0a705263c70ffbba3b53b3257ee3a0362b5793b9c2b2dd62b90a9",
    });
    expect(artifact).toEqual({
      ...builder,
      wheel:
        "skillspector-2.14.0+aih.1.9b8ca79ebbe0a705263c70ffbba3b53b3257ee3a0362b5793b9c2b2dd62b90a9-py3-none-any.whl",
      wheelSha256: "f78f8287ed228182eddf939d334b8c731ece7955c7f015ccc2eecf0a5b39d377",
    });
    expect(builder.version).not.toBe(
      "2.13.7+aih.1.9a867b5e3f4e5142c27bad050c8c72a89cad4d9f21ee7b3157f61d19148952e7",
    );
    expect(artifact.wheelSha256).not.toBe(
      "934716fbdc5665b94ec6656f046fbdd0cf46eda68cf4b65712563b78bbe9794e",
    );
    expect(SKILLSPECTOR_MAINTENANCE_VERSION).toBe(builder.version);
    expect(SKILLSPECTOR_MAINTENANCE_VERSION.startsWith(`${SKILLSPECTOR_VERSION}+aih.1.`)).toBe(
      true,
    );
  });

  it.runIf(maintenanceSource !== undefined).each(["maintenance", "maintenance/static"])(
    "reproduces the reviewed %s wheel from authenticated source on this platform",
    (profile) => {
      if (maintenanceSource === undefined) throw new Error("AIH_SCAN_TEST_SKILLSPECTOR_SOURCE");
      expect(existsSync(maintenanceSource), "AIH_SCAN_TEST_SKILLSPECTOR_SOURCE").toBe(true);
      const python = process.platform === "win32" ? "python" : "python3";
      const root = mkdtempSync(join(tmpdir(), "aih-scan-maintenance-build-"));
      try {
        const out = join(root, "build");
        execFileSync(
          python,
          [
            `tools/analyzers/skillspector/${profile}/build.py`,
            "--source",
            maintenanceSource,
            "--out",
            out,
          ],
          {
            env: {
              ...process.env,
              UV_CACHE_DIR: join(root, "uv-cache"),
              UV_LINK_MODE: "copy",
              PYTHONDONTWRITEBYTECODE: "1",
            },
            stdio: "pipe",
          },
        );
        const artifactText = read(`tools/analyzers/skillspector/${profile}/artifact.json`);
        const receiptText = readFileSync(join(out, "receipt.json"), "utf8");
        expect(receiptText).toBe(artifactText);
        const artifact = JSON.parse(artifactText);
        const receipt = JSON.parse(receiptText);
        expect(receipt).toEqual(artifact);
        const wheel = readFileSync(join(out, "wheels", artifact.wheel));
        expect(createHash("sha256").update(wheel).digest("hex")).toBe(artifact.wheelSha256);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
    180000,
  );

  it("locks Cisco skill-scanner to the 2.3.4 release the adapter requires", () => {
    expect(CISCO_VERSION).toBe("2.3.4");
    expect(read("tools/analyzers/cisco-skill-scanner/pyproject.toml")).toContain(
      '"cisco-ai-skill-scanner==2.3.4"',
    );
    expect(read("tools/analyzers/cisco-skill-scanner/uv.lock")).toMatch(
      /name = "cisco-ai-skill-scanner"\nversion = "2\.3\.4"\nsource = \{ registry = "https:\/\/pypi\.org\/simple" \}/,
    );
  });
});
