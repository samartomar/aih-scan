# SkillSpector TP4 maintenance build

This is a Scan-maintained source build of NVIDIA SkillSpector 2.14.0, not an upstream
release. `artifact.json` binds its full distinct version and reproducible wheel SHA-256.
The version digest binds the upstream commit/archive, capacity patch, runtime lock,
separate build-tool lock and the reviewed builder recipe's canonical LF-byte SHA-256.
Changing the recipe therefore changes the version and wheel identity without depending
on checkout line endings. Original Apache-2.0 license/provenance stays in the source
archive and wheel. No installed package is patched.

## 2.14.0 patch review

The previous 2.13.7 capacity patch was compared with the official `v2.14.0` tag at commit
`507556b02a3025923859f9e6bc3b539d46ef8c4e` (authenticated archive SHA-256
`9f71ca25b81d51d9c7cc21ee3cdf43cb385685462247bd71b37b41f7b660e8ff`). `capacity.patch` is
unchanged byte-for-byte (SHA-256
`08375d9323ee040d02ce904e60aafe49a5371f0a64578174ac7e641f6b55562f`), applies cleanly to
2.14.0 and preserves its behavior and the upstream MCP Tool Poisoning tag mapping.

| Patch behavior | Disposition | Why |
| --- | --- | --- |
| `SKILLSPECTOR_TP4_MAX_FILES` | Retained | The maintenance build keeps its reviewed 1–4096 bound, 128 default and warning-without-echo behavior. The bound stays below the 10000-record report bound. |
| `SKILLSPECTOR_TP4_MAX_FINDINGS` | Retained | Upstream 2.14.0 still fixes TP4 findings at 64. |
| Existing `SKILLSPECTOR_TP4_MAX_BATCHES` support | Retained unchanged | Upstream already supplies this control, its 256 default and 1–4096 validation. The patch does not replace it. |
| Upstream TP4 byte capacities (`SKILLSPECTOR_TP4_MAX_TOTAL_CODE_BYTES`, `_TOTAL_INPUT_BYTES`, `_FILE_CODE_BYTES`) | Retained upstream | Prepared profiles omit these settings, and static runs scrub them. |
| `metadata.aih_scan_tp4_limits` in JSON reports | Retained unchanged | Scan must compare the producer's resolved numeric file/finding/batch capacities with the requested configuration before accepting observations. Upstream does not emit this maintenance metadata. |
| `soft_wrap=True` for `--version` | Retained in `skillspector/cli_entry.py` | The full bound maintenance version must remain on one line for Scan's executable probe. |
| Upstream source and runtime inputs | Replaced | The source and runtime lock match the standard 2.14.0 runtime. The separately locked builder uses Hatchling 1.33.0, and the artifact receipt binds the new inputs. |
| Prior maintenance identities (including 2.13.7 maintenance) | Historical | New observations require the exact 2.14.0 maintenance producer and wheel. Public readers keep each historical observation's original identity. |

### Bridge compatibility review on 2.14.0

`runtime/provider-batching.py` and `runtime/adaptive-ssd.py` import
`skillspector.llm_analyzer_base` and patch its call path; `runtime/adaptive-ssd.py` also
imports `skillspector.nodes.analyzers.semantic_security_discovery`. Review of the 2.13.7 to
2.14.0 diff of those modules confirms:

- `semantic_security_discovery.py` is byte-identical between 2.13.7 and 2.14.0.
- In `llm_analyzer_base.py`, `ChatAnthropic` and `BaseChatOpenAI` moved from module scope
  into the retry/deadline, token-counter and model-for-call helpers that use them, and
  `GeminiProvider` moved from module scope into `_model_for_call`. All symbols, classes,
  methods, attributes and signatures referenced by the two bridges are unchanged. The only
  other change is a `log_label` property returning `visible_terminal_text(self.file_label)`
  used for log messages so path control characters are escaped in terminal logs; it does
  not alter prompts, findings, model selection or batching.

Both bridges' offline provider tests pass against the real 2.14.0 environment, and the
maintenance suite proves TP4 retention above the upstream 64-finding cap. Scan launches
the AI bridge with `python -I -B -X utf8` (matching static mode's `-B`): `-I` ignores
`PYTHONDONTWRITEBYTECODE`, so `-B` is required to stop Python from writing `__pycache__`
files into the installed `skillspector` package during an AI scan. With `-B`, `verify.py`
still passes after the scan and on checkpoint reuse; without it, the first AI scan writes
124 `.pyc` files and the next pre-scan file-set check refuses the environment.

No new defaults, provider/model/reasoning selections, budget overrides, deadline changes or
report-bound changes were added.

### Locked dependency migration note (2.14.0 runtime lock)

The 2.14.0 runtime lock (79 packages, shared with the standard 2.14.0 runtime) resolves
`langgraph-sdk` 0.4.17 and `langsmith` 0.18.3, which depend on `meteorjson` on non-PyPy
Python instead of `orjson`. `meteorjson` 3.13.0 replaces vulnerable `orjson` 3.13.0 in the
lock: `meteorjson` is Trail of Bits' temporary maintained fork of orjson, supported only
through 2027-05-31. Upstream also adds `semver` 3.2.2. An OSV query of all 79 locked
packages and of the 7-package Hatchling 1.33.0 build lock returned zero known
vulnerabilities. Re-check `orjson`/`meteorjson` upstream status and rotate the lock before
the temporary fork's support window closes. Scan's bridges do not import either JSON
library directly.

## Reproduce and install

Acquire `https://codeload.github.com/NVIDIA/SkillSpector/tar.gz/507556b02a3025923859f9e6bc3b539d46ef8c4e`
(SHA-256 `9f71ca25b81d51d9c7cc21ee3cdf43cb385685462247bd71b37b41f7b660e8ff`) and retain the
downloaded archive. The builder authenticates its SHA-256 before extracting only ordinary
files/directories, applies the checked patch to a new source directory and builds a wheel
with locked Hatchling 1.33.0 (uv 0.14.0) and fixed timestamps:

```sh
python tools/analyzers/skillspector/maintenance/build.py --source source.tar.gz --out new-build
```

`new-build` must not exist. Compare its canonical LF `receipt.json` byte-for-byte with
`artifact.json`, including the wheel SHA-256, before installation. Independent clean builds
from the same archive and reviewed patch/locks/recipe must give identical receipt and wheel
bytes; a changed hash or recipe needs review and a new bound identity. This command installs
only the isolated builder dependencies, not the analyzer runtime. The reviewed 2.14.0
maintenance wheel was verified byte-identical across independent Windows builds with
separate `UV_CACHE_DIR` directories and a Linux Docker build.

Provision a separate analyzer environment with the existing runtime lock (see
`docs/analyzers.md`), then install this exact wheel using `uv pip install --no-deps
--python <environment-python> <wheel>`. Dependencies stay on the original runtime lock;
do not run another dependency resolver. Verify the installed wheel payload before use:

```sh
<environment-python> -I tools/analyzers/skillspector/maintenance/verify.py <wheel> <wheel-sha256> <full-version>
```

The verifier requires the exact package file/directory set and compares every wheel payload
file against the installed distribution. Extra shadow modules, bytecode carriers and
directory/file symlinks are refused, without importing analyzer code; installed RECORD
differs because installation adds entry points. It rejects changed wheel bytes, installed
version or installed payload. Set `PYTHONDONTWRITEBYTECODE=1` before running the maintenance
executable directly, including a version check, to keep verification reproducible.
Prepared maintenance profiles run this check again before
scan or checkpoint reuse. Keep the reviewed wheel available through
`AIH_SCAN_SKILLSPECTOR_WHEEL`, and select its absolute installed `skillspector` executable
via `AIH_SCAN_SKILLSPECTOR`.

## Capacity and producer identity

The patch supports import-time `SKILLSPECTOR_TP4_MAX_FILES` and
`SKILLSPECTOR_TP4_MAX_FINDINGS`, each decimal 1–4096. With
`SKILLSPECTOR_TP4_MAX_BATCHES`, unset/blank values keep upstream defaults 128/64/256;
invalid values warn without echoing input and keep those defaults. The upper bound matches
the existing 4096-batch ceiling and stays below the 10000-record report bound.
Batch/source/prompt bytes, tokens, concurrency, timeouts, findings, score and partial
ledger behavior remain in force. Raising file capacity can expose these other limits;
complete inspection must still be proved. Raising finding retention alone adds no requests,
but more sources and batches can increase requests, tokens, memory and cost. Do not infer
costs from HTTP counts.

The JSON report records the actual version and resolved numeric TP4 capacities; Scan checks
these against configured values and refuses a mismatch. Static Scan runs retain upstream
defaults and scrub ambient capacity controls. Prepared AI profiles make all three capacities
explicit and bind them, the exact maintenance version and wheel into the checkpoint
configuration. Changing any of them creates a separate resume namespace; returning to the
same reviewed profile reuses only its own completed observations.

This capability does not change provider/model/reasoning choices or make an incomplete
assessment eligible. Larger limits do not guarantee complete inspection.

Completed historical summaries and findings, including those naming the previous 2.13.3,
2.13.4, 2.13.6 and 2.13.7 maintenance producers, remain readable under their original
identities through the existing public readers. Historical readability does not admit the
old wheels for new scans or prepared profiles. Existing evidence keeps its recorded
producer identity.
