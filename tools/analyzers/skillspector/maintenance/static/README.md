# Reviewed static parser build

Scan maintains this optional build of SkillSpector 2.14.0 for static inspections. It includes two changes to the upstream parser. One recognizes quoted property names in complete literal JSON examples. The other recognizes closing TypeScript template delimiters in complete Markdown code fences. Each patch carries its regression tests. The wheel retains the upstream license.

The [upstream JSON change](https://github.com/NVIDIA/SkillSpector/pull/1211) and both checked-in patches can be reviewed independently. The source revision, patch order and digests, runtime and build locks, build recipes, full distribution version and expected wheel digest are recorded in [artifact.json](artifact.json).

## 2.14.0 patch review

Upstream is tag `v2.14.0` commit `507556b02a3025923859f9e6bc3b539d46ef8c4e` (archive
SHA-256 `9f71ca25b81d51d9c7cc21ee3cdf43cb385685462247bd71b37b41f7b660e8ff`).

Both patches are retained unchanged on 2.14.0:

- `literal-json.patch` (SHA-256
  `3e2139159226fe275561c7bdfab2f8ae16e4aba72574fd4a3c42cdcc29dde328`) updates
  `src/skillspector/nodes/analyzers/static_patterns_tool_misuse.py` and
  `src/skillspector/security_reconstruction.py` and carries their regression tests
  (including `tests/nodes/analyzers/test_markdown_json_keys.py`).
- `fenced-typescript.patch` (SHA-256
  `21a2accefc14da6ada5c74ccb023d926e5ca5a97c6f8e7ab4b0ddf632523da29`) updates
  `static_patterns_tool_misuse.py` and adds
  `tests/nodes/analyzers/test_markdown_typescript_template_closers.py`.

After both patches are applied in that order, the reviewed parser file SHA-256 values
checked by `build.py` (`PATCHED_MODULES`) are
`8b599e3bd574f4fc17ac3d1ec58c9b3bd06b883a5a3906b39b29bac667e14f5e` for
`static_patterns_tool_misuse.py` and
`f6553fb53b4d7bd5811f0c5970e653d40bd6ec9bd71fde44e9d5864073d7f532` for
`security_reconstruction.py`.

Unpatched upstream 2.14.0 still needs both fixes: 10 of the 21 static patch regression
tests fail on unpatched 2.14.0, while the patched 2.14.0 tree passes all 134 tests in that
test run. `build.py` checks the post-patch module digests above before building and writes the
full `2.14.0+aih.static.1.…` version and `aih-scan-build.json` provenance into the wheel.

The runtime lock is identical to standard SkillSpector 2.14.0's lock (79 packages; its
`langsmith` 0.18.3 and `langgraph-sdk` 0.4.17 dependencies use `meteorjson` 3.13.0, Trail of
Bits' temporary maintained fork replacing vulnerable `orjson` 3.13.0 with a support window
through 2027-05-31). The shared builder lock pins Hatchling 1.33.0 (7 packages; uv 0.14.0).
Reproducible wheels and identical `receipt.json` bytes were verified across independent
Windows builds with separate `UV_CACHE_DIR` directories and a Linux Docker build.

## Build and verify

From the Scan repository root, download the [pinned upstream source archive](https://codeload.github.com/NVIDIA/SkillSpector/tar.gz/507556b02a3025923859f9e6bc3b539d46ef8c4e) (SHA-256 `9f71ca25b81d51d9c7cc21ee3cdf43cb385685462247bd71b37b41f7b660e8ff`). Use Python 3.12 or 3.13, Git and uv 0.14.0. The output directory must be new. The same files and digests apply on Windows and Linux.

```sh
python tools/analyzers/skillspector/maintenance/static/build.py --source source.tar.gz --out parser-build
```

Compare the complete generated `parser-build/receipt.json` with the checked-in `artifact.json`. Install the built wheel into a separate environment using the standard SkillSpector runtime lock. The example below uses a POSIX shell.

```sh
UV_PROJECT_ENVIRONMENT="$PWD/parser-runtime" uv sync --project tools/analyzers/skillspector --locked --no-install-project
uv pip install --python parser-runtime/bin/python --no-deps parser-build/wheels/*.whl
parser-runtime/bin/python -I -B tools/analyzers/skillspector/maintenance/verify.py parser-build/wheels/*.whl <wheelSha256> <version>
```

Supply the exact `wheelSha256` and `version` from the checked-in artifact record. On Windows, use `parser-runtime/Scripts/python.exe` and the full wheel filename. See [Scan's analyzer guide](../../../../../docs/analyzers.md) for selecting a static analyzer. A new producer emits new evidence for the original source files, with its own version recorded in each report. Completed reports from earlier static maintenance producers remain readable under their original versions, but new scans admit only the pinned 2.14.0 static artifact.
