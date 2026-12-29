#!/usr/bin/env bash
set -euo pipefail

runtimes="$RUNNER_TEMP/analyzers"
UV_PROJECT_ENVIRONMENT="$runtimes/skillspector" \
  uv sync --project tools/analyzers/skillspector --locked --no-install-project --python 3.13
UV_PROJECT_ENVIRONMENT="$runtimes/cisco-skill-scanner" \
  uv sync --project tools/analyzers/cisco-skill-scanner --locked --no-install-project --python 3.13
"$runtimes/skillspector/bin/skillspector" --version
"$runtimes/cisco-skill-scanner/bin/skill-scanner" --version

source="$runtimes/SkillSpector-507556b02a3025923859f9e6bc3b539d46ef8c4e.tar.gz"
curl --fail --silent --show-error --location --output "$source" \
  "https://codeload.github.com/NVIDIA/SkillSpector/tar.gz/507556b02a3025923859f9e6bc3b539d46ef8c4e"
echo "9f71ca25b81d51d9c7cc21ee3cdf43cb385685462247bd71b37b41f7b660e8ff  $source" | sha256sum --check --strict
{
  echo "AIH_SCAN_TEST_SKILLSPECTOR=$runtimes/skillspector/bin/skillspector"
  echo "AIH_SCAN_TEST_SKILL_SCANNER=$runtimes/cisco-skill-scanner/bin/skill-scanner"
  echo "AIH_SCAN_TEST_SKILLSPECTOR_SOURCE=$source"
  echo "AIH_SCAN_REQUIRE_REAL_ANALYZERS=1"
} >> "$GITHUB_ENV"
