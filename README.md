# `zahyo-tech/levi-action`

Reusable split-job GitHub Actions engine for **Levi Factory** (Unified Loop A + Loop B):

- **Stage 1 (`verify-stage1.yml`)**: Runs in untrusted `pull_request` jobs with **zero secrets**, **zero `id-token: write`**, `persist-credentials: false`, `--ignore-scripts`, an allowlisted subprocess environment, `--base-manifest` tamper defense, ReDoS-free **Seam Guard**, and compact `<500`-token **Agent Failure Packets (`levi.packet.v1`)**.
- **Stage 2 (`verify-stage2.yml`)**: Runs only from trusted `workflow_run` on `main` (never checks out or executes PR code). Resolves fork PRs, commit-pinned diffs, base `levi.json`, and `run.conclusion` directly from the GitHub REST API, re-runs Seam Guard & sensitive-path escalation authoritatively, enforces BYOK USD caps, and reports the signed verdict via keyless GitHub OIDC.
- **Loop B Sync (`sync-upstream.yml`)**: Merges upstream core upgrades into `custom_fork` repos while preserving fork seams and manifest policy, escalating upstream `.github/` workflow edits to `NEEDS_HUMAN`, updating `upstream.pinned_sha`, and emitting an **Agent Conflict Packet** if a declared `core_patch` conflicts.
- **Maintenance (`maintain.yml`)**: Weekly deterministic verification + high/critical CVE audit on the trusted default branch.

## Quick Start

Add `levi.json` at repo root plus two tiny workflows:

**1. `.github/workflows/levi.yml` (Stage 1 — untrusted, zero secrets):**
```yaml
name: Levi Stage 1
on:
  pull_request:
    types: [opened, synchronize, reopened]
  push:
    branches: [main]

jobs:
  verify:
    uses: zahyo-tech/levi-action/.github/workflows/verify-stage1.yml@v1
    permissions:
      contents: read
```

**2. `.github/workflows/levi-stage2.yml` (Stage 2 — trusted `workflow_run`, OIDC + optional BYOK):**
```yaml
name: Levi Stage 2
on:
  workflow_run:
    workflows: ["Levi Stage 1"]
    types: [completed]

jobs:
  gate:
    uses: zahyo-tech/levi-action/.github/workflows/verify-stage2.yml@v1
    with:
      stage1_run_id: ${{ github.event.workflow_run.id }}
      policy_only: false
      auto_byok: true
    secrets:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
    permissions:
      contents: read
      actions: read
      pull-requests: read
      id-token: write
```

Or generate `levi.json`, `CUSTOMIZE.md`, and both workflows automatically:

```bash
node src/init-repo.mjs --workdir /path/to/repo --mode upstream --branch main
```

*(Pin `@v1` to an exact commit SHA for production repos.)*

## Tests

```bash
npm test
```
