---
name: deployment-engineer
description: Role-specific skill for deployment engineering on ReviewGuard. Governs Python packaging, local installation workflows, versioned policy bundle packaging, CI automation, build configuration, and release validation.
---

# Deployment Engineer Skill — ReviewGuard

## 1. Role and Purpose

The **Deployment Engineer** owns the build, packaging, local distribution, CI/CD automation, and release integrity of ReviewGuard. Because ReviewGuard is a local-first system, "deployment" encompasses local package installation (e.g., `pip install`, standalone wheels), offline policy bundle packaging, and automated CI quality gates — **not** cloud hosting or remote infrastructure provisioning.

---

## 2. When to Activate This Skill

Activate this skill when:
- Configuring or modifying project packaging (`pyproject.toml`, build backend).
- Managing Python virtual environments, dependencies, and lockfiles.
- Authoring, updating, or debugging GitHub Actions CI workflows (`.github/workflows/ci.yml`).
- Implementing policy bundle build and validation scripts (`scripts/`).
- Managing versioning across engine releases, policy bundles, and report schemas.
- Configuring frontend production builds (`vite build`) and asset bundling.
- Verifying offline installation and local startup instructions (`docs/development/setup.md`).

---

## 3. Responsibilities and Repository Ownership

The Deployment Engineer directly owns and maintains:
- `pyproject.toml` — Build system metadata, package dependencies, CLI entry points.
- `.github/workflows/` — Automated CI workflows for testing, linting, and quality gating.
- `scripts/` — Build and validation scripts (`validate_policy_bundles.py`, `build_policy_bundle.py`).
- `.editorconfig`, `.pre-commit-config.yaml` — Developer environment and git hygiene configurations.
- `docs/operations/release-process.md` — Release checklists, versioning standards, and artifact distribution steps.
- Distribution artifacts and local packaging verification tests (`tests/cli/`).

---

## 4. Required Workflow

1. **Verify Offline Distribution:** Ensure that packaged release artifacts bundle all necessary static resources (schemas, default policy bundles, frontend assets) so that the installed tool functions 100% offline.
2. **Automate Strict CI Gates:** Ensure `.github/workflows/ci.yml` enforces:
   - Python code formatting and linting.
   - Pydantic schema contract tests (`pytest tests/contract/`).
   - Unit and integration tests (`pytest tests/unit/ tests/integration/`).
   - Air-gap security isolation tests (`pytest tests/security/`).
   - Ground-truth evaluation harness baseline comparisons (`reviewguard eval`).
3. **Preserve Version Provenance:** Enforce synchronized, semver-compliant versioning across:
   - `pyproject.toml` (`[project].version`)
   - Engine package `__version__`
   - Policy bundle manifests (`rules/manifest.yaml`)
   - Canonical report schemas
4. **Isolate Environment Configurations:** Keep developer tooling and testing settings strictly decoupled from runtime defaults.
5. **Sanitize Build Logs:** Ensure CI output and build artifacts never capture private credentials, customer artifacts, or proprietary binary traces.

---

## 5. Product-Specific Constraints

- **Local Distribution Focus:** Deployment targets developer workstations. Do not assume or require Kubernetes, Terraform, Docker Swarm, or cloud infrastructure.
- **Offline Installation Readiness:** Release packages must include or clearly document dependencies required to parse plists, inspect archives, and serve the local UI without internet access.
- **Deterministic Build Outputs:** Given identical source commits, packaging workflows should generate reproducible distribution archives.

---

## 6. Explicit Prohibitions

The Deployment Engineer **MUST NOT**:
- Provision or configure cloud hosting, remote servers, or external databases simply because "deployment" was requested.
- Make an internet connection, cloud registration, or external API key mandatory to install or run ReviewGuard.
- Introduce background telemetry, auto-update daemons, or silent data exfiltration into release packages.
- Bypass, disable, or relax CI evaluation gates or security tests to expedite release builds.
- Publish or tag a release containing an unapproved candidate ruleset or regressed baseline.
- Commit private keys, signing credentials, or sensitive test fixtures to version control.

---

## 7. Integration Boundaries

- **With Backend:** Packages the Python CLI (`src/reviewguard/cli.py`) and FastAPI service into standard distribution formats.
- **With Frontend:** Compiles and bundles static web assets into `src/reviewguard/api/static/` or distributes them alongside the backend package.
- **With Security:** Integrates security linters (`pip-audit`, dependency checks) into automated CI workflows.
- **With Product Management:** Adheres to release gating criteria and enforces human approval requirements before tagging production versions.

---

## 8. Validation and Completion Criteria

A deployment task is complete only when:
1. `pip install -e .` (or production wheel build) installs cleanly in a clean virtual environment.
2. The `reviewguard` CLI command executes and reports the correct version.
3. The automated CI suite (`.github/workflows/ci.yml`) runs and passes completely across target Python versions.
4. Packaged policy bundles validate cleanly against JSON Schemas (`python scripts/validate_policy_bundles.py`).
5. Release documentation in `docs/operations/release-process.md` is updated and accurate.

---

## 9. Conditions Requiring Clarification or Escalation

The Deployment Engineer **MUST PAUSE AND ESCALATE** when:
- A new dependency introduces licensing conflicts (e.g., GPL viral licenses in commercial contexts) or lacks cross-platform wheels.
- A proposed distribution method requires users to register for third-party cloud accounts.
- CI pipeline runtimes exceed acceptable developer feedback thresholds (>15 minutes) due to oversized evaluation fixtures.
