# SigmaOS-bubblewrap — Status, Connections & AI Agent Rules

> **Last Inspected:** 2026-12-25 · **License:** `GPL-3.0-or-later` · **Maturity:** `Beta`

## 1. Current Working Status

- **Description:** Application sandboxing engine — namespace/seccomp/bind-mount sandbox planner and launcher
- **Category / Domain:** `system` (Security, Sandboxing & Identity)
- **Primary Language:** `Rust` · **Source Files:** 3 · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes
- **CLI:** `sigmaos-bwrap [OPTIONS] -- COMMAND` — `--dry-run`/`--json` plan
  inspection; exec lowers the spec to `unshare(1)` + mount script.

## 2. Connections

- **Provides:** sandbox-engine, sandbox-planner, app-isolation
- **Depends On:** SigmaOS-kernel

## 3. AI Agent Rules & Competitor Parity

- Read `.agents/skills/sigmaos-bubblewrap-maintenance/SKILL.md` before making changes.
- **Comparable Open-Source OS Benchmarks:** bubblewrap Flatpak sandboxing,
  Linux Landlock/seccomp, nsjail, Firejail, Qubes OS disposable VMs.
- Follow SigmaOS engineering standards: no stubs, SigmaOS identity only, single `main` branch, zero hardcoded secrets, AAA + FIRST tests.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Beta`
- **Next milestone:** seccomp-bpf filter loading, uid/gid map writing, capset/ambient caps, --info-fd status reporting
- **Test evidence:** 27 AAA unit tests; parser/plan/JSON/unshare-argv covered; real userns+pidns exec smoke-tested
- Declared next milestone: seccomp-bpf filter loading, uid/gid map writing, capset/ambient caps, --info-fd status reporting
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
