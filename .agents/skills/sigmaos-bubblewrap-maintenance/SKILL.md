---
name: sigmaos-bubblewrap-maintenance
description: Maintenance rules, current status, competitor gap analysis, and verification gates for SigmaOS-bubblewrap.
---

# SigmaOS-bubblewrap — Component Maintenance Skill

Use this skill whenever modifying `SigmaOS-bubblewrap` code, tests, manifests, or documentation.

## 1. Component Identity

| Field | Value |
|-------|-------|
| **Name** | `SigmaOS-bubblewrap` |
| **Kebab** | `bubblewrap` |
| **Description** | Application sandboxing engine — namespace/seccomp/bind-mount sandbox planner and launcher |
| **Version** | 0.1.0 |
| **Kind** | component |
| **Category** | Security |
| **Language** | rust |
| **License** | GPL-3.0-or-later |
| **Tier** | Tier 2 |
| **Provides** | sandbox-engine, sandbox-planner, app-isolation |
| **Depends on** | SigmaOS-kernel |

## 2. Current Status

- **Working State:** Implemented — bwrap-style arg parser → `SandboxSpec`,
  `Plan`/`plan_text`/`plan_json` renderers, `unshare_argv` exec lowering
  (userns + mount ns + bind/tmpfs/proc/dev script + `env` exec wrapper).
- **Maturity:** Beta
- **Test Evidence:** 27 AAA unit tests in `src/sandbox.rs` (parser, plan,
  JSON, unshare-argv, unsupported-option gating) + 1 integration test;
  fmt/clippy clean; real `unshare --user --map-root-user --pid --fork`
  exec smoke-tested on a userns-enabled host.
- **Next Milestone:** seccomp-bpf filter loading (`--seccomp` fd →
  `prctl`/`seccomp` syscall needs unsafe or a helper), uid/gid map
  writing for `--uid`/`--gid`, capability add/drop/ambient via
  `capset`, `--info-fd`/`--json-status-fd`/`--sync-fd` status channels,
  `--file`/`--bind-data` fd-to-file mounts.
- **CI Workflows:** see `.github/workflows/component-ci.yml`
- **Git State:** `main`, pushed to origin.

## 3. Rules & Guidelines

### 3.1 Non-Negotiable Directives (all SigmaOS repos)

- **SigmaOS Identity Only:** No upstream distro names, trademarks, or project references in shipped code, CLI output, comments, or UI strings. Internal skills and gap matrices may name competitors for benchmarking only.
- **No Demo, No Stub:** Every scaffold, `todo!()`, `unimplemented!()`, or dummy output must be real, tested, production-ready code before the work is considered done.
- **No Unsafe Code:** Rust crates enforce `#![forbid(unsafe_code)]` at the crate root. Exceptions only for kernel/driver/FFI crates with explicit, justified, reviewed `unsafe` blocks.
- **GPL-3.0-or-later:** All SigmaOS components carry `GPL-3.0-or-later`. Never introduce an incompatible license or strip license headers.
- **Zero Hardcoded Secrets:** No API keys, tokens, passwords, or private keys in source, configuration files, or logs.

### 3.2 Component-Specific Rules

- **Parser fidelity:** `parse_args` must stay getopt-faithful — option
  values consume the next argv token verbatim (including `--`),
  `--unshare-all` excludes net, `--share-net` removes a prior
  `--unshare-net`, post-`--` tokens are always command.
- **Honest exec gating:** features the `unshare(1)` path cannot honour
  (seccomp fd, uid/gid maps, caps, fd-status channels, fd mounts,
  chmod/chown) must be parsed into the spec/plan but rejected by
  `unshare_argv` via `exec_unsupported` — never silently dropped.
- **Shell quoting:** all paths/values embedded in the generated
  `/bin/sh -c` script must go through `sq()`; env is applied at `exec`
  time via `env [-i] VAR=val --` so `--clearenv` cannot leak into
  mount helpers.
- **JSON stability:** `plan_json` is hand-rolled (no serde dep); keep
  key order and escaping deterministic for downstream diffing.

### 3.3 Build & Test Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

Gates are offline-safe (`--offline` works; deps are thiserror/log only).
AAA pattern mandatory for new tests.

### 3.4 Competitor Gap Analysis (sandboxing row)

| Capability | bubblewrap-class | SigmaOS-bubblewrap |
|---|---|---|
| Namespace set (user/pid/net/ipc/uts/cgroup) | full | parsed + exec'd via unshare(1) |
| Bind/tmpfs/proc/dev mounts | full | exec'd via generated mount script |
| uid/gid mapping | uid_map writes | parsed, exec-rejected (next) |
| Seccomp-bpf | `--seccomp FD` | parsed, exec-rejected (next) |
| Capability bounding/ambient | cap-add/drop | parsed, exec-rejected (next) |
| Status/info fds | `--info-fd` etc. | parsed, exec-rejected (next) |
| fd→file data mounts | `--file`, `--bind-data` | parsed, exec-rejected (next) |

### 3.5 Security & Documentation Notes

- Default-deny posture: exec refuses specs it cannot fully honour.
- `--dry-run`/`--json` are inspection modes — no side effects.
- Docs live in `README.md` + GitHub Wiki; keep `docs/` minimal.

## 4. Verification Checklist Before Commit

- [ ] `cargo fmt --all -- --check` clean
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` clean
- [ ] `cargo test` green (AAA tests for every new parser/exec path)
- [ ] `COMPONENT.toml` maturity/test_evidence updated
- [ ] `STATUS.md` / `AI-AGENT-STATUS.md` regenerated
- [ ] Commit on `main`, push `origin main`
