# SigmaOS-bubblewrap

Application sandboxing engine — namespace/seccomp/bind-mount sandbox planner and launcher (bubblewrap-inspired)

**Status:** Beta · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `sandbox-engine`, `sandbox-planner`, `app-isolation`
- **Depends on:** `SigmaOS-kernel`
- **Test evidence:** `27 AAA unit tests; parser/plan/JSON/unshare-argv covered; real userns+pidns exec smoke-tested`
- **Next milestone:** seccomp-bpf filter loading, uid/gid map writing, capset/ambient caps, --info-fd status reporting

## Modules

- `sandbox`

## Overview

Application sandboxing engine for SigmaOS — a bubblewrap-style
namespace/bind-mount sandbox planner and launcher.

## What it does

`sigmaos-bwrap` parses a bwrap-compatible command line into a
`SandboxSpec`, renders it as a plan (`--dry-run`) or JSON (`--json`),
and lowers it to an `unshare(1)` invocation that performs the actual
user/pid/net/ipc/uts/cgroup namespace setup, bind/tmpfs/proc/dev
mounts, chdir, and environment control before `exec`ing the target
command.

```sh
# Inspect the plan without executing
sigmaos-bwrap --dry-run --unshare-all --ro-bind /usr /usr --tmpfs /tmp \
    --setenv FOO bar -- /bin/true

# Machine-readable plan
sigmaos-bwrap --json --unshare-pid -- /bin/echo hi

# Actually sandbox and run
sigmaos-bwrap --unshare-user --unshare-pid --ro-bind / / --proc /proc \
    --chdir / -- /bin/sh
```

## Supported surface

- **Namespaces:** `--unshare-user|pid|net|ipc|uts|cgroup`,
  `--unshare-all` (excludes net, matching upstream semantics),
  `--share-net`.
- **Mounts:** `--bind`, `--ro-bind`, `--dev-bind`, the `-try`
  variants, `--tmpfs`, `--dir`, `--proc`, `--dev`, `--remount-ro`,
  plus parsed-but-exec-rejected `--file`/`--bind-data`/`--chmod`/
  `--chown` (reported via `exec_unsupported`).
- **Process/env:** `--chdir`, `--argv0`, `--uid`, `--gid`,
  `--setenv`, `--unsetenv`, `--clearenv`, `--die-with-parent`,
  `--new-session`, `--as-pid-1`, capability lists, and the fd-passing
  options (`--seccomp`, `--sync-fd`, `--info-fd`, `--json-status-fd`,
  `--block-fd`) — all parsed into the spec and JSON plan; fd-backed
  and seccomp execution is a declared next milestone.

## Honest limits

The exec path is `unshare(1)` + a generated `/bin/sh` mount script.
Options needing `uid_map`/`gid_map` writes, seccomp-bpf, capability
sets, or fd-status channels are parsed, shown in plans, and rejected
with a clear message at exec time rather than silently ignored.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

Tests are AAA-style, fully offline, in `src/sandbox.rs` and
`tests/integration_test.rs`.

## See Also

- `AGENTS.md` — agent rules and verification gates
- `COMPONENT.toml` — fleet contract (`provides`/`depends_on`)
- `STATUS.md` / `AI-AGENT-STATUS.md` — generated status snapshots

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-bubblewrap)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
