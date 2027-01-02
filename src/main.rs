#![forbid(unsafe_code)]

//! SigmaOS-bubblewrap — thin CLI entry point.
//!
//! Usage: `sigmaos-bwrap [OPTIONS] -- COMMAND [ARGS...]`
//!
//! `--dry-run` prints the sandbox plan without executing;
//! `--json` prints it as JSON. Otherwise the spec is lowered to an
//! `unshare(1)` invocation which performs the namespace + mount setup.

use sigmaos_bubblewrap_lib::sandbox::{self, Invocation, ParseError};
use sigmaos_bubblewrap_lib::{Component, ComponentLifecycle};

const USAGE: &str = "\
sigmaos-bwrap — SigmaOS application sandbox

Usage: sigmaos-bwrap [OPTIONS] -- COMMAND [ARGS...]

Namespaces:
  --unshare-user --unshare-pid --unshare-net --unshare-ipc
  --unshare-uts --unshare-cgroup --unshare-all --share-net

Mounts:
  --bind SRC DST        --ro-bind SRC DST      --dev-bind SRC DST
  --bind-try/--ro-bind-try/--dev-bind-try SRC DST
  --tmpfs DST           --dir DST              --proc DST
  --dev DST             --file FD DST          --ro-bind-data FD DST
  --remount-ro DST      --chmod OCTAL DST      --chown UID:GID DST

Process/env:
  --chdir DIR  --argv0 STR  --uid N  --gid N
  --setenv VAR VALUE  --unsetenv VAR  --clearenv
  --die-with-parent  --new-session  --as-pid-1
  --cap-add CAP  --cap-drop CAP  --ambient-cap-add CAP  --ambient-cap-drop CAP
  --seccomp FD  --sync-fd FD  --info-fd FD  --json-status-fd FD  --block-fd FD

Modes:
  --dry-run   print the sandbox plan and exit
  --json      print the plan as JSON (implies --dry-run)
  --help      show this text
  --version   show version
";

fn main() {
    let mut component = Component::new();
    if let Err(e) = component.init() {
        eprintln!("SigmaOS-bubblewrap: {e}");
        std::process::exit(1);
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    // Peel off our own mode flags before handing argv to the parser.
    let mut dry_run = false;
    let mut json = false;
    let mut rest = Vec::with_capacity(args.len());
    let mut past_sep = false;
    for a in args {
        if past_sep {
            rest.push(a);
            continue;
        }
        match a.as_str() {
            "--" => {
                past_sep = true;
                rest.push(a);
            }
            "--dry-run" => dry_run = true,
            "--json" => {
                json = true;
                dry_run = true;
            }
            _ => rest.push(a),
        }
    }

    match sandbox::parse_args(&rest) {
        Ok(Invocation::Help) => {
            print!("{USAGE}");
        }
        Ok(Invocation::Version) => {
            println!("sigmaos-bwrap {}", env!("CARGO_PKG_VERSION"));
        }
        Ok(Invocation::Run(spec)) => {
            let p = sandbox::plan(&spec);
            if dry_run {
                if json {
                    println!("{}", sandbox::plan_json(&p));
                } else {
                    print!("{}", sandbox::plan_text(&p));
                }
                return;
            }
            match sandbox::unshare_argv(&spec) {
                Ok(argv) => {
                    let status = std::process::Command::new(&argv[0])
                        .args(&argv[1..])
                        .status();
                    match status {
                        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                        Err(e) => {
                            eprintln!("sigmaos-bwrap: failed to run unshare: {e}");
                            eprintln!("(is unshare(1) installed and user namespaces enabled?)");
                            std::process::exit(127);
                        }
                    }
                }
                Err(unsup) => {
                    eprintln!(
                        "sigmaos-bwrap: cannot exec; unsupported options: {}",
                        unsup.join(", ")
                    );
                    eprintln!("(use --dry-run to inspect the plan)");
                    std::process::exit(2);
                }
            }
        }
        Err(e) => {
            let _ = component.shutdown();
            match e {
                ParseError::NoCommand | ParseError::EmptyCommand => {
                    eprintln!("sigmaos-bwrap: {e}");
                    eprint!("{USAGE}");
                }
                _ => eprintln!("sigmaos-bwrap: {e}"),
            }
            std::process::exit(2);
        }
    }
}
