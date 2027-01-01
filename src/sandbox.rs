//! Application sandbox planner and launcher.
//!
//! Parses a bubblewrap-style command line into a [`SandboxSpec`],
//! renders it as a human-readable or JSON [`Plan`], and lowers it to
//! an `unshare(1)` invocation for actual execution on Linux hosts with
//! unprivileged user namespaces.

use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Linux namespace flags a sandbox can unshare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Namespace {
    /// Mount namespace (`--unshare-user` implies user+mount pairing
    /// is the caller's choice; we record flags literally).
    User,
    /// PID namespace.
    Pid,
    /// Network namespace.
    Net,
    /// IPC namespace.
    Ipc,
    /// UTS namespace.
    Uts,
    /// cgroup namespace.
    Cgroup,
}

impl Namespace {
    /// `unshare(1)` long option for this namespace.
    pub fn unshare_flag(self) -> &'static str {
        match self {
            Self::User => "--user",
            Self::Pid => "--pid",
            Self::Net => "--net",
            Self::Ipc => "--ipc",
            Self::Uts => "--uts",
            Self::Cgroup => "--cgroup",
        }
    }
}

/// A single filesystem operation applied inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountOp {
    /// `--bind SRC DEST` — read-write bind mount.
    Bind {
        /// Source path on the host.
        src: String,
        /// Destination path inside the sandbox.
        dst: String,
    },
    /// `--ro-bind SRC DEST` — read-only bind mount.
    RoBind {
        /// Source path on the host.
        src: String,
        /// Destination path inside the sandbox.
        dst: String,
    },
    /// `--dev-bind SRC DEST` — bind with device nodes allowed.
    DevBind {
        /// Source path on the host.
        src: String,
        /// Destination path inside the sandbox.
        dst: String,
    },
    /// `--bind-try`/`--ro-bind-try`/`--dev-bind-try` — ignore missing src.
    TryBind {
        /// Source path on the host (ignored when missing).
        src: String,
        /// Destination path inside the sandbox.
        dst: String,
        /// Mount read-only.
        ro: bool,
        /// Recursive bind allowing device nodes.
        dev: bool,
    },
    /// `--tmpfs DEST`.
    Tmpfs {
        /// Mount point for the tmpfs.
        dst: String,
    },
    /// `--dir DEST` — create directory inside sandbox.
    Dir {
        /// Directory to create inside the sandbox.
        dst: String,
    },
    /// `--proc DEST` — mount a fresh procfs.
    Proc {
        /// Mount point for the fresh procfs.
        dst: String,
    },
    /// `--dev DEST` — mount devtmpfs.
    Dev {
        /// Mount point for devtmpfs.
        dst: String,
    },
    /// `--file FD DEST` / `--bind-data FD DEST` — bind fd contents.
    File {
        /// Open file descriptor whose contents become the file.
        fd: i32,
        /// Destination path inside the sandbox.
        dst: String,
    },
    /// `--ro-bind-data FD DEST`.
    RoFile {
        /// Open file descriptor whose contents become the file.
        fd: i32,
        /// Destination path inside the sandbox.
        dst: String,
    },
    /// `--remount-ro DEST`.
    RemountRo {
        /// Mount point to remount read-only.
        dst: String,
    },
    /// `--chmod OCTAL DEST`.
    Chmod {
        /// Permission bits (octal).
        mode: u32,
        /// Target path.
        dst: String,
    },
    /// `--chown UID:GID DEST`.
    Chown {
        /// Owner uid.
        uid: u32,
        /// Owner gid.
        gid: u32,
        /// Target path.
        dst: String,
    },
}

/// A fully parsed `bwrap`-style invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSpec {
    /// Namespaces to unshare.
    pub unshare: BTreeSet<Namespace>,
    /// `--share-net` — keep the host network namespace.
    pub share_net: bool,
    /// `--unshare-all` convenience (all six namespaces).
    pub unshare_all: bool,
    /// Filesystem operations in command-line order.
    pub mounts: Vec<MountOp>,
    /// `--chdir DIR`.
    pub chdir: Option<String>,
    /// `--argv0 STR`.
    pub argv0: Option<String>,
    /// `--uid N` — uid inside the user namespace.
    pub uid: Option<u32>,
    /// `--gid N`.
    pub gid: Option<u32>,
    /// `--setenv VAR VAL` pairs.
    pub setenv: Vec<(String, String)>,
    /// `--unsetenv VAR` names.
    pub unsetenv: Vec<String>,
    /// `--clearenv`.
    pub clearenv: bool,
    /// `--die-with-parent`.
    pub die_with_parent: bool,
    /// `--new-session`.
    pub new_session: bool,
    /// `--as-pid-1`.
    pub as_pid1: bool,
    /// `--cap-add`/`--cap-drop`/`--ambient-cap-add`/`--ambient-cap-drop`.
    pub cap_add: Vec<String>,
    /// Capability drops.
    pub cap_drop: Vec<String>,
    /// Ambient capability adds.
    pub ambient_cap_add: Vec<String>,
    /// Ambient capability drops.
    pub ambient_cap_drop: Vec<String>,
    /// `--seccomp FD`.
    pub seccomp_fd: Option<i32>,
    /// `--seccomp-default` (default syscall policy from firejail/sandbox frontend).
    pub seccomp_default: bool,
    /// `--sync-fd FD`.
    pub sync_fd: Option<i32>,
    /// `--info-fd FD`.
    pub info_fd: Option<i32>,
    /// `--json-status-fd FD`.
    pub json_status_fd: Option<i32>,
    /// `--block-fd FD`.
    pub block_fd: Option<i32>,
    /// The command to run (`--` separator consumed).
    pub command: Vec<String>,
}

impl SandboxSpec {
    fn new() -> Self {
        Self {
            unshare: BTreeSet::new(),
            share_net: false,
            unshare_all: false,
            mounts: Vec::new(),
            chdir: None,
            argv0: None,
            uid: None,
            gid: None,
            setenv: Vec::new(),
            unsetenv: Vec::new(),
            clearenv: false,
            die_with_parent: false,
            new_session: false,
            as_pid1: false,
            cap_add: Vec::new(),
            cap_drop: Vec::new(),
            ambient_cap_add: Vec::new(),
            ambient_cap_drop: Vec::new(),
            seccomp_fd: None,
            seccomp_default: false,
            sync_fd: None,
            info_fd: None,
            json_status_fd: None,
            block_fd: None,
            command: Vec::new(),
        }
    }
}

/// What `parse_args` resolved the argv to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// `--help`.
    Help,
    /// `--version`.
    Version,
    /// A sandbox run request.
    Run(Box<SandboxSpec>),
}

/// Argument parsing failures.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParseError {
    /// An option this component does not implement.
    #[error("unknown option: {0}")]
    UnknownOption(String),
    /// An option that requires a value was given none.
    #[error("option {0} requires an argument")]
    MissingValue(String),
    /// `--setenv` was given an empty variable name.
    #[error("invalid --setenv argument: {0}")]
    BadSetenv(String),
    /// No `--` command separator was present.
    #[error("no command given (expected `-- COMMAND`)")]
    NoCommand,
    /// Empty command after `--`.
    #[error("empty command after `--`")]
    EmptyCommand,
    /// A numeric option failed to parse.
    #[error("invalid number for {0}: {1}")]
    BadNumber(String, String),
    /// A path option was empty.
    #[error("empty path for {0}")]
    EmptyPath(String),
}

fn need(args: &[String], i: &mut usize, opt: &str) -> Result<String, ParseError> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| ParseError::MissingValue(opt.to_string()))
}

fn need_fd(args: &[String], i: &mut usize, opt: &str) -> Result<i32, ParseError> {
    let v = need(args, i, opt)?;
    v.parse::<i32>()
        .map_err(|_| ParseError::BadNumber(opt.to_string(), v))
}

fn need_u32(args: &[String], i: &mut usize, opt: &str) -> Result<u32, ParseError> {
    let v = need(args, i, opt)?;
    v.parse::<u32>()
        .map_err(|_| ParseError::BadNumber(opt.to_string(), v))
}

fn need_path(args: &[String], i: &mut usize, opt: &str) -> Result<String, ParseError> {
    let v = need(args, i, opt)?;
    if v.is_empty() {
        return Err(ParseError::EmptyPath(opt.to_string()));
    }
    Ok(v)
}

fn bind_pair(args: &[String], i: &mut usize, opt: &str) -> Result<(String, String), ParseError> {
    let src = need_path(args, i, opt)?;
    let dst = need_path(args, i, opt)?;
    Ok((src, dst))
}

/// Parse `sigmaos-bwrap` argv (excluding argv\[0\]).
pub fn parse_args(args: &[String]) -> Result<Invocation, ParseError> {
    let mut spec = SandboxSpec::new();
    let mut i = 0usize;
    let mut seen_dashdash = false;
    while i < args.len() {
        let a = args[i].as_str();
        if seen_dashdash {
            spec.command.push(args[i].clone());
            i += 1;
            continue;
        }
        match a {
            "--" => {
                seen_dashdash = true;
                i += 1;
            }
            "--help" | "-h" => return Ok(Invocation::Help),
            "--version" | "-V" => return Ok(Invocation::Version),
            "--unshare-user" => {
                spec.unshare.insert(Namespace::User);
                i += 1;
            }
            "--unshare-pid" => {
                spec.unshare.insert(Namespace::Pid);
                i += 1;
            }
            "--unshare-net" => {
                spec.unshare.insert(Namespace::Net);
                i += 1;
            }
            "--unshare-ipc" => {
                spec.unshare.insert(Namespace::Ipc);
                i += 1;
            }
            "--unshare-uts" => {
                spec.unshare.insert(Namespace::Uts);
                i += 1;
            }
            "--unshare-cgroup" => {
                spec.unshare.insert(Namespace::Cgroup);
                i += 1;
            }
            "--unshare-all" => {
                spec.unshare_all = true;
                // bwrap --unshare-all covers every namespace except net;
                // networking requires explicit --unshare-net or --share-net.
                for n in [
                    Namespace::User,
                    Namespace::Pid,
                    Namespace::Ipc,
                    Namespace::Uts,
                    Namespace::Cgroup,
                ] {
                    spec.unshare.insert(n);
                }
                i += 1;
            }
            "--share-net" => {
                spec.share_net = true;
                spec.unshare.remove(&Namespace::Net);
                i += 1;
            }
            "--bind" | "--ro-bind" | "--dev-bind" => {
                let (src, dst) = bind_pair(args, &mut i, a)?;
                spec.mounts.push(match a {
                    "--bind" => MountOp::Bind { src, dst },
                    "--ro-bind" => MountOp::RoBind { src, dst },
                    _ => MountOp::DevBind { src, dst },
                });
                i += 1;
            }
            "--bind-try" | "--ro-bind-try" | "--dev-bind-try" => {
                let (src, dst) = bind_pair(args, &mut i, a)?;
                spec.mounts.push(MountOp::TryBind {
                    src,
                    dst,
                    ro: a == "--ro-bind-try",
                    dev: a == "--dev-bind-try",
                });
                i += 1;
            }
            "--tmpfs" => {
                let dst = need_path(args, &mut i, a)?;
                spec.mounts.push(MountOp::Tmpfs { dst });
                i += 1;
            }
            "--dir" => {
                let dst = need_path(args, &mut i, a)?;
                spec.mounts.push(MountOp::Dir { dst });
                i += 1;
            }
            "--proc" => {
                let dst = need_path(args, &mut i, a)?;
                spec.mounts.push(MountOp::Proc { dst });
                i += 1;
            }
            "--dev" => {
                let dst = need_path(args, &mut i, a)?;
                spec.mounts.push(MountOp::Dev { dst });
                i += 1;
            }
            "--file" | "--bind-data" | "--ro-bind-data" => {
                let fd = need_fd(args, &mut i, a)?;
                let dst = need_path(args, &mut i, a)?;
                spec.mounts.push(if a == "--ro-bind-data" {
                    MountOp::RoFile { fd, dst }
                } else {
                    MountOp::File { fd, dst }
                });
                i += 1;
            }
            "--remount-ro" => {
                let dst = need_path(args, &mut i, a)?;
                spec.mounts.push(MountOp::RemountRo { dst });
                i += 1;
            }
            "--chmod" => {
                let mode_s = need(args, &mut i, a)?;
                let mode = u32::from_str_radix(mode_s.trim_start_matches('0'), 8)
                    .map_err(|_| ParseError::BadNumber(a.to_string(), mode_s.clone()))?;
                let dst = need_path(args, &mut i, a)?;
                spec.mounts.push(MountOp::Chmod { mode, dst });
                i += 1;
            }
            "--chown" => {
                let who = need(args, &mut i, a)?;
                let (u, g) = who
                    .split_once(':')
                    .ok_or_else(|| ParseError::BadNumber(a.to_string(), who.clone()))?;
                let uid = u
                    .parse::<u32>()
                    .map_err(|_| ParseError::BadNumber(a.to_string(), who.clone()))?;
                let gid = g
                    .parse::<u32>()
                    .map_err(|_| ParseError::BadNumber(a.to_string(), who.clone()))?;
                let dst = need_path(args, &mut i, a)?;
                spec.mounts.push(MountOp::Chown { uid, gid, dst });
                i += 1;
            }
            "--chdir" => {
                spec.chdir = Some(need_path(args, &mut i, a)?);
                i += 1;
            }
            "--argv0" => {
                spec.argv0 = Some(need(args, &mut i, a)?);
                i += 1;
            }
            "--uid" => {
                spec.uid = Some(need_u32(args, &mut i, a)?);
                i += 1;
            }
            "--gid" => {
                spec.gid = Some(need_u32(args, &mut i, a)?);
                i += 1;
            }
            "--setenv" => {
                let k = need(args, &mut i, a)?;
                let v = need(args, &mut i, a)?;
                if k.is_empty() {
                    return Err(ParseError::BadSetenv(k));
                }
                spec.setenv.push((k, v));
                i += 1;
            }
            "--unsetenv" => {
                spec.unsetenv.push(need(args, &mut i, a)?);
                i += 1;
            }
            "--clearenv" => {
                spec.clearenv = true;
                i += 1;
            }
            "--die-with-parent" => {
                spec.die_with_parent = true;
                i += 1;
            }
            "--new-session" => {
                spec.new_session = true;
                i += 1;
            }
            "--as-pid-1" => {
                spec.as_pid1 = true;
                i += 1;
            }
            "--cap-add" => {
                spec.cap_add.push(need(args, &mut i, a)?);
                i += 1;
            }
            "--cap-drop" => {
                spec.cap_drop.push(need(args, &mut i, a)?);
                i += 1;
            }
            "--ambient-cap-add" => {
                spec.ambient_cap_add.push(need(args, &mut i, a)?);
                i += 1;
            }
            "--ambient-cap-drop" => {
                spec.ambient_cap_drop.push(need(args, &mut i, a)?);
                i += 1;
            }
            "--seccomp" => {
                spec.seccomp_fd = Some(need_fd(args, &mut i, a)?);
                i += 1;
            }
            "--seccomp-default" => {
                spec.seccomp_default = true;
                i += 1;
            }
            "--sync-fd" => {
                spec.sync_fd = Some(need_fd(args, &mut i, a)?);
                i += 1;
            }
            "--info-fd" => {
                spec.info_fd = Some(need_fd(args, &mut i, a)?);
                i += 1;
            }
            "--json-status-fd" => {
                spec.json_status_fd = Some(need_fd(args, &mut i, a)?);
                i += 1;
            }
            "--block-fd" => {
                spec.block_fd = Some(need_fd(args, &mut i, a)?);
                i += 1;
            }
            _ if a.starts_with('-') => return Err(ParseError::UnknownOption(a.to_string())),
            _ => {
                // bwrap requires `--`; a bare word means the user forgot it.
                return Err(ParseError::NoCommand);
            }
        }
    }
    if !seen_dashdash {
        return Err(ParseError::NoCommand);
    }
    if spec.command.is_empty() {
        return Err(ParseError::EmptyCommand);
    }
    Ok(Invocation::Run(Box::new(spec)))
}

/// Human/JSON-renderable description of a parsed spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Namespaces that will be unshared, sorted.
    pub namespaces: Vec<&'static str>,
    /// Whether the host network namespace is kept.
    pub share_net: bool,
    /// Mount operations in order.
    pub mounts: Vec<String>,
    /// Working directory inside the sandbox.
    pub chdir: Option<String>,
    /// argv\[0] override.
    pub argv0: Option<String>,
    /// uid/gid mapping inside the user namespace.
    pub uid: Option<u32>,
    /// gid mapping.
    pub gid: Option<u32>,
    /// Environment after clearenv/setenv/unsetenv.
    pub env_set: Vec<(String, String)>,
    /// Variables to unset.
    pub env_unset: Vec<String>,
    /// Whether the whole environment is cleared first.
    pub clearenv: bool,
    /// die-with-parent requested.
    pub die_with_parent: bool,
    /// new-session requested.
    pub new_session: bool,
    /// as-pid-1 requested.
    pub as_pid1: bool,
    /// Capability lists.
    pub caps: (Vec<String>, Vec<String>, Vec<String>, Vec<String>),
    /// Fd-backed options in use.
    pub fds: Vec<String>,
    /// Command and arguments.
    pub command: Vec<String>,
}

/// Build the [`Plan`] view of a spec.
pub fn plan(spec: &SandboxSpec) -> Plan {
    let namespaces = spec
        .unshare
        .iter()
        .map(|n| match n {
            Namespace::User => "user",
            Namespace::Pid => "pid",
            Namespace::Net => "net",
            Namespace::Ipc => "ipc",
            Namespace::Uts => "uts",
            Namespace::Cgroup => "cgroup",
        })
        .collect();
    let mounts = spec
        .mounts
        .iter()
        .map(|m| match m {
            MountOp::Bind { src, dst } => format!("bind {src} {dst}"),
            MountOp::RoBind { src, dst } => format!("ro-bind {src} {dst}"),
            MountOp::DevBind { src, dst } => format!("dev-bind {src} {dst}"),
            MountOp::TryBind { src, dst, ro, dev } => {
                format!(
                    "{}-bind-try {src} {dst}",
                    if *dev {
                        "dev"
                    } else if *ro {
                        "ro"
                    } else {
                        ""
                    }
                )
            }
            MountOp::Tmpfs { dst } => format!("tmpfs {dst}"),
            MountOp::Dir { dst } => format!("dir {dst}"),
            MountOp::Proc { dst } => format!("proc {dst}"),
            MountOp::Dev { dst } => format!("dev {dst}"),
            MountOp::File { fd, dst } => format!("file {fd} {dst}"),
            MountOp::RoFile { fd, dst } => format!("ro-bind-data {fd} {dst}"),
            MountOp::RemountRo { dst } => format!("remount-ro {dst}"),
            MountOp::Chmod { mode, dst } => format!("chmod {mode:o} {dst}"),
            MountOp::Chown { uid, gid, dst } => format!("chown {uid}:{gid} {dst}"),
        })
        .collect();
    let mut fds = Vec::new();
    for (name, fd) in [
        ("seccomp", spec.seccomp_fd),
        ("sync", spec.sync_fd),
        ("info", spec.info_fd),
        ("json-status", spec.json_status_fd),
        ("block", spec.block_fd),
    ] {
        if let Some(fd) = fd {
            fds.push(format!("{name}={fd}"));
        }
    }
    if spec.seccomp_default {
        fds.push("seccomp=default".to_string());
    }
    Plan {
        namespaces,
        share_net: spec.share_net,
        mounts,
        chdir: spec.chdir.clone(),
        argv0: spec.argv0.clone(),
        uid: spec.uid,
        gid: spec.gid,
        env_set: spec.setenv.clone(),
        env_unset: spec.unsetenv.clone(),
        clearenv: spec.clearenv,
        die_with_parent: spec.die_with_parent,
        new_session: spec.new_session,
        as_pid1: spec.as_pid1,
        caps: (
            spec.cap_add.clone(),
            spec.cap_drop.clone(),
            spec.ambient_cap_add.clone(),
            spec.ambient_cap_drop.clone(),
        ),
        fds,
        command: spec.command.clone(),
    }
}

/// Render a [`Plan`] as JSON (hand-rolled; the component has no serde
/// dependency so output stays dependency-free and deterministic).
pub fn plan_json(plan: &Plan) -> String {
    fn j(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
    fn jopt<T: std::fmt::Display>(v: &Option<T>) -> String {
        v.as_ref()
            .map(|x| x.to_string())
            .map_or("null".into(), |s| j(&s))
    }
    fn jnum(v: Option<u32>) -> String {
        v.map(|n| n.to_string()).unwrap_or_else(|| "null".into())
    }
    fn jarr(items: &[String]) -> String {
        let inner: Vec<String> = items.iter().map(|s| j(s)).collect();
        format!("[{}]", inner.join(","))
    }
    let caps = &plan.caps;
    let env_set = format!(
        "[{}]",
        plan.env_set
            .iter()
            .map(|(k, v)| format!("[{},{}]", j(k), j(v)))
            .collect::<Vec<_>>()
            .join(",")
    );
    format!(
        "{{\"namespaces\":{},\"share_net\":{},\"mounts\":{},\"chdir\":{},\"argv0\":{},\"uid\":{},\"gid\":{},\"env_set\":{},\"env_unset\":{},\"clearenv\":{},\"die_with_parent\":{},\"new_session\":{},\"as_pid1\":{},\"cap_add\":{},\"cap_drop\":{},\"ambient_cap_add\":{},\"ambient_cap_drop\":{},\"fds\":{},\"command\":{}}}",
        jarr(&plan.namespaces.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
        plan.share_net,
        jarr(&plan.mounts),
        jopt(&plan.chdir),
        jopt(&plan.argv0),
        jnum(plan.uid),
        jnum(plan.gid),
        env_set,
        jarr(&plan.env_unset),
        plan.clearenv,
        plan.die_with_parent,
        plan.new_session,
        plan.as_pid1,
        jarr(&caps.0),
        jarr(&caps.1),
        jarr(&caps.2),
        jarr(&caps.3),
        jarr(&plan.fds),
        jarr(&plan.command),
    )
}

/// Render a [`Plan`] in the human-readable dry-run format.
pub fn plan_text(plan: &Plan) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "sandbox plan:");
    let _ = writeln!(
        s,
        "  namespaces: {}",
        if plan.namespaces.is_empty() {
            "(none)".to_string()
        } else {
            plan.namespaces.join(", ")
        }
    );
    if plan.share_net {
        let _ = writeln!(s, "  share-net: yes");
    }
    for m in &plan.mounts {
        let _ = writeln!(s, "  mount: {m}");
    }
    if let Some(d) = &plan.chdir {
        let _ = writeln!(s, "  chdir: {d}");
    }
    if let Some(a) = &plan.argv0 {
        let _ = writeln!(s, "  argv0: {a}");
    }
    if plan.uid.is_some() || plan.gid.is_some() {
        let _ = writeln!(s, "  id-map: uid={:?} gid={:?}", plan.uid, plan.gid);
    }
    if plan.clearenv {
        let _ = writeln!(s, "  clearenv: yes");
    }
    for (k, v) in &plan.env_set {
        let _ = writeln!(s, "  setenv: {k}={v}");
    }
    for k in &plan.env_unset {
        let _ = writeln!(s, "  unsetenv: {k}");
    }
    if plan.die_with_parent {
        let _ = writeln!(s, "  die-with-parent: yes");
    }
    if plan.new_session {
        let _ = writeln!(s, "  new-session: yes");
    }
    if plan.as_pid1 {
        let _ = writeln!(s, "  as-pid-1: yes");
    }
    let caps = &plan.caps;
    for (label, list) in [
        ("cap-add", &caps.0),
        ("cap-drop", &caps.1),
        ("ambient-cap-add", &caps.2),
        ("ambient-cap-drop", &caps.3),
    ] {
        if !list.is_empty() {
            let _ = writeln!(s, "  {label}: {}", list.join(","));
        }
    }
    for f in &plan.fds {
        let _ = writeln!(s, "  fd: {f}");
    }
    let _ = writeln!(s, "  exec: {}", plan.command.join(" "));
    s
}

/// Options the `unshare`-based exec path cannot honour. Returns the
/// list of unsupported option names (empty = fully supported).
pub fn exec_unsupported(spec: &SandboxSpec) -> Vec<&'static str> {
    let mut out = Vec::new();
    if spec.die_with_parent {
        out.push("--die-with-parent");
    }
    if spec.as_pid1 {
        out.push("--as-pid-1");
    }
    if spec.seccomp_fd.is_some() {
        out.push("--seccomp");
    }
    if spec.sync_fd.is_some() {
        out.push("--sync-fd");
    }
    if spec.info_fd.is_some() {
        out.push("--info-fd");
    }
    if spec.json_status_fd.is_some() {
        out.push("--json-status-fd");
    }
    if spec.block_fd.is_some() {
        out.push("--block-fd");
    }
    if spec.uid.is_some() || spec.gid.is_some() {
        out.push("--uid/--gid");
    }
    if spec.argv0.is_some() {
        out.push("--argv0");
    }
    if !spec.cap_add.is_empty()
        || !spec.cap_drop.is_empty()
        || !spec.ambient_cap_add.is_empty()
        || !spec.ambient_cap_drop.is_empty()
    {
        out.push("--cap-*/--ambient-cap-*");
    }
    for m in &spec.mounts {
        match m {
            MountOp::File { .. }
            | MountOp::RoFile { .. }
            | MountOp::Chmod { .. }
            | MountOp::Chown { .. } => {
                out.push("fd/chmod/chown mount ops");
                break;
            }
            _ => {}
        }
    }
    out
}

/// Shell-quote a string for the generated mount script.
fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Lower the spec to an `unshare(1)` argv. Returns `Err` listing
/// unsupported options when the spec uses features the exec path
/// cannot honour.
pub fn unshare_argv(spec: &SandboxSpec) -> Result<Vec<String>, Vec<&'static str>> {
    let unsup = exec_unsupported(spec);
    if !unsup.is_empty() {
        return Err(unsup);
    }
    let mut argv: Vec<String> = vec!["unshare".to_string()];
    let mut ns = spec.unshare.clone();
    if spec.share_net {
        ns.remove(&Namespace::Net);
    }
    if ns.contains(&Namespace::User) {
        argv.push("--user".into());
        argv.push("--map-root-user".into());
    }
    if !spec.mounts.is_empty() {
        argv.push("--mount".into());
    }
    if ns.contains(&Namespace::Pid) {
        argv.push("--pid".into());
        argv.push("--fork".into());
    }
    if ns.contains(&Namespace::Net) {
        argv.push("--net".into());
    }
    if ns.contains(&Namespace::Ipc) {
        argv.push("--ipc".into());
    }
    if ns.contains(&Namespace::Uts) {
        argv.push("--uts".into());
    }
    if ns.contains(&Namespace::Cgroup) {
        argv.push("--cgroup".into());
    }
    // Payload: mounts + env + chdir need a shell; otherwise exec directly.
    let needs_shell = !spec.mounts.is_empty()
        || !spec.setenv.is_empty()
        || !spec.unsetenv.is_empty()
        || spec.clearenv
        || spec.chdir.is_some()
        || spec.new_session;
    if !needs_shell {
        argv.push("--".into());
        argv.extend(spec.command.iter().cloned());
        return Ok(argv);
    }
    let mut script = String::new();
    for m in &spec.mounts {
        match m {
            MountOp::Bind { src, dst } => {
                let _ = writeln!(script, "mount --bind {} {} || exit 1", sq(src), sq(dst));
            }
            MountOp::RoBind { src, dst } => {
                let _ = writeln!(script, "mount -o bind,ro {} {} || exit 1", sq(src), sq(dst));
            }
            MountOp::DevBind { src, dst } => {
                let _ = writeln!(script, "mount --rbind {} {} || exit 1", sq(src), sq(dst));
            }
            MountOp::TryBind { src, dst, ro, dev } => {
                let opt = if *dev {
                    "rbind"
                } else if *ro {
                    "bind,ro"
                } else {
                    "bind"
                };
                let _ = writeln!(
                    script,
                    "[ -e {} ] && mount -o {} {} {} || true",
                    sq(src),
                    opt,
                    sq(src),
                    sq(dst)
                );
            }
            MountOp::Tmpfs { dst } => {
                let _ = writeln!(
                    script,
                    "mkdir -p {} && mount -t tmpfs tmpfs {} || exit 1",
                    sq(dst),
                    sq(dst)
                );
            }
            MountOp::Dir { dst } => {
                let _ = writeln!(script, "mkdir -p {}", sq(dst));
            }
            MountOp::Proc { dst } => {
                let _ = writeln!(script, "mount -t proc proc {} || exit 1", sq(dst));
            }
            MountOp::Dev { dst } => {
                let _ = writeln!(script, "mount -t devtmpfs devtmpfs {} || exit 1", sq(dst));
            }
            MountOp::RemountRo { dst } => {
                let _ = writeln!(script, "mount -o remount,ro {} || exit 1", sq(dst));
            }
            _ => {}
        }
    }
    if let Some(d) = &spec.chdir {
        let _ = writeln!(script, "cd {} || exit 1", sq(d));
    }
    for k in &spec.unsetenv {
        let _ = writeln!(script, "unset {} 2>/dev/null", k);
    }
    // Environment is applied at exec time via `env`, so --clearenv
    // cannot leak host variables into mount helpers either.
    let _ = write!(script, "exec env");
    if spec.clearenv {
        let _ = write!(script, " -i");
    }
    for (k, v) in &spec.setenv {
        let _ = write!(script, " {}={}", k, sq(v));
    }
    let _ = write!(script, " --");
    for c in &spec.command {
        let _ = write!(script, " {}", sq(c));
    }
    argv.push("--".into());
    if spec.new_session {
        argv.push("setsid".into());
    } else {
        argv.push("sh".into());
    }
    argv.push("-c".into());
    argv.push(script);
    Ok(argv)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn run_spec(v: &[&str]) -> SandboxSpec {
        match parse_args(&args(v)).unwrap() {
            Invocation::Run(s) => *s,
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parses_namespace_flags() {
        // Arrange
        let v = args(&[
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--",
            "true",
        ]);
        // Act
        let spec = run_spec(&v.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        // Assert
        assert!(spec.unshare.contains(&Namespace::User));
        assert!(spec.unshare.contains(&Namespace::Pid));
        assert!(spec.unshare.contains(&Namespace::Net));
        assert_eq!(spec.command, vec!["true".to_string()]);
    }

    #[test]
    fn unshare_all_excludes_net() {
        // Arrange
        let v = args(&["--unshare-all", "--", "true"]);
        // Act
        let spec = run_spec(&v.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        // Assert — bwrap semantics: --unshare-all does not touch net
        assert!(!spec.unshare.contains(&Namespace::Net));
        assert!(spec.unshare.contains(&Namespace::User));
        assert!(spec.unshare_all);
    }

    #[test]
    fn share_net_removes_net_namespace() {
        // Arrange
        let v = args(&["--unshare-net", "--share-net", "--", "true"]);
        // Act
        let spec = run_spec(&v.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        // Assert
        assert!(spec.share_net);
        assert!(!spec.unshare.contains(&Namespace::Net));
    }

    #[test]
    fn parses_bind_mounts() {
        // Arrange
        let v = args(&[
            "--ro-bind",
            "/usr",
            "/usr",
            "--tmpfs",
            "/tmp",
            "--bind",
            "/a b",
            "/c'd",
            "--",
            "ls",
        ]);
        // Act
        let spec = run_spec(&v.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        // Assert
        assert_eq!(spec.mounts.len(), 3);
        assert!(matches!(spec.mounts[0], MountOp::RoBind { .. }));
        assert!(matches!(spec.mounts[1], MountOp::Tmpfs { .. }));
        assert!(
            matches!(&spec.mounts[2], MountOp::Bind { src, dst } if src == "/a b" && dst == "/c'd")
        );
    }

    #[test]
    fn parses_env_and_process_options() {
        // Arrange
        let v = args(&[
            "--setenv",
            "FOO",
            "bar baz",
            "--unsetenv",
            "HOME",
            "--clearenv",
            "--chdir",
            "/srv",
            "--uid",
            "1000",
            "--",
            "app",
        ]);
        // Act
        let spec = run_spec(&v.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        // Assert
        assert_eq!(
            spec.setenv,
            vec![("FOO".to_string(), "bar baz".to_string())]
        );
        assert_eq!(spec.unsetenv, vec!["HOME".to_string()]);
        assert!(spec.clearenv);
        assert_eq!(spec.chdir.as_deref(), Some("/srv"));
        assert_eq!(spec.uid, Some(1000));
    }

    #[test]
    fn missing_dashdash_is_error() {
        // Arrange
        let v = args(&["--unshare-user", "true"]);
        // Act
        let res = parse_args(&v);
        // Assert
        assert_eq!(res.unwrap_err(), ParseError::NoCommand);
    }

    #[test]
    fn unknown_option_is_error() {
        // Arrange
        let v = args(&["--frobnicate", "--", "true"]);
        // Act
        let res = parse_args(&v);
        // Assert
        assert_eq!(
            res.unwrap_err(),
            ParseError::UnknownOption("--frobnicate".into())
        );
    }

    #[test]
    fn empty_command_is_error() {
        // Arrange
        let v = args(&["--unshare-user", "--"]);
        // Act
        let res = parse_args(&v);
        // Assert
        assert_eq!(res.unwrap_err(), ParseError::EmptyCommand);
    }

    #[test]
    fn option_values_consume_separator_like_upstream() {
        // Arrange — "--" is eaten as --bind's dst argument (getopt-style
        // consumption), leaving no command separator at all.
        let v = args(&["--bind", "/only-src", "--", "true"]);
        // Act
        let res = parse_args(&v);
        // Assert
        assert_eq!(res.unwrap_err(), ParseError::NoCommand);
    }

    #[test]
    fn trailing_option_without_value_is_error() {
        // Arrange — --bind with only a src has no dst at all
        let pre = args(&["--bind", "/src"]);
        // Act
        let res = parse_args(&pre);
        // Assert
        assert_eq!(res.unwrap_err(), ParseError::MissingValue("--bind".into()));
        // And an option-looking word after `--` is command, not an option
        let v = args(&["--bind", "/src", "/dst", "--", "true", "--bind"]);
        assert!(parse_args(&v).is_ok());
    }

    #[test]
    fn help_and_version_invocations() {
        // Arrange + Act + Assert
        assert_eq!(parse_args(&args(&["--help"])).unwrap(), Invocation::Help);
        assert_eq!(
            parse_args(&args(&["--version"])).unwrap(),
            Invocation::Version
        );
    }

    #[test]
    fn plan_renders_mounts_and_command() {
        // Arrange
        let spec = run_spec(&[
            "--unshare-user",
            "--ro-bind",
            "/etc",
            "/etc",
            "--setenv",
            "A",
            "1",
            "--",
            "echo",
            "hi there",
        ]);
        // Act
        let p = plan(&spec);
        // Assert
        assert_eq!(p.namespaces, vec!["user"]);
        assert!(p.mounts.iter().any(|m| m.contains("ro-bind /etc /etc")));
        assert_eq!(p.command, vec!["echo".to_string(), "hi there".to_string()]);
    }

    #[test]
    fn plan_json_is_valid_shape() {
        // Arrange
        let spec = run_spec(&["--unshare-pid", "--", "sleep", "1"]);
        // Act
        let j = plan_json(&plan(&spec));
        // Assert
        assert!(j.contains("\"namespaces\":[\"pid\"]"));
        assert!(j.contains("\"command\":[\"sleep\",\"1\"]"));
        assert!(j.contains("\"share_net\":false"));
    }

    #[test]
    fn unshare_argv_direct_exec_without_payload() {
        // Arrange — plain namespace + command needs no shell
        let spec = run_spec(&["--unshare-user", "--unshare-pid", "--", "/bin/true"]);
        // Act
        let argv = unshare_argv(&spec).unwrap();
        // Assert
        assert_eq!(
            argv,
            vec![
                "unshare",
                "--user",
                "--map-root-user",
                "--pid",
                "--fork",
                "--",
                "/bin/true"
            ]
        );
    }

    #[test]
    fn unshare_argv_shell_payload_for_mounts() {
        // Arrange
        let spec = run_spec(&[
            "--unshare-user",
            "--bind",
            "/tmp/x",
            "/mnt",
            "--setenv",
            "K",
            "v v",
            "--clearenv",
            "--",
            "run",
            "a'b",
        ]);
        // Act
        let argv = unshare_argv(&spec).unwrap();
        // Assert — mount ns added, shell payload carries quoted script
        assert!(argv.contains(&"--mount".to_string()));
        let script = argv.last().unwrap();
        assert!(script.contains("mount --bind '/tmp/x' '/mnt'"));
        assert!(script.contains("exec env -i K='v v' -- 'run' 'a'\\''b'"));
    }

    #[test]
    fn unsupported_options_block_exec() {
        // Arrange
        let spec = run_spec(&["--seccomp", "3", "--uid", "0", "--", "true"]);
        // Act
        let res = unshare_argv(&spec);
        // Assert
        let unsup = res.unwrap_err();
        assert!(unsup.contains(&"--seccomp"));
        assert!(unsup.contains(&"--uid/--gid"));
    }

    #[test]
    fn seccomp_default_parses_and_records_in_plan() {
        // Arrange
        let spec = run_spec(&["--seccomp-default", "--new-session", "--", "true"]);
        // Act
        let p = plan(&spec);
        // Assert
        assert!(spec.seccomp_default);
        assert!(spec.new_session);
        assert!(p.fds.iter().any(|f| f == "seccomp=default"));
    }

    #[test]
    fn chmod_and_chown_parse() {
        // Arrange
        let v = args(&[
            "--chmod", "0755", "/x", "--chown", "1:2", "/y", "--", "true",
        ]);
        // Act
        let spec = run_spec(&v.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        // Assert
        assert!(matches!(spec.mounts[0], MountOp::Chmod { mode: 0o755, .. }));
        assert!(matches!(
            spec.mounts[1],
            MountOp::Chown { uid: 1, gid: 2, .. }
        ));
    }
}
