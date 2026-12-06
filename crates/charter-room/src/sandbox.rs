//! Commands for tainted sessions run inside an OS sandbox: no network, no home directory
//! (so no `~/.ssh`, no `CHARTER_HOME`, no agent logins), and a clean environment.
//! Linux uses `bwrap`, macOS `sandbox-exec`. Where neither works the sandbox refuses to start
//! anything: a tainted command never runs unsandboxed.

use crate::RoomError;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Environment a sandboxed command keeps; everything else is cleared.
const KEEP_ENV: &[&str] = &["PATH", "LANG", "TERM"];

pub struct Sandbox {
    workdir: PathBuf,
}

fn unavailable(why: impl std::fmt::Display) -> RoomError {
    RoomError::Rejected(format!(
        "no working OS sandbox ({why}); refusing to run a tainted command"
    ))
}

impl Sandbox {
    /// A sandbox whose only writable (and, outside system dirs, only readable) path is `workdir`.
    /// Checks the platform sandbox actually works before returning.
    pub fn new(workdir: &Path) -> Result<Self, RoomError> {
        let workdir = workdir.canonicalize().map_err(unavailable)?;
        let s = Sandbox { workdir };
        let ok = s
            .raw("true", &[])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(unavailable)?;
        match ok.success() {
            true => Ok(s),
            false => Err(unavailable("probe exited non-zero")),
        }
    }

    /// `program args...` inside the sandbox, run from `workdir` with `HOME=workdir`.
    pub fn command(&self, program: &str, args: &[&str]) -> Command {
        self.raw(program, args)
    }

    #[cfg(target_os = "linux")]
    fn raw(&self, program: &str, args: &[&str]) -> Command {
        let mut c = Command::new("bwrap");
        // New user, pid, ipc, uts, cgroup and network namespaces: the network one has only `lo`.
        c.args(["--unshare-all", "--die-with-parent", "--new-session"]);
        for sys in [
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/etc",
            "/nix",
            "/run/current-system",
        ] {
            c.args(["--ro-bind-try", sys, sys]);
        }
        c.args(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);
        c.arg("--bind").arg(&self.workdir).arg(&self.workdir);
        c.arg("--chdir").arg(&self.workdir);
        c.arg("--").arg(program).args(args);
        self.env(c)
    }

    #[cfg(target_os = "macos")]
    fn raw(&self, program: &str, args: &[&str]) -> Command {
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(self.profile()).arg(program).args(args);
        c.current_dir(&self.workdir);
        self.env(c)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn raw(&self, _program: &str, _args: &[&str]) -> Command {
        // No supported sandbox: a command that always fails, so `new` refuses.
        self.env(Command::new("charter-room-no-sandbox-on-this-os"))
    }

    /// SBPL: deny the network and every user's home, then allow back only the workdir.
    /// Later rules take precedence, so the workdir allow must come last.
    #[cfg(target_os = "macos")]
    fn profile(&self) -> String {
        let w = self
            .workdir
            .display()
            .to_string()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        format!(
            "(version 1)(allow default)(deny network*)\
             (deny file-read* file-write* (subpath \"/Users\") (subpath \"/private/var/root\"))\
             (allow file-read* file-write* (subpath \"{w}\"))"
        )
    }

    fn env(&self, mut c: Command) -> Command {
        c.env_clear();
        for k in KEEP_ENV {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.env("HOME", &self.workdir);
        c
    }
}
