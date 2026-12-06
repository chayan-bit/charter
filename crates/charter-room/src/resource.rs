//! `peer://<owner>/<mount>/<path>`: files a peer exports, served only under a valid lease.
//!
//! Default deny: only named mounts are visible. Inside a mount a hard deny-list always wins,
//! whatever a lease says: `.env*`, `*.pem`, anything named `.ssh` or under `~/.ssh`, and
//! anything git ignores. The checks run on the path asked for and again on the resolved path,
//! so a symlink can neither leave the mount nor give a denied file an innocent name.

use crate::lease::Request;
use crate::{RoomError, parse_z};
use charter_crypto::{Hash32, SecretKey};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Control-plane cap; larger files go over the out-of-band data plane (Phase 2).
pub const MAX_FILE: u64 = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerUri {
    pub owner: Hash32,
    pub mount: String,
    /// Relative path inside the mount, `/`-separated; empty for the mount itself.
    pub path: String,
}

fn reject(why: impl Into<String>) -> RoomError {
    RoomError::Rejected(why.into())
}

impl PeerUri {
    pub fn parse(uri: &str) -> Result<Self, RoomError> {
        let rest = uri
            .strip_prefix("peer://")
            .ok_or_else(|| reject("not a peer:// URI"))?;
        let mut parts = rest.splitn(3, '/');
        let owner = parts
            .next()
            .and_then(parse_z)
            .ok_or_else(|| reject("bad owner nid"))?;
        let mount = parts.next().unwrap_or_default().to_owned();
        let path = parts
            .next()
            .unwrap_or_default()
            .trim_end_matches('/')
            .to_owned();
        if !plain(&mount) || !(path.is_empty() || path.split('/').all(plain)) {
            return Err(reject("mount missing or path not plain"));
        }
        Ok(PeerUri { owner, mount, path })
    }
}

/// One normal path component: no `.`/`..`, separators, NUL or empty segments.
fn plain(c: &str) -> bool {
    !c.is_empty() && c != "." && c != ".." && !c.contains(['\\', '\0'])
}

fn denied_name(name: &str) -> bool {
    name.starts_with(".env") || name.ends_with(".pem") || name == ".ssh"
}

/// The mounts this machine exports, and its identity as their owner.
pub struct Exports {
    key: SecretKey,
    mounts: BTreeMap<String, PathBuf>,
    ssh_dir: Option<PathBuf>,
}

impl Exports {
    /// `mounts` maps a mount name to a directory; `home` locates `~/.ssh` for the deny-list.
    pub fn new(
        key: SecretKey,
        mounts: &[(&str, &Path)],
        home: Option<&Path>,
    ) -> Result<Self, RoomError> {
        let mut m = BTreeMap::new();
        for (name, dir) in mounts {
            if !plain(name) || name.contains('/') {
                return Err(reject(format!("bad mount name {name:?}")));
            }
            let root = dir
                .canonicalize()
                .map_err(|e| reject(format!("mount {name}: {e}")))?;
            m.insert((*name).to_owned(), root);
        }
        let ssh_dir = home.and_then(|h| h.join(".ssh").canonicalize().ok());
        Ok(Exports {
            key,
            mounts: m,
            ssh_dir,
        })
    }

    /// Serves a `read` request: the file's bytes, or why not. `now` is the owner's clock.
    pub fn read(&self, req: &Request, now: u64) -> Result<Vec<u8>, RoomError> {
        let grantee = req.verify()?;
        let me = self.key.public_key();
        let uri = PeerUri::parse(&req.uri)?;
        if uri.owner != me.nid() || PeerUri::parse(&req.lease.grant.scope)?.owner != me.nid() {
            return Err(reject("not this owner's resource"));
        }
        if req.verb != "read" {
            return Err(reject("only read is served"));
        }
        req.lease.check(&me, &grantee, "read", &req.uri, now)?;
        let path = self.resolve(&uri)?;
        let meta = std::fs::metadata(&path).map_err(|e| reject(format!("stat: {e}")))?;
        if !meta.is_file() {
            return Err(reject("not a regular file"));
        }
        if meta.len() > MAX_FILE {
            return Err(reject(
                "over the 1 MiB control-plane limit; use the data plane",
            ));
        }
        std::fs::read(&path).map_err(|e| reject(format!("read: {e}")))
    }

    /// Maps a URI to a real path inside its mount, applying the deny-list before and after
    /// following symlinks.
    fn resolve(&self, uri: &PeerUri) -> Result<PathBuf, RoomError> {
        let root = self
            .mounts
            .get(&uri.mount)
            .ok_or_else(|| reject("mount not exported"))?;
        if uri.path.split('/').any(denied_name) {
            return Err(reject("denied by the hard deny-list"));
        }
        let real = root
            .join(&uri.path)
            .canonicalize()
            .map_err(|e| reject(format!("resolve: {e}")))?;
        let rel = real
            .strip_prefix(root)
            .map_err(|_| reject("resolves outside the mount"))?;
        let names = rel.components().filter_map(|c| match c {
            Component::Normal(n) => n.to_str(),
            _ => None,
        });
        let under_ssh = self.ssh_dir.as_ref().is_some_and(|s| real.starts_with(s));
        if under_ssh || names.clone().any(denied_name) || git_ignored(root, rel)? {
            return Err(reject("denied by the hard deny-list"));
        }
        Ok(real)
    }
}

/// Asks git itself, so every ignore source (nested `.gitignore`, `info/exclude`, global
/// excludes) counts. `--no-index` also denies tracked files that match an ignore rule.
/// Fails closed on anything but "ignored", "not ignored" or "not a git repository".
fn git_ignored(root: &Path, rel: &Path) -> Result<bool, RoomError> {
    if rel.as_os_str().is_empty() {
        return Ok(false);
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["check-ignore", "-q", "--no-index", "--"])
        .arg(rel)
        .output()
        .map_err(|e| reject(format!("git check-ignore: {e}")))?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ if String::from_utf8_lossy(&out.stderr).contains("not a git repository") => Ok(false),
        _ => Err(reject("git check-ignore failed; denying")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::z;

    #[test]
    fn parses_peer_uris_and_rejects_traversal() {
        let o = z(&[1; 32]);
        let u = PeerUri::parse(&format!("peer://{o}/src/a/b.rs")).expect("ok");
        assert_eq!((u.mount.as_str(), u.path.as_str()), ("src", "a/b.rs"));
        assert_eq!(
            PeerUri::parse(&format!("peer://{o}/src")).expect("ok").path,
            ""
        );
        for bad in ["src/../x", "src/./x", "src//x", "", "src/a\\b"] {
            assert!(
                PeerUri::parse(&format!("peer://{o}/{bad}")).is_err(),
                "{bad}"
            );
        }
        assert!(PeerUri::parse("peer://nobody/src/x").is_err());
        assert!(PeerUri::parse("file:///etc/passwd").is_err());
    }
}
