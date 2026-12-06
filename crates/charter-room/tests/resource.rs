//! Slice 1b exit check: the hard deny-list beats any lease, a lease serves while valid and
//! fails a minute after `not_after`, and a lease works only for its grantee, verb and scope.

use charter_crypto::{MasterSeed, SecretKey};
use charter_room::{Exports, Grant, Lease, Request, z};
use std::path::Path;
use std::process::Command;

const T: u64 = 1_800_000_000;

fn key(n: u8) -> SecretKey {
    MasterSeed::from_bytes([n; 32]).signing_key()
}

fn write(dir: &Path, rel: &str, bytes: &[u8]) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    std::fs::write(p, bytes).expect("write");
}

/// A git work tree exported as mount `repo` by owner 1.
fn mount(dir: &Path) -> std::path::PathBuf {
    let root = dir.join("work");
    write(&root, "README.md", b"hello");
    write(&root, "sub/notes.txt", b"notes");
    write(&root, ".env", b"API_KEY=sk-live");
    write(&root, "conf/.env.local", b"API_KEY=sk-live");
    write(&root, "tls/server.pem", b"-----BEGIN PRIVATE KEY-----");
    write(&root, ".ssh/id_ed25519", b"key");
    write(&root, "secret.txt", b"ignored");
    write(&root, ".gitignore", b"secret.txt\n");
    write(&root, "big.bin", &vec![0u8; 2 * 1024 * 1024]);
    let git = |args: &[&str]| {
        let ok = Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(args)
            .status()
            .expect("git");
        assert!(ok.success());
    };
    git(&["init", "-q"]);
    // Tracked, yet still matched by .gitignore: --no-index denies it anyway.
    git(&["add", "-f", "secret.txt"]);
    root
}

fn uri(path: &str) -> String {
    format!("peer://{}/repo/{path}", z(&key(1).public_key().nid()))
}

fn lease(grantee: &SecretKey, scope: &str, verbs: &[&str]) -> Lease {
    Grant {
        owner: key(1).public_key().nid(),
        grantee: grantee.public_key().nid(),
        scope: scope.into(),
        verbs: verbs.iter().map(|v| (*v).into()).collect(),
        not_after: T,
        room: [4; 32],
        object_id: "task/1".into(),
    }
    .sign(&key(1))
    .expect("sign")
}

fn ask(ex: &Exports, who: &SecretKey, path: &str, l: &Lease, now: u64) -> Result<Vec<u8>, String> {
    let req = Request::new(&uri(path), "read", l.clone(), who).expect("request");
    // Over the wire and back, as a real peer would send it.
    let req = Request::decode(&req.encode()).expect("decode");
    ex.read(&req, now).map_err(|e| e.to_string())
}

fn setup() -> (tempfile::TempDir, Exports, Lease) {
    let dir = tempfile::tempdir().expect("tmp");
    let root = mount(dir.path());
    let home = dir.path().join("home");
    write(&home, ".ssh/id_rsa", b"home key");
    let ex = Exports::new(key(1), &[("repo", &root)], Some(&home)).expect("exports");
    let l = lease(&key(3), &uri(""), &["read"]);
    (dir, ex, l)
}

#[test]
fn deny_list_beats_a_valid_lease() {
    let (_d, ex, l) = setup();
    assert_eq!(
        ask(&ex, &key(3), "README.md", &l, T).expect("served"),
        b"hello"
    );
    assert_eq!(
        ask(&ex, &key(3), "sub/notes.txt", &l, T).expect("served"),
        b"notes"
    );
    for p in [
        ".env",
        "conf/.env.local",
        "tls/server.pem",
        ".ssh/id_ed25519",
        "secret.txt",
    ] {
        let err = ask(&ex, &key(3), p, &l, T).expect_err(p);
        assert!(err.contains("deny-list"), "{p}: {err}");
    }
    assert!(
        ask(&ex, &key(3), "big.bin", &l, T)
            .expect_err("big")
            .contains("data plane")
    );
    assert!(
        ask(&ex, &key(3), "sub", &l, T)
            .expect_err("dir")
            .contains("regular file")
    );
    assert!(ask(&ex, &key(3), "missing.txt", &l, T).is_err());
}

#[cfg(unix)]
#[test]
fn symlinks_cannot_rename_or_escape() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().expect("tmp");
    let root = mount(dir.path());
    let home = dir.path().join("home");
    write(&home, ".ssh/id_rsa", b"home key");
    write(dir.path(), "outside.txt", b"outside");
    symlink(root.join(".env"), root.join("innocent.txt")).expect("link");
    symlink(dir.path().join("outside.txt"), root.join("escape.txt")).expect("link");
    let ex = Exports::new(key(1), &[("repo", &root)], Some(&home)).expect("exports");
    let l = lease(&key(3), &uri(""), &["read"]);
    assert!(
        ask(&ex, &key(3), "innocent.txt", &l, T)
            .expect_err("renamed")
            .contains("deny-list")
    );
    assert!(
        ask(&ex, &key(3), "escape.txt", &l, T)
            .expect_err("escape")
            .contains("outside")
    );
    // A mount that is ~/.ssh itself, or contains it, still never serves it.
    let ex = Exports::new(key(1), &[("repo", &home)], Some(&home)).expect("exports");
    assert!(
        ask(&ex, &key(3), ".ssh/id_rsa", &l, T)
            .expect_err("ssh")
            .contains("deny-list")
    );
}

#[test]
fn lease_serves_while_valid_and_fails_a_minute_after() {
    let (_d, ex, l) = setup();
    assert!(ask(&ex, &key(3), "README.md", &l, T - 3600).is_ok());
    assert!(ask(&ex, &key(3), "README.md", &l, T).is_ok());
    let err = ask(&ex, &key(3), "README.md", &l, T + 60).expect_err("expired");
    assert!(err.contains("expired"), "{err}");
}

#[test]
fn lease_binds_grantee_verb_scope_and_owner() {
    let (_d, ex, l) = setup();
    // Someone else presenting the grantee's lease.
    assert!(
        ask(&ex, &key(9), "README.md", &l, T)
            .expect_err("thief")
            .contains("someone else")
    );
    let narrow = lease(&key(3), &uri("sub"), &["read"]);
    assert!(ask(&ex, &key(3), "sub/notes.txt", &narrow, T).is_ok());
    assert!(
        ask(&ex, &key(3), "README.md", &narrow, T)
            .expect_err("scope")
            .contains("scope")
    );
    let list_only = lease(&key(3), &uri(""), &["list"]);
    assert!(
        ask(&ex, &key(3), "README.md", &list_only, T)
            .expect_err("verb")
            .contains("verb")
    );
    // Extending a lease without the owner's key breaks its signature.
    let mut stretched = l.clone();
    stretched.grant.not_after = T + 86_400;
    assert!(
        ask(&ex, &key(3), "README.md", &stretched, T + 60)
            .expect_err("forged")
            .contains("signature")
    );
    // A lease the grantee signed for itself, naming the owner.
    let mut g = l.grant.clone();
    g.owner = key(1).public_key().nid();
    let self_signed = g.sign(&key(3)).expect("sign");
    assert!(ask(&ex, &key(3), "README.md", &self_signed, T).is_err());
}

#[test]
fn unexported_mounts_and_non_git_dirs() {
    let dir = tempfile::tempdir().expect("tmp");
    write(dir.path(), "plain/a.txt", b"a");
    let ex = Exports::new(key(1), &[("repo", &dir.path().join("plain"))], None).expect("exports");
    let l = lease(
        &key(3),
        &format!("peer://{}", z(&key(1).public_key().nid())),
        &["read"],
    );
    assert!(
        ask(&ex, &key(3), "a.txt", &l, T).is_err(),
        "scope without a mount is refused"
    );
    let l = lease(&key(3), &uri(""), &["read"]);
    assert_eq!(
        ask(&ex, &key(3), "a.txt", &l, T).expect("non-git mount serves"),
        b"a"
    );
    let other = format!("peer://{}/other", z(&key(1).public_key().nid()));
    let l = lease(&key(3), &other, &["read"]);
    let req = Request::new(&format!("{other}/a.txt"), "read", l, &key(3)).expect("req");
    let err = ex.read(&req, T).expect_err("unexported mount").to_string();
    assert!(err.contains("not exported"), "{err}");
}
