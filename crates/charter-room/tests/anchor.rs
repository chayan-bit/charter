//! Slice 1e: the three anchor backends. P2P always; GitHub against a local mock of the REST
//! API; Charter against the real `chart` CLI on its file-persisted fake chain.

use charter_crypto::{MasterSeed, SecretKey};
use charter_room::HostLog;
use charter_room::anchor::{AnchorBackend, LocalAnchor, RoomAttestation};
#[cfg(any(feature = "github", feature = "charter"))]
use charter_room::{TrustTier, z};

fn key(n: u8) -> SecretKey {
    MasterSeed::from_bytes([n; 32]).signing_key()
}

fn room(dir: &std::path::Path, key: SecretKey, repo: &str, object: &str) -> HostLog {
    HostLog::create(&dir.join("room.db"), key, repo, object, &[]).expect("create")
}

#[tokio::test]
async fn attestations_verify_round_trip_and_bind_to_the_room() {
    let dir = tempfile::tempdir().expect("tmp");
    let log = room(dir.path(), key(1), "p2p:demo", "task/1");
    let s = log.state();
    assert!(
        RoomAttestation::new(s, "x", &key(2)).is_err(),
        "only the host attests"
    );
    assert!(RoomAttestation::new(s, &"n".repeat(281), &key(1)).is_err());
    let a = RoomAttestation::new(s, "kickoff done", &key(1)).expect("attest");
    a.matches(s).expect("matches its room");
    let text = format!("some comment\n<!-- {} -->", a.to_text());
    let back = RoomAttestation::from_text(&text).expect("parse");
    assert_eq!(back, a);
    let mut forged = back.clone();
    forged.len += 1;
    assert!(forged.verify().is_err());
    let anchor = LocalAnchor {
        dir: dir.path().join("att"),
    };
    let b = anchor
        .fetch_binding("p2p:demo", "task/1")
        .await
        .expect("binding");
    assert!(b.open && b.title == "task/1");
    assert!(
        anchor
            .fetch_binding("github:o/r", "issues/1")
            .await
            .is_err()
    );
    let path = anchor.publish_attestation(a).await.expect("publish");
    assert!(std::path::Path::new(&path).is_file());
}

#[cfg(feature = "github")]
mod github {
    use super::*;
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use charter_room::github::GitHub;
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    type Reply = (StatusCode, String);

    fn ok(v: Value) -> Reply {
        (StatusCode::OK, v.to_string())
    }

    async fn permission(Path((_o, _r, login)): Path<(String, String, String)>) -> Reply {
        match login.as_str() {
            "alice" => ok(json!({"permission": "admin", "role_name": "admin"})),
            "bob" => ok(json!({"permission": "read", "role_name": "triage"})),
            _ => (StatusCode::NOT_FOUND, "Not Found".into()),
        }
    }

    async fn comment(State(p): State<Arc<Mutex<Vec<String>>>>, body: Bytes) -> Reply {
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        p.lock()
            .expect("lock")
            .push(v["body"].as_str().unwrap_or_default().into());
        ok(json!({"html_url": "https://github.com/o/r/issues/7#issuecomment-1"}))
    }

    async fn mock() -> (String, Arc<Mutex<Vec<String>>>) {
        let posted = Arc::new(Mutex::new(Vec::new()));
        let issue = || async {
            ok(
                json!({"title": "Fix the parser", "state": "open", "html_url": "https://github.com/o/r/issues/7"}),
            )
        };
        let app = Router::new()
            .route("/repos/{o}/{r}/issues/7", get(issue))
            .route(
                "/repos/{o}/{r}/collaborators/{login}/permission",
                get(permission),
            )
            .route("/repos/{o}/{r}/issues/7/comments", post(comment))
            .with_state(posted.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = format!("http://{}", l.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(l, app).await });
        (base, posted)
    }

    #[tokio::test]
    async fn tiers_come_from_collaborator_permissions_and_attestations_go_in_a_comment() {
        let (api, posted) = mock().await;
        let gh = GitHub::new(&api, Some("t".into())).expect("client");
        let row = |n: u8, login: &str, agent: bool| {
            format!(
                "[[member]]\nnid = \"{}\"\ngithub = \"{login}\"\nagent = {agent}\n",
                z(&key(n).public_key().nid())
            )
        };
        let toml = format!("{}{}", row(2, "alice", false), row(3, "bob", false));
        let m = gh.members("github:o/r", &toml).await.expect("members");
        assert_eq!(m[0].1, TrustTier::Maintainer);
        assert_eq!(m[1].1, TrustTier::Member);
        let capped = gh
            .members("github:o/r", &row(2, "alice", true))
            .await
            .expect("agent");
        assert_eq!(
            capped[0].1,
            TrustTier::GrantedAgent,
            "an agent is never a maintainer"
        );
        let err = gh
            .members("github:o/r", &row(4, "carol", false))
            .await
            .expect_err("no access");
        assert!(err.to_string().contains("no access"), "{err}");
        assert!(
            gh.members("github:o/r", &row(4, "../x", false))
                .await
                .is_err()
        );

        let b = gh
            .fetch_binding("github:o/r", "issues/7")
            .await
            .expect("binding");
        assert_eq!((b.title.as_str(), b.open), ("Fix the parser", true));
        assert!(gh.fetch_binding("github:o/r", "issues/8").await.is_err());

        let dir = tempfile::tempdir().expect("tmp");
        let log = room(dir.path(), key(1), "github:o/r", "issues/7");
        let a = RoomAttestation::new(log.state(), "agreed on the fix", &key(1)).expect("attest");
        let url = gh.publish_attestation(a).await.expect("publish");
        assert!(url.ends_with("issuecomment-1"));
        let body = posted.lock().expect("lock")[0].clone();
        let back = RoomAttestation::from_text(&body).expect("comment carries it");
        back.matches(log.state())
            .expect("a reader matches it to the log");
    }
}

#[cfg(feature = "charter")]
mod charter {
    use super::*;
    use charter_room::charter::Charter;
    use std::path::{Path, PathBuf};

    /// `target/<profile>/chart`, beside this test's `deps/` directory.
    fn cli() -> PathBuf {
        let exe = std::env::current_exe().expect("test exe");
        let bin = exe
            .parent()
            .and_then(Path::parent)
            .expect("target dir")
            .join(format!("chart{}", std::env::consts::EXE_SUFFIX));
        assert!(
            bin.is_file(),
            "{} missing: run `cargo build -p charter-cli` first",
            bin.display()
        );
        bin
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delegates_are_maintainers_and_attestations_are_ops() {
        let root = tempfile::tempdir().expect("tmp");
        let home = root.path().join("home");
        std::fs::create_dir_all(&home).expect("home");
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let env = vec![
            ("HOME".into(), s(&home)),
            ("CHARTER_HOME".into(), s(&home.join(".charter"))),
            (
                "CHARTER_BACKEND".into(),
                format!("mem:{}", s(&root.path().join("chain"))),
            ),
        ];
        let c = Charter { bin: cli(), env };
        let run = |args: &[&str]| {
            let out = std::process::Command::new(&c.bin)
                .args(args)
                .envs(c.env.iter().map(|(k, v)| (k, v)))
                .output()
                .expect("chart");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        run(&["keys", "init"]);
        run(&["fund", "--dev", "1000"]);
        let url = run(&["init", "--name", "room"])
            .lines()
            .find_map(|l| l.strip_prefix("url: "))
            .expect("url")
            .to_owned();
        let issue = run(&[
            "op",
            "post",
            "--repo",
            &url,
            "--type",
            "xyz.arkiv.issue",
            "--action",
            "create",
            "--payload-json",
            r#"{"title":"Flaky test"}"#,
        ]);
        let issue = issue.lines().last().expect("id").trim().to_owned();
        let seed: [u8; 32] = std::fs::read(home.join(".charter/keys/seed"))
            .expect("seed")
            .try_into()
            .expect("32 bytes");
        let me = MasterSeed::from_bytes(seed).signing_key();

        let toml = format!(
            "[[member]]\nnid = \"{}\"\n\n[[member]]\nnid = \"{}\"\n",
            z(&me.public_key().nid()),
            z(&key(3).public_key().nid())
        );
        let m = c.members(&url, &toml).await.expect("members");
        assert_eq!(m[0].1, TrustTier::Maintainer, "the delegate");
        assert_eq!(m[1].1, TrustTier::Member);

        let b = c.fetch_binding(&url, &issue).await.expect("binding");
        assert_eq!((b.title.as_str(), b.open), ("Flaky test", true));
        assert!(c.fetch_binding(&url, &"ab".repeat(32)).await.is_err());
        assert!(c.fetch_binding("github:o/r", &issue).await.is_err());

        let dir = tempfile::tempdir().expect("tmp");
        let log = room(dir.path(), me, &url, &issue);
        let a = RoomAttestation::new(log.state(), "triaged in the room", &log_key(&home))
            .expect("attest");
        let id = c.publish_attestation(a).await.expect("publish");
        assert_eq!(id.len(), 64, "{id}");
        let ops = run(&["op", "list", "--repo", &url, "--object", &issue, "--json"]);
        let back = RoomAttestation::from_text(&ops).expect("op carries it");
        back.matches(log.state()).expect("matches the log");
    }

    fn log_key(home: &Path) -> SecretKey {
        let seed: [u8; 32] = std::fs::read(home.join(".charter/keys/seed"))
            .expect("seed")
            .try_into()
            .expect("32 bytes");
        MasterSeed::from_bytes(seed).signing_key()
    }
}
