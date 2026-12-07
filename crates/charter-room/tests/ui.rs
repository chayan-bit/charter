//! The room page over loopback: only its own Host and token get in, a cross-site post is
//! refused, and a post from the page lands in the room for every member.

use charter_crypto::{MasterSeed, SecretKey};
use charter_room::client::Client;
use charter_room::host::{Host, router};
use charter_room::ui::{TOKEN_HEADER, Ui};
use charter_room::{HostLog, Replica, TrustTier};

fn key(n: u8) -> SecretKey {
    MasterSeed::from_bytes([n; 32]).signing_key()
}

async fn listen(app: axum::Router) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let a = l.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(l, app).await });
    a
}

#[tokio::test]
async fn page_needs_its_host_and_token_and_posts_into_the_room() {
    let dir = tempfile::tempdir().expect("tmp");
    let alice = (key(2).public_key().nid(), TrustTier::Maintainer);
    let log = HostLog::create(
        &dir.path().join("room.db"),
        key(1),
        "p2p:demo",
        "task/1",
        &[alice],
    )
    .expect("create");
    let base = format!(
        "http://{}",
        listen(router(Host::new(log, None, vec![]))).await
    );

    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let at = l.local_addr().expect("addr");
    let ui = Ui::new(
        Client::connect(&base, key(2)).await.expect("alice"),
        at.port(),
    )
    .expect("ui");
    let url = ui.url();
    let token = url.split("token=").nth(1).expect("token").to_string();
    tokio::spawn(ui.clone().follow());
    tokio::spawn(async move { axum::serve(l, charter_room::ui::router(ui)).await });

    let http = reqwest::Client::new();
    let page = format!("http://{at}");
    let code = |r: reqwest::Response| r.status().as_u16();
    assert_eq!(code(http.get(&url).send().await.expect("page")), 200);
    assert_eq!(
        code(
            http.get(format!("{page}/?token=nope"))
                .send()
                .await
                .expect("bad token")
        ),
        401
    );
    let rebound = http
        .get(&url)
        .header("host", "evil.test")
        .send()
        .await
        .expect("rebind");
    assert_eq!(code(rebound), 421);
    let post = |origin: &str| {
        http.post(format!("{page}/v1/post"))
            .header(TOKEN_HEADER, &token)
            .header("origin", origin)
            .body("hello from the page")
    };
    assert_eq!(
        code(post("http://evil.test").send().await.expect("cross-site")),
        403
    );
    let no_token = http
        .post(format!("{page}/v1/post"))
        .body("x")
        .send()
        .await
        .expect("post");
    assert_eq!(code(no_token), 401);
    assert_eq!(
        code(post(&format!("http://{at}")).send().await.expect("post")),
        200
    );

    // The post is a signed room entry that another member verifies.
    let mut r = Replica::new();
    Client::connect(&base, key(1))
        .await
        .expect("host")
        .sync(&mut r, 0)
        .await
        .expect("sync");
    let last = r.entries().last().expect("entry");
    assert_eq!(
        (last.msg.author, last.msg.body.as_slice()),
        (key(2).public_key().nid(), &b"hello from the page"[..])
    );

    // And the page lists it.
    let body = http
        .get(format!("{page}/v1/entries/1"))
        .header(TOKEN_HEADER, &token)
        .send()
        .await
        .expect("entries")
        .text()
        .await
        .expect("body");
    let list: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(list["entries"][0]["text"], "hello from the page");
}
