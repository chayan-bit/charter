//! `chart-room ui`: a local page to read a room and post in it as this machine's key.
//! The guard is the one `chart ui` uses (docs/p6/ui.md section 5): only `127.0.0.1:<port>`
//! and `localhost:<port>` as `Host` (DNS rebinding), and the random token from the printed
//! URL on the page and in `x-room-token` on every API call. A cross-site form cannot set
//! that header, so posting needs no separate CSRF token.

use crate::client::Client;
use crate::view::{CHAT, entry_json};
use crate::{Replica, RoomError, z};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const PAGE: &str = include_str!("../assets/ui/room.html");
const JS: &str = include_str!("../assets/ui/room.js");
const CSS: &str = include_str!("../assets/ui/room.css");
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
pub const TOKEN_HEADER: &str = "x-room-token";
/// Longest chat message the page posts, in bytes.
pub const MAX_TEXT: usize = 8 * 1024;

pub struct Ui {
    client: Client,
    replica: Mutex<Replica>,
    error: Mutex<Option<String>>,
    token: String,
    hosts: [String; 2],
}

impl Ui {
    pub fn new(client: Client, port: u16) -> Result<Arc<Self>, RoomError> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| RoomError::Io(e.to_string()))?;
        Ok(Arc::new(Ui {
            client,
            replica: Mutex::new(Replica::new()),
            error: Mutex::new(None),
            token: bs58::encode(b).into_string(),
            hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
        }))
    }

    /// The one URL `chart-room ui` prints.
    pub fn url(&self) -> String {
        format!("http://{}/?token={}", self.hosts[0], self.token)
    }

    /// Keeps the verified copy in step with the host; run it beside the server.
    // shortcut: polls the host every second; switch to the host's long-poll if many pages
    // stay open on one host.
    pub async fn follow(self: Arc<Self>) {
        loop {
            let res = self.client.sync(&mut *self.replica.lock().await, 0).await;
            *self.error.lock().await = res.err().map(|e| e.to_string());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

pub fn router(ui: Arc<Ui>) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/room.js", get(js))
        .route("/room.css", get(css))
        .route("/v1/info", get(info))
        .route("/v1/entries/{from}", get(entries))
        .route("/v1/post", post(say))
        .with_state(ui)
}

fn reply(code: StatusCode, ctype: &'static str, body: String) -> Response {
    (
        code,
        [
            (header::CONTENT_TYPE, ctype),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

fn deny(code: StatusCode) -> Response {
    reply(code, "text/plain; charset=utf-8", code.to_string())
}

fn json_ok(v: Value) -> Response {
    reply(StatusCode::OK, "application/json", v.to_string())
}

/// Equal-length comparison that does not stop at the first differing byte.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// `Host` must be this server; an `Origin`, if sent, too; then the token, if one is needed.
fn check(ui: &Ui, h: &HeaderMap, token: Option<Option<&str>>) -> Result<(), StatusCode> {
    let get = |n: header::HeaderName| h.get(n).and_then(|v| v.to_str().ok());
    let host = get(header::HOST).unwrap_or_default();
    if !ui.hosts.iter().any(|x| x == host) {
        return Err(StatusCode::MISDIRECTED_REQUEST);
    }
    if let Some(o) = get(header::ORIGIN)
        && !ui.hosts.iter().any(|x| o == format!("http://{x}"))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    match token {
        Some(t) if !t.is_some_and(|t| same(t, &ui.token)) => Err(StatusCode::UNAUTHORIZED),
        _ => Ok(()),
    }
}

fn api(ui: &Ui, h: &HeaderMap) -> Result<(), StatusCode> {
    check(
        ui,
        h,
        Some(h.get(TOKEN_HEADER).and_then(|v| v.to_str().ok())),
    )
}

async fn page(State(ui): State<Arc<Ui>>, h: HeaderMap, RawQuery(q): RawQuery) -> Response {
    let token = q
        .as_deref()
        .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("token=")));
    match check(&ui, &h, Some(token)) {
        Ok(()) => reply(StatusCode::OK, "text/html; charset=utf-8", PAGE.into()),
        Err(c) => deny(c),
    }
}

async fn js(State(ui): State<Arc<Ui>>, h: HeaderMap) -> Response {
    match check(&ui, &h, None) {
        Ok(()) => reply(StatusCode::OK, "text/javascript; charset=utf-8", JS.into()),
        Err(c) => deny(c),
    }
}

async fn css(State(ui): State<Arc<Ui>>, h: HeaderMap) -> Response {
    match check(&ui, &h, None) {
        Ok(()) => reply(StatusCode::OK, "text/css; charset=utf-8", CSS.into()),
        Err(c) => deny(c),
    }
}

async fn info(State(ui): State<Arc<Ui>>, h: HeaderMap) -> Response {
    if let Err(c) = api(&ui, &h) {
        return deny(c);
    }
    let me = ui.client.me();
    let r = ui.replica.lock().await;
    let (repo, object, tier) = match r.state() {
        Some(s) => (s.repo_id.clone(), s.object_id.clone(), s.tier(&me).as_str()),
        None => (String::new(), String::new(), ""),
    };
    json_ok(json!({
        "room": z(&ui.client.room),
        "repo": repo,
        "object": object,
        "me": z(&me),
        "tier": tier,
    }))
}

async fn entries(State(ui): State<Arc<Ui>>, h: HeaderMap, Path(from): Path<usize>) -> Response {
    if let Err(c) = api(&ui, &h) {
        return deny(c);
    }
    let r = ui.replica.lock().await;
    let list: Vec<Value> = match r.state() {
        Some(s) => r
            .entries()
            .iter()
            .skip(from)
            .map(|e| entry_json(e, s))
            .collect(),
        None => Vec::new(),
    };
    json_ok(json!({ "entries": list, "error": *ui.error.lock().await }))
}

async fn say(State(ui): State<Arc<Ui>>, h: HeaderMap, body: Bytes) -> Response {
    if let Err(c) = api(&ui, &h) {
        return deny(c);
    }
    let text = String::from_utf8_lossy(&body);
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_TEXT {
        return deny(StatusCode::BAD_REQUEST);
    }
    let mut r = ui.replica.lock().await;
    match ui.client.post(&mut r, CHAT, text.as_bytes()).await {
        Ok(e) => json_ok(json!({ "seq": e.seq })),
        Err(e) => reply(
            StatusCode::BAD_GATEWAY,
            "text/plain; charset=utf-8",
            e.to_string(),
        ),
    }
}
