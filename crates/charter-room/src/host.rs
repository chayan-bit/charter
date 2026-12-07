//! The host daemon's HTTP API, for peers on a tailnet or LAN. There are no accounts or
//! sessions: every write is a signed `Submission`, every read a signed `ReadToken` from a
//! member, and every file read a signed `Request` carrying the owner's lease.

use crate::{Exports, HostLog, ReadToken, Request, RoomError, Submission, frame, z};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, watch};

/// Most entries one read returns; a peer asks again from where it got to.
pub const PAGE: usize = 1000;
/// Longest long-poll a reader may ask for, in seconds.
pub const MAX_WAIT: u32 = 30;

pub struct Host {
    log: Mutex<HostLog>,
    exports: Option<Exports>,
    mounts: Vec<String>,
    len: watch::Sender<u64>,
}

impl Host {
    pub fn new(log: HostLog, exports: Option<Exports>, mounts: Vec<String>) -> Arc<Self> {
        let (len, _) = watch::channel(log.state().len);
        Arc::new(Host {
            log: Mutex::new(log),
            exports,
            mounts,
            len,
        })
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Fail(RoomError);

impl From<RoomError> for Fail {
    fn from(e: RoomError) -> Self {
        Fail(e)
    }
}

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        let code = match &self.0 {
            RoomError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
            RoomError::BadSignature(_) => StatusCode::UNAUTHORIZED,
            _ => StatusCode::BAD_REQUEST,
        };
        (code, self.0.to_string()).into_response()
    }
}

pub fn router(host: Arc<Host>) -> Router {
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1/submit", post(submit))
        .route("/v1/entries", post(entries))
        .route("/v1/mounts", post(mounts))
        .route("/v1/read", post(read))
        .with_state(host)
}

/// The room and host ids, which a reader needs to sign a token. Nothing else is public.
async fn info(State(h): State<Arc<Host>>) -> String {
    let log = h.log.lock().await;
    let s = log.state();
    serde_json::json!({ "room": z(&s.room), "host": z(&s.host) }).to_string()
}

async fn submit(State(h): State<Arc<Host>>, body: Bytes) -> Result<Vec<u8>, Fail> {
    let s = Submission::decode(&body)?;
    let mut log = h.log.lock().await;
    let e = log.submit(&s)?;
    h.len.send_replace(log.state().len);
    Ok(e.encode())
}

/// Checks a read token against the current members; returns it for its `from` and `wait`.
async fn authorize(h: &Host, body: &[u8]) -> Result<ReadToken, Fail> {
    let t = ReadToken::decode(body)?;
    t.check(h.log.lock().await.state(), now())?;
    Ok(t)
}

async fn entries(State(h): State<Arc<Host>>, body: Bytes) -> Result<Vec<u8>, Fail> {
    let t = authorize(&h, &body).await?;
    if t.wait > 0 {
        let mut rx = h.len.subscribe();
        let wait = Duration::from_secs(t.wait.min(MAX_WAIT).into());
        // Timing out is the normal empty answer of a long poll.
        let _ = tokio::time::timeout(wait, rx.wait_for(|n| *n > t.from)).await;
    }
    let recs = h.log.lock().await.entries(t.from)?;
    Ok(frame(&recs[..recs.len().min(PAGE)]))
}

async fn mounts(State(h): State<Arc<Host>>, body: Bytes) -> Result<String, Fail> {
    authorize(&h, &body).await?;
    Ok(serde_json::json!(h.mounts).to_string())
}

async fn read(State(h): State<Arc<Host>>, body: Bytes) -> Result<Vec<u8>, Fail> {
    let req = Request::decode(&body)?;
    // Exports::read runs git and file IO, so keep it off the async workers.
    tokio::task::spawn_blocking(move || match &h.exports {
        Some(x) => x.read(&req, now()),
        None => Err(RoomError::Rejected("this host exports nothing".into())),
    })
    .await
    .map_err(|e| RoomError::Io(e.to_string()))?
    .map_err(Fail)
}
