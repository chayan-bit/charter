//! A peer's side of the host API: replicate and verify, post, list mounts, read files.

use crate::auth::NOT_MEMBER;
use crate::host::{MAX_WAIT, now};
use crate::{Entry, Message, ReadToken, Replica, Request, RoomError, Submission, parse_z, unframe};
use charter_crypto::{Hash32, SecretKey};
use std::time::Duration;

pub struct Client {
    base: String,
    http: reqwest::Client,
    key: SecretKey,
    pub room: Hash32,
    pub host: Hash32,
}

fn net(e: reqwest::Error) -> RoomError {
    RoomError::Io(format!("room host: {e}"))
}

impl Client {
    /// Asks the host at `base` (e.g. `http://100.64.0.1:7447`) for its room and host ids.
    pub async fn connect(base: &str, key: SecretKey) -> Result<Self, RoomError> {
        let base = base.trim_end_matches('/').to_owned();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(u64::from(MAX_WAIT) + 15))
            .build()
            .map_err(net)?;
        let body = http
            .get(format!("{base}/v1/info"))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(net)?
            .bytes()
            .await
            .map_err(net)?;
        let v: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| RoomError::Decode(format!("room info: {e}")))?;
        let id = |k: &str| {
            v[k].as_str()
                .and_then(parse_z)
                .ok_or_else(|| RoomError::Decode(format!("room info has no {k}")))
        };
        let (room, host) = (id("room")?, id("host")?);
        Ok(Client {
            base,
            http,
            key,
            room,
            host,
        })
    }

    pub fn me(&self) -> Hash32 {
        self.key.public_key().nid()
    }

    pub fn key(&self) -> &SecretKey {
        &self.key
    }

    async fn call(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>, RoomError> {
        let r = self
            .http
            .post(format!("{}{path}", self.base))
            .body(body)
            .send()
            .await
            .map_err(net)?;
        let status = r.status();
        let bytes = r.bytes().await.map_err(net)?;
        if !status.is_success() {
            let why = String::from_utf8_lossy(&bytes);
            return Err(RoomError::Rejected(format!("host said {status}: {why}")));
        }
        Ok(bytes.to_vec())
    }

    fn token(&self, from: u64, wait: u32) -> Result<Vec<u8>, RoomError> {
        Ok(ReadToken::new(self.room, from, wait, now(), &self.key)?.encode())
    }

    /// Encoded entries from `from` on, waiting up to `wait` seconds if there are none yet.
    pub async fn entries(&self, from: u64, wait: u32) -> Result<Vec<Vec<u8>>, RoomError> {
        unframe(&self.call("/v1/entries", self.token(from, wait)?).await?)
    }

    /// Pulls and verifies everything new into `r`; returns how many entries arrived. The
    /// first page may long-poll for `wait` seconds; later pages never wait.
    pub async fn sync(&self, r: &mut Replica, wait: u32) -> Result<usize, RoomError> {
        let mut got = 0;
        let mut wait = wait;
        loop {
            let page = self.entries(r.len(), wait).await?;
            if page.is_empty() {
                break;
            }
            got += r.extend(&page)?;
            wait = 0;
        }
        if let Some(s) = r.state()
            && (s.room != self.room || s.host != self.host)
        {
            return Err(RoomError::Rejected("host served another room".into()));
        }
        Ok(got)
    }

    /// Signs and submits a message that has seen everything in `r`, then syncs it in. A
    /// non-member cannot read the room, so its message is sent with `seen` 0 and is logged
    /// as Unknown-tier data.
    pub async fn post(&self, r: &mut Replica, kind: &str, body: &[u8]) -> Result<Entry, RoomError> {
        let member = match self.sync(r, 0).await {
            Ok(_) => true,
            Err(RoomError::Rejected(why)) if why.contains(NOT_MEMBER) => false,
            Err(e) => return Err(e),
        };
        let s = Message {
            room: self.room,
            author: self.me(),
            kind: kind.into(),
            body: body.to_vec(),
            seen: r.len().saturating_sub(1),
        }
        .sign(&self.key)?;
        let e = Entry::decode(&self.call("/v1/submit", s.encode()).await?)?;
        if member {
            self.sync(r, 0).await?;
        }
        Ok(e)
    }

    /// Submits an already signed message, e.g. one a test or another tool built.
    pub async fn submit(&self, s: &Submission) -> Result<Entry, RoomError> {
        Entry::decode(&self.call("/v1/submit", s.encode()).await?)
    }

    pub async fn mounts(&self) -> Result<Vec<String>, RoomError> {
        let body = self.call("/v1/mounts", self.token(0, 0)?).await?;
        serde_json::from_slice(&body).map_err(|e| RoomError::Decode(format!("mounts: {e}")))
    }

    pub async fn read(&self, req: &Request) -> Result<Vec<u8>, RoomError> {
        self.call("/v1/read", req.encode()).await
    }
}
