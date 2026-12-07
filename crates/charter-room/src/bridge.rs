//! `chart-room bridge`: hands room @mentions to the stock T3 Code on this machine.
//!
//! It follows the room as a verifying peer. A chat entry from a member (tier Member or
//! higher, never this bridge's own key) that names `@<name>` becomes a T3 turn: the first
//! one starts a thread with `t3 thread start`, later ones go to it with `t3 thread send`.
//! The bridge never holds a T3 token; the `t3` CLI signs in to its local server itself. The
//! thread id goes into the room as an `agent.thread` entry, so a restarted bridge resumes it.

use crate::client::Client;
use crate::view::{AGENT_THREAD, CHAT, mentions};
use crate::{Entry, Replica, RoomError, TrustTier, z};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub struct Bridge {
    pub client: Client,
    /// The agent's handle in the room, without `@`.
    pub name: String,
    /// The T3 project: its id or a path inside it.
    pub project: String,
    /// The `t3` CLI.
    pub t3: PathBuf,
    /// This room's URL, quoted to the agent so it can point its MCP server at it.
    pub url: String,
}

/// The thread id in `t3 thread start --json` output, wherever this T3 version puts it.
fn thread_id(out: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(out.trim()).ok()?;
    [&v["threadId"], &v["id"], &v["thread"]["id"]]
        .into_iter()
        .find_map(|x| x.as_str().map(str::to_owned))
}

impl Bridge {
    /// Follows the room until an error. Mentions logged before it started are not replayed.
    pub async fn run(&self) -> Result<(), RoomError> {
        let mut r = Replica::new();
        self.client.sync(&mut r, 0).await?;
        let mut thread = self.recorded_thread(r.entries());
        eprintln!(
            "chart-room bridge: following room {} as @{} ({}), thread {}",
            z(&self.client.room),
            self.name,
            z(&self.client.me()),
            thread.as_deref().unwrap_or("none yet")
        );
        // Index of the next entry to look at; posting below syncs more entries in behind it.
        let mut next = r.entries().len();
        loop {
            self.client.sync(&mut r, 25).await?;
            while let Some(e) = r.entries().get(next).cloned() {
                next += 1;
                if !self.wakes_agent(&r, &e) {
                    continue;
                }
                let prompt = self.prompt(&r, &e);
                thread = Some(match thread.take() {
                    Some(t) => {
                        self.t3(&["thread", "send", &t, "-", "--json"], &prompt)
                            .await?;
                        t
                    }
                    None => {
                        let title = format!("room {}", &z(&self.client.room)[..9]);
                        let out = self
                            .t3(
                                &[
                                    "thread",
                                    "start",
                                    &self.project,
                                    "-",
                                    "--json",
                                    "--title",
                                    &title,
                                ],
                                &prompt,
                            )
                            .await?;
                        let t = thread_id(&out).ok_or_else(|| {
                            RoomError::Io(format!("t3 thread start printed no thread id: {out}"))
                        })?;
                        self.client.post(&mut r, AGENT_THREAD, t.as_bytes()).await?;
                        t
                    }
                });
                eprintln!(
                    "chart-room bridge: seq {} -> thread {}",
                    e.seq,
                    thread.as_deref().unwrap_or("")
                );
            }
        }
    }

    fn recorded_thread(&self, entries: &[Entry]) -> Option<String> {
        let me = self.client.me();
        entries
            .iter()
            .rev()
            .find(|e| e.msg.kind == AGENT_THREAD && e.msg.author == me)
            .map(|e| String::from_utf8_lossy(&e.msg.body).into_owned())
    }

    fn wakes_agent(&self, r: &Replica, e: &Entry) -> bool {
        let Some(s) = r.state() else { return false };
        e.msg.kind == CHAT
            && e.msg.author != self.client.me()
            && s.tier(&e.msg.author) >= TrustTier::Member
            && mentions(&String::from_utf8_lossy(&e.msg.body), &self.name)
    }

    fn prompt(&self, r: &Replica, e: &Entry) -> String {
        let tier = r
            .state()
            .map(|s| s.tier(&e.msg.author))
            .unwrap_or(TrustTier::Unknown);
        format!(
            "You were mentioned in chart-room room {room} (host {url}) at seq {seq} by {who} \
             (tier {tier}):\n\n{text}\n\nUse the chart-room MCP tools: room_read for context \
             and room_post to answer in the room.",
            room = z(&self.client.room),
            url = self.url,
            seq = e.seq,
            who = z(&e.msg.author),
            tier = tier.as_str(),
            text = String::from_utf8_lossy(&e.msg.body),
        )
    }

    /// Runs the `t3` CLI with `stdin` as the message; returns its stdout.
    async fn t3(&self, args: &[&str], stdin: &str) -> Result<String, RoomError> {
        let io = |e: std::io::Error| RoomError::Io(format!("{}: {e}", self.t3.display()));
        let mut child = Command::new(&self.t3)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(io)?;
        if let Some(mut w) = child.stdin.take() {
            w.write_all(stdin.as_bytes()).await.map_err(io)?;
        }
        let out = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
            .await
            .map_err(|_| RoomError::Io("t3 did not answer in 120 s".into()))?
            .map_err(io)?;
        if !out.status.success() {
            return Err(RoomError::Io(format!(
                "t3 {}: {} {}",
                args.join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::thread_id;

    #[test]
    fn finds_the_thread_id() {
        assert_eq!(thread_id(r#"{"threadId":"t1"}"#).as_deref(), Some("t1"));
        assert_eq!(thread_id(r#"{"id":"t2"}"#).as_deref(), Some("t2"));
        assert_eq!(
            thread_id(r#"{"thread":{"id":"t3"}}"#).as_deref(),
            Some("t3")
        );
        assert_eq!(thread_id("not json"), None);
    }
}
