//! Charter mode (`--features charter`): a room is bound to a COB object of an Arkiv repo,
//! the repo's delegates are maintainers and its pinned program's agent grants are agents,
//! and the host attests with an `attest` op on the object. Everything goes through the
//! `chart` CLI, as in `chart-mcp`, so rooms link no chain, wallet or zk code.
//!
//! ```toml
//! [[member]]
//! nid = "z..."   # tier: delegate -> maintainer, active agent grant -> agent, else member
//! ```

use crate::anchor::{AnchorBackend, RoomAttestation, RoomBinding};
use crate::{AnchorError, AuthError, TrustTier, parse_z, z};
use charter_crypto::Hash32;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MembersFile {
    #[serde(default)]
    member: Vec<Row>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    nid: String,
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
}

/// The `chart` CLI and extra environment for it (`CHARTER_HOME`, `CHARTER_BACKEND`).
pub struct Charter {
    pub bin: PathBuf,
    pub env: Vec<(String, String)>,
}

/// `arkiv::z...` with a base58btc rid; it reaches `chart` as an argument value.
fn repo_url(repo_id: &str) -> Result<String, AnchorError> {
    let rid = repo_id
        .strip_prefix("arkiv::")
        .ok_or_else(|| AnchorError::WrongRepo(repo_id.into()))?;
    let b58 = |c: char| c.is_ascii_alphanumeric() && !"0OIl".contains(c);
    match rid.len() > 1 && rid.starts_with('z') && rid.chars().all(b58) {
        true => Ok(repo_id.into()),
        false => Err(AnchorError::WrongRepo(repo_id.into())),
    }
}

fn object_hex(object_id: &str) -> Result<&str, AnchorError> {
    match object_id.len() == 64 && object_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        true => Ok(object_id),
        false => Err(AnchorError::NotFound(format!(
            "{object_id}: want a 64-hex object id"
        ))),
    }
}

impl Charter {
    async fn chart(&self, args: &[String], stdin: Option<&[u8]>) -> Result<String, AnchorError> {
        let fail = |e: std::io::Error| AnchorError::Backend(format!("{}: {e}", self.bin.display()));
        let mut child = Command::new(&self.bin)
            .args(args)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(fail)?;
        if let (Some(mut w), Some(input)) = (child.stdin.take(), stdin) {
            w.write_all(input).await.map_err(fail)?;
        }
        let out = child.wait_with_output().await.map_err(fail)?;
        if !out.status.success() {
            return Err(AnchorError::Backend(format!(
                "chart {}: {}",
                args.first().map(String::as_str).unwrap_or_default(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    async fn ops(&self, repo: &str, object: &str) -> Result<Vec<Value>, AnchorError> {
        let args = [
            "op",
            "list",
            &format!("--repo={repo}"),
            &format!("--object={object}"),
            "--json",
        ];
        let out = self.chart(&args.map(String::from), None).await?;
        serde_json::from_str(&out).map_err(|e| AnchorError::Backend(format!("op list: {e}")))
    }

    /// The repo's delegates, from `chart id show`.
    async fn delegates(&self, repo: &str) -> Result<Vec<Hash32>, AnchorError> {
        let out = self
            .chart(
                &["id".into(), "show".into(), "--".into(), repo.into()],
                None,
            )
            .await?;
        let line = out
            .lines()
            .find_map(|l| l.strip_prefix("delegates:"))
            .ok_or_else(|| AnchorError::Backend("id show printed no delegates".into()))?;
        Ok(line.split(',').filter_map(|d| parse_z(d.trim())).collect())
    }

    /// Agents with a live grant in the pinned program's state (`agents`, as in
    /// agent-bounty.rhai); none if the program keeps no such map.
    async fn agents(&self, repo: &str) -> Result<Vec<Hash32>, AnchorError> {
        let out = self
            .chart(
                &["program".into(), "status".into(), format!("--repo={repo}")],
                None,
            )
            .await?;
        let Some(state) = out.lines().find_map(|l| l.strip_prefix("state: ")) else {
            return Ok(Vec::new());
        };
        let v: Value = serde_json::from_str(state).unwrap_or(Value::Null);
        let live = v["agents"].as_object().into_iter().flatten();
        Ok(live
            .filter(|(_, g)| g.get("revoked").is_none())
            .filter_map(|(k, _)| <[u8; 32]>::try_from(hex_bytes(k)?).ok())
            .collect())
    }

    /// Members for `HostLog::create`, tiers looked up now.
    pub async fn members(
        &self,
        repo_id: &str,
        members_toml: &str,
    ) -> Result<Vec<(Hash32, TrustTier)>, AuthError> {
        let err = |e: AnchorError| AuthError::Members(e.to_string());
        let file: MembersFile =
            toml::from_str(members_toml).map_err(|e| AuthError::Members(e.to_string()))?;
        let repo = repo_url(repo_id).map_err(err)?;
        let (delegates, agents) = (
            self.delegates(&repo).await.map_err(err)?,
            self.agents(&repo).await.map_err(err)?,
        );
        let mut out: Vec<(Hash32, TrustTier)> = Vec::new();
        for r in file.member {
            let nid = parse_z(&r.nid).ok_or_else(|| AuthError::BadId(r.nid.clone()))?;
            // An agent key is never a maintainer, even if it is also a delegate.
            let tier = match (agents.contains(&nid), delegates.contains(&nid)) {
                (true, _) => TrustTier::GrantedAgent,
                (false, true) => TrustTier::Maintainer,
                (false, false) => TrustTier::Member,
            };
            if out.iter().any(|(n, _)| *n == nid) {
                return Err(AuthError::Members(format!("{} listed twice", r.nid)));
            }
            out.push((nid, tier));
        }
        Ok(out)
    }
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    s.len()
        .is_multiple_of(2)
        .then(|| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
                .collect()
        })
        .flatten()
}

#[async_trait::async_trait]
impl AnchorBackend for Charter {
    async fn fetch_binding(
        &self,
        repo_id: &str,
        object_id: &str,
    ) -> Result<RoomBinding, AnchorError> {
        let repo = repo_url(repo_id)?;
        let ops = self.ops(&repo, object_hex(object_id)?).await?;
        let create = ops
            .iter()
            .find(|o| o["action"] == "create")
            .ok_or_else(|| AnchorError::NotFound(format!("object {object_id} in {repo_id}")))?;
        let closed = ops
            .iter()
            .any(|o| matches!(o["action"].as_str(), Some("close" | "merged")));
        Ok(RoomBinding {
            repo_id: repo_id.into(),
            object_id: object_id.into(),
            title: create["payload"]["title"]
                .as_str()
                .unwrap_or_default()
                .into(),
            open: !closed,
            url: format!("{repo}#{object_id}"),
        })
    }

    /// An `attest` op on the object, typed like the object (an op's type must match its
    /// object's create op); programs that do not know the action ignore it.
    async fn publish_attestation(&self, a: RoomAttestation) -> Result<String, AnchorError> {
        a.verify()?;
        let repo = repo_url(&a.repo_id)?;
        let object = object_hex(&a.object_id)?.to_owned();
        let ops = self.ops(&repo, &object).await?;
        let ty = ops
            .iter()
            .find(|o| o["action"] == "create")
            .and_then(|o| o["type"].as_str())
            .ok_or_else(|| AnchorError::NotFound(format!("object {object}")))?
            .to_owned();
        let payload = json!({
            "room": z(&a.room),
            "len": a.len,
            "head": z(&a.head),
            "note": a.note,
            "attestation": a.to_text(),
        });
        let args = [
            "op".into(),
            "post".into(),
            format!("--repo={repo}"),
            format!("--type={ty}"),
            "--action=attest".into(),
            format!("--object={object}"),
            "--payload-file=-".into(),
        ];
        let out = self
            .chart(&args, Some(payload.to_string().as_bytes()))
            .await?;
        Ok(out.lines().last().unwrap_or_default().trim().to_owned())
    }
}
