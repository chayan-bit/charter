//! GitHub mode (`--features github`): a room is bound to an issue or pull request, tiers
//! come from the repo's collaborator permissions, and the host attests in a comment.
//!
//! Every author still signs with a Charter key. The members file binds each nid to a GitHub
//! login, and GitHub decides the tier at room creation:
//!
//! ```toml
//! [[member]]
//! nid = "z..."
//! github = "alice"   # admin, maintain or write: maintainer; triage or read: member
//! agent = false      # true: at most an agent, never a maintainer
//! ```
// shortcut: the host vouches for each nid-to-login line; verify an SSH signature over the
// nid against https://github.com/<login>.keys once a room admits people the host does not know.

use crate::anchor::{AnchorBackend, RoomAttestation, RoomBinding};
use crate::{AnchorError, AuthError, TrustTier, parse_z};
use charter_crypto::Hash32;
use serde_json::{Value, json};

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
    github: String,
    #[serde(default)]
    agent: bool,
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
}

/// The GitHub REST API, with an optional token (`GITHUB_TOKEN`), which writes need.
pub struct GitHub {
    http: reqwest::Client,
    api: String,
    token: Option<String>,
}

/// GitHub logins, owners and repo names: letters, digits, `-`, `_` and `.` only, so
/// nothing a members file or repo id says can change the URL's path.
fn plain(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// `github:owner/repo` and `issues/<n>` or `pull/<n>` to `(owner/repo, n)`.
fn target(repo_id: &str, object_id: &str) -> Result<(String, u64), AnchorError> {
    let wrong = || AnchorError::WrongRepo(repo_id.into());
    let full = repo_id.strip_prefix("github:").ok_or_else(wrong)?;
    let (owner, name) = full.split_once('/').ok_or_else(wrong)?;
    if !plain(owner) || !plain(name) {
        return Err(wrong());
    }
    let n = object_id
        .strip_prefix("issues/")
        .or_else(|| object_id.strip_prefix("pull/"))
        .and_then(|n| n.parse::<u64>().ok())
        .ok_or_else(|| {
            AnchorError::NotFound(format!("{object_id}: want issues/<n> or pull/<n>"))
        })?;
    Ok((full.to_owned(), n))
}

fn tier_of(permission: &Value) -> TrustTier {
    let role = permission["role_name"]
        .as_str()
        .or_else(|| permission["permission"].as_str())
        .unwrap_or("none");
    match role {
        "admin" | "maintain" | "write" => TrustTier::Maintainer,
        "triage" | "read" => TrustTier::Member,
        _ => TrustTier::Unknown,
    }
}

impl GitHub {
    pub fn new(api: &str, token: Option<String>) -> Result<Self, AnchorError> {
        let http = reqwest::Client::builder()
            .user_agent("charter-room")
            .build()
            .map_err(|e| AnchorError::Backend(e.to_string()))?;
        Ok(GitHub {
            http,
            api: api.trim_end_matches('/').to_owned(),
            token: token.filter(|t| !t.is_empty()),
        })
    }

    /// `https://api.github.com` with `GITHUB_TOKEN` if set.
    pub fn from_env() -> Result<Self, AnchorError> {
        Self::new("https://api.github.com", std::env::var("GITHUB_TOKEN").ok())
    }

    async fn call(&self, req: reqwest::RequestBuilder) -> Result<Value, AnchorError> {
        let req = req.header("accept", "application/vnd.github+json");
        let req = match &self.token {
            Some(t) => req.bearer_auth(t),
            None => req,
        };
        let r = req
            .send()
            .await
            .map_err(|e| AnchorError::Backend(e.to_string()))?;
        let status = r.status();
        let body = r
            .bytes()
            .await
            .map_err(|e| AnchorError::Backend(e.to_string()))?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(AnchorError::NotFound("GitHub answered 404".into()));
        }
        if !status.is_success() {
            let why = String::from_utf8_lossy(&body);
            return Err(AnchorError::Backend(format!(
                "GitHub answered {status}: {why}"
            )));
        }
        serde_json::from_slice(&body).map_err(|e| AnchorError::Backend(e.to_string()))
    }

    /// The login's tier in `github:owner/repo`; a login without access is `Unknown`.
    pub async fn tier(&self, repo_id: &str, login: &str) -> Result<TrustTier, AnchorError> {
        let (repo, _) = target(repo_id, "issues/0")?;
        if !plain(login) {
            return Err(AnchorError::NotFound(format!("bad GitHub login {login:?}")));
        }
        let url = format!("{}/repos/{repo}/collaborators/{login}/permission", self.api);
        match self.call(self.http.get(url)).await {
            Ok(p) => Ok(tier_of(&p)),
            Err(AnchorError::NotFound(_)) => Ok(TrustTier::Unknown),
            Err(e) => Err(e),
        }
    }

    /// Members for `HostLog::create`, tiers looked up now. A login with no access to the repo
    /// is refused rather than silently left out.
    pub async fn members(
        &self,
        repo_id: &str,
        members_toml: &str,
    ) -> Result<Vec<(Hash32, TrustTier)>, AuthError> {
        let file: MembersFile =
            toml::from_str(members_toml).map_err(|e| AuthError::Members(e.to_string()))?;
        let mut out: Vec<(Hash32, TrustTier)> = Vec::new();
        for r in file.member {
            let nid = parse_z(&r.nid).ok_or_else(|| AuthError::BadId(r.nid.clone()))?;
            let tier = self
                .tier(repo_id, &r.github)
                .await
                .map_err(|e| AuthError::Members(e.to_string()))?;
            if tier == TrustTier::Unknown {
                return Err(AuthError::Members(format!(
                    "{} has no access to {repo_id}",
                    r.github
                )));
            }
            let tier = match r.agent {
                true => tier.min(TrustTier::GrantedAgent),
                false => tier,
            };
            if out.iter().any(|(n, _)| *n == nid) {
                return Err(AuthError::Members(format!("{} listed twice", r.nid)));
            }
            out.push((nid, tier));
        }
        Ok(out)
    }
}

#[async_trait::async_trait]
impl AnchorBackend for GitHub {
    async fn fetch_binding(
        &self,
        repo_id: &str,
        object_id: &str,
    ) -> Result<RoomBinding, AnchorError> {
        let (repo, n) = target(repo_id, object_id)?;
        let v = self
            .call(
                self.http
                    .get(format!("{}/repos/{repo}/issues/{n}", self.api)),
            )
            .await?;
        Ok(RoomBinding {
            repo_id: repo_id.into(),
            object_id: object_id.into(),
            title: v["title"].as_str().unwrap_or_default().into(),
            open: v["state"].as_str() == Some("open"),
            url: v["html_url"].as_str().unwrap_or_default().into(),
        })
    }

    async fn publish_attestation(&self, a: RoomAttestation) -> Result<String, AnchorError> {
        a.verify()?;
        let (repo, n) = target(&a.repo_id, &a.object_id)?;
        let body = format!("{}\n\n<!-- {} -->", a.summary(), a.to_text());
        let url = format!("{}/repos/{repo}/issues/{n}/comments", self.api);
        let v = self
            .call(
                self.http
                    .post(url)
                    .header("content-type", "application/json")
                    .body(json!({ "body": body }).to_string()),
            )
            .await?;
        Ok(v["html_url"].as_str().unwrap_or_default().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_and_tiers() {
        assert_eq!(
            target("github:o/r", "pull/7").expect("ok"),
            ("o/r".into(), 7)
        );
        assert!(target("github:o/../x", "issues/1").is_err());
        assert!(target("github:o/r", "issues/x").is_err());
        assert!(target("p2p:x", "issues/1").is_err());
        assert_eq!(
            tier_of(&json!({"permission": "write", "role_name": "maintain"})),
            TrustTier::Maintainer
        );
        assert_eq!(
            tier_of(&json!({"permission": "read", "role_name": "triage"})),
            TrustTier::Member
        );
        assert_eq!(tier_of(&json!({"permission": "none"})), TrustTier::Unknown);
    }
}
