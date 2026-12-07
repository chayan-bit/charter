//! `chart-room`: host a room, talk in it, serve it to an agent over MCP, or bridge it to T3.
//! The identity is the Charter key in `$CHARTER_HOME/keys/seed` (default `~/.charter`).

use charter_crypto::{MasterSeed, SecretKey};
use charter_room::bridge::Bridge;
use charter_room::client::Client;
use charter_room::host::{Host, now, router};
use charter_room::mcp::RoomMcp;
use charter_room::view::{CHAT, LEASE_GRANT, entry_json};
use charter_room::{
    Exports, Grant, HostLog, P2pIdentity, PeerUri, Replica, RoomError, guard_allows, is_tainted,
    parse_z, taint_dir, verify_file, write_export, z,
};
use clap::{Parser, Subcommand};
use rmcp::ServiceExt;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "chart-room",
    version,
    about = "Live rooms for people and agents"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve a room log over HTTP; with --create, start a new one first.
    Host {
        /// The room database (SQLite, owned by this process alone).
        #[arg(long)]
        db: PathBuf,
        /// Address to listen on, e.g. a tailnet IP: 100.64.0.1:7447.
        #[arg(long, default_value = "127.0.0.1:7447")]
        listen: String,
        /// Create the room: needs --repo, --object and --members.
        #[arg(long, requires_all = ["repo", "object", "members"])]
        create: bool,
        /// Binding: `p2p:<name>`, a GitHub repo, or a Charter repo url.
        #[arg(long)]
        repo: Option<String>,
        /// The work item: an issue, patch, branch or task id.
        #[arg(long)]
        object: Option<String>,
        /// members.toml: `[[member]] nid = "z..." tier = "member|agent|maintainer"`.
        #[arg(long)]
        members: Option<PathBuf>,
        /// Export a directory as peer://<host>/<name>: `name=dir`; repeatable.
        #[arg(long = "export")]
        exports: Vec<String>,
    },
    /// Post a chat message.
    Post {
        #[arg(long)]
        room: String,
        text: String,
    },
    /// Print the room, verified; with --follow keep printing new entries.
    Tail {
        #[arg(long)]
        room: String,
        #[arg(long)]
        follow: bool,
    },
    /// Save a verified copy of the room as an export file, for offline checks.
    Fetch {
        #[arg(long)]
        room: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Print this identity's nid, for a room's members.toml.
    Id,
    /// Verify an export file offline.
    Verify { file: PathBuf },
    /// Serve the room to one agent session as MCP tools on stdio.
    Mcp {
        #[arg(long)]
        room: String,
    },
    /// Clear this identity's taint for a room, after starting its agent with a fresh context.
    Untaint {
        #[arg(long)]
        room: String,
    },
    /// Claude Code PreToolUse hook: block all but read-only tools while tainted.
    Guard,
    /// Start or continue a local T3 Code thread when a member @mentions --name.
    Bridge {
        #[arg(long)]
        room: String,
        /// The agent's handle in the room, without `@`.
        #[arg(long)]
        name: String,
        /// T3 project id or a path inside the project.
        #[arg(long)]
        project: String,
        #[arg(long, default_value = "t3")]
        t3: PathBuf,
    },
    /// Leases on this machine's exports.
    Lease {
        #[command(subcommand)]
        cmd: LeaseCmd,
    },
}

#[derive(Subcommand)]
enum LeaseCmd {
    /// Sign a read lease for a peer and post it in the room.
    Grant {
        #[arg(long)]
        room: String,
        /// The grantee's nid (`z...`).
        #[arg(long)]
        grantee: String,
        /// `peer://<your nid>/<mount>[/<path>]`; covers everything under it.
        #[arg(long)]
        scope: String,
        /// Lifetime in seconds.
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
    },
}

fn fail(e: impl std::fmt::Display) -> RoomError {
    RoomError::Io(e.to_string())
}

fn home() -> PathBuf {
    match std::env::var_os("CHARTER_HOME") {
        Some(h) => PathBuf::from(h),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".charter"),
    }
}

fn load_key() -> Result<SecretKey, RoomError> {
    let p = home().join("keys").join("seed");
    let bytes = std::fs::read(&p).map_err(|e| fail(format!("{}: {e}", p.display())))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| fail(format!("{} is not 32 bytes", p.display())))?;
    Ok(MasterSeed::from_bytes(seed).signing_key())
}

/// Where an identity's taint for one room is kept, across agent restarts.
fn taint_marker(c: &Client) -> PathBuf {
    taint_dir(&home()).join(z(&c.room))
}

/// A Claude Code `PreToolUse` hook: reads the hook's JSON on stdin and, while this identity
/// is tainted, blocks every tool but the read-only ones (exit 2 tells the agent why).
fn guard() -> Result<(), RoomError> {
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).map_err(fail)?;
    let v: serde_json::Value = serde_json::from_str(&input).map_err(fail)?;
    let tool = v["tool_name"].as_str().unwrap_or_default();
    if is_tainted(&home()) && !guard_allows(tool) {
        eprintln!(
            "chart-room: {tool} is blocked: this agent read Unknown-tier room input; \
             only read-only tools remain until a person runs `chart-room untaint`"
        );
        std::process::exit(2);
    }
    Ok(())
}

async fn host(
    db: &Path,
    listen: &str,
    create: Option<(String, String, PathBuf)>,
    exports: &[String],
) -> Result<(), RoomError> {
    let log = match create {
        Some((repo, object, members)) => {
            let toml = std::fs::read_to_string(&members).map_err(fail)?;
            let members = P2pIdentity::new(load_key()?, &toml)
                .map_err(fail)?
                .members();
            HostLog::create(db, load_key()?, &repo, &object, &members)?
        }
        None => HostLog::open(db, load_key()?)?,
    };
    let mut mounts = Vec::new();
    for x in exports {
        let (name, dir) = x
            .split_once('=')
            .ok_or_else(|| fail(format!("--export {x}: want name=dir")))?;
        mounts.push((name.to_owned(), PathBuf::from(dir)));
    }
    let names: Vec<String> = mounts.iter().map(|(n, _)| n.clone()).collect();
    let pairs: Vec<(&str, &Path)> = mounts
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_path()))
        .collect();
    let exp = match pairs.is_empty() {
        true => None,
        false => Some(Exports::new(
            load_key()?,
            &pairs,
            std::env::var_os("HOME").as_deref().map(Path::new),
        )?),
    };
    let s = log.state();
    println!("room {} host {} on http://{listen}", z(&s.room), z(&s.host));
    let listener = tokio::net::TcpListener::bind(listen).await.map_err(fail)?;
    axum::serve(listener, router(Host::new(log, exp, names)))
        .await
        .map_err(fail)
}

fn print_new(r: &Replica, from: usize) {
    if let Some(s) = r.state() {
        for e in &r.entries()[from..] {
            println!("{}", entry_json(e, s));
        }
    }
}

async fn run(cmd: Cmd) -> Result<(), RoomError> {
    match cmd {
        Cmd::Host {
            db,
            listen,
            create,
            repo,
            object,
            members,
            exports,
        } => {
            let create = match (create, repo, object, members) {
                (true, Some(r), Some(o), Some(m)) => Some((r, o, m)),
                _ => None,
            };
            host(&db, &listen, create, &exports).await
        }
        Cmd::Post { room, text } => {
            let c = Client::connect(&room, load_key()?).await?;
            let e = c.post(&mut Replica::new(), CHAT, text.as_bytes()).await?;
            println!("seq {}", e.seq);
            Ok(())
        }
        Cmd::Tail { room, follow } => {
            let c = Client::connect(&room, load_key()?).await?;
            let mut r = Replica::new();
            c.sync(&mut r, 0).await?;
            print_new(&r, 0);
            if !follow {
                return Ok(());
            }
            loop {
                let from = r.entries().len();
                c.sync(&mut r, 25).await?;
                print_new(&r, from);
            }
        }
        Cmd::Fetch { room, out } => {
            let c = Client::connect(&room, load_key()?).await?;
            let mut r = Replica::new();
            c.sync(&mut r, 0).await?;
            let raw: Vec<Vec<u8>> = r.entries().iter().map(|e| e.encode()).collect();
            write_export(&out, &raw)?;
            println!("{} entries, verified, in {}", raw.len(), out.display());
            Ok(())
        }
        Cmd::Id => {
            println!("{}", z(&load_key()?.public_key().nid()));
            Ok(())
        }
        Cmd::Verify { file } => {
            let s = verify_file(&file)?;
            println!(
                "ok: room {} host {}, {} entries, head {}",
                z(&s.room),
                z(&s.host),
                s.len,
                z(&s.head)
            );
            Ok(())
        }
        Cmd::Guard => guard(),
        Cmd::Untaint { room } => {
            let c = Client::connect(&room, load_key()?).await?;
            match std::fs::remove_file(taint_marker(&c)) {
                Ok(()) => println!("cleared"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("not tainted"),
                Err(e) => return Err(fail(e)),
            }
            Ok(())
        }
        Cmd::Mcp { room } => {
            let c = Client::connect(&room, load_key()?).await?;
            let marker = taint_marker(&c);
            let served = RoomMcp::new(c, Some(marker))
                .serve(rmcp::transport::stdio())
                .await
                .map_err(fail)?;
            served.waiting().await.map_err(fail)?;
            Ok(())
        }
        Cmd::Bridge {
            room,
            name,
            project,
            t3,
        } => {
            let client = Client::connect(&room, load_key()?).await?;
            Bridge {
                client,
                name,
                project,
                t3,
                url: room,
            }
            .run()
            .await
        }
        Cmd::Lease {
            cmd:
                LeaseCmd::Grant {
                    room,
                    grantee,
                    scope,
                    ttl,
                },
        } => {
            let key = load_key()?;
            let owner = key.public_key().nid();
            if PeerUri::parse(&scope)?.owner != owner {
                return Err(fail("the scope must be one of your own peer:// URIs"));
            }
            let grantee = parse_z(&grantee).ok_or_else(|| fail("bad grantee nid"))?;
            let c = Client::connect(&room, load_key()?).await?;
            let mut r = Replica::new();
            c.sync(&mut r, 0).await?;
            let s = r.state().ok_or_else(|| fail("empty room"))?;
            let lease = Grant {
                owner,
                grantee,
                scope,
                verbs: vec!["read".into()],
                not_after: now() + ttl,
                room: s.room,
                object_id: s.object_id.clone(),
            }
            .sign(&key)?;
            let e = c
                .post(
                    &mut r,
                    LEASE_GRANT,
                    &minicbor::to_vec(&lease).map_err(fail)?,
                )
                .await?;
            println!("lease posted at seq {}", e.seq);
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() {
    if let Err(e) = run(Cli::parse().cmd).await {
        eprintln!("chart-room: {e}");
        std::process::exit(1);
    }
}
