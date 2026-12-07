# Rooms (`charter-room`)

A room is the live collaboration space for one work object: a Charter COB, a GitHub issue or pull request, or a P2P branch or task.
It sits next to Charter, not inside it: rooms are fast, off-chain and short-lived, while Charter stays the record of commits, merges, releases and money.
Rooms work in three modes that share all of this crate: pure P2P (no chain, wallet or GitHub), GitHub, and Charter.
Stock T3 Code reaches a room over MCP; nothing in T3 is forked.

## Log

Exactly one host keeps a room's log, a SQLite database with one row per entry (`seq`, encoded entry), in rollback-journal mode with full fsync.
The host holds SQLite's exclusive lock for as long as the room is open, so a second host process on the same database is refused at once, and each append is one atomic `INSERT`.
Charter's lockfile pins `libsqlite3-sys` 0.38 through openmls, whose bundled SQLite 3.53.2 has CVE-2026-119375 (RUSTSEC-2026-0459): opening a database together with a `-wal` file a less trusted party wrote can return stale process memory.
The log never reaches that case.
Only the host opens a room database, one it created itself from an empty file it claimed with `create_new`.
Before SQLite touches the file, the host refuses it if a `-wal` file sits beside it (SQLite reads an existing `-wal` whatever the header says) or if header bytes 18 and 19 are not 1 (rollback journal), and it never switches to WAL.
Peers never receive a database: they replicate encoded entries, or an export file of length-prefixed entries (`u32be len || entry`), which `read_entries` and `verify_file` parse without SQLite and which refuses records of 0 bytes or over 128 KiB, so a hostile copy cannot make a reader allocate more.
An author signs a `Message` `[room, author, kind, body, seen]` and hands the host a `Submission` (the message, the author's public key and the signature).
The host appends it as an `Entry` `[seq, prev, msg, key, sig, host_sig]`: `seq` is the next number, `prev` the hash of the previous entry, `key` the author's public key on their first entry only, and `host_sig` the host's countersignature over everything else.
Every value is a canonical CBOR array and is decoded by re-encoding, as in charter-core, so one entry has exactly one byte string.
`seen` is the highest `seq` the author had seen, which orders replies without trusting anyone's clock; it must be below the entry's own `seq`.

Entry 0 is a `room.create` signed and countersigned by the host.
Its body names `repo_id`, `object_id` and the members with their tiers, and the room id is `H("charter-room/room", [host, repo_id, object_id])`, so one host binds one room to one object.

There are no CRDTs and no merge rules: the host's order is the order.
Peers replicate entries read-only and verify the chain offline with `RoomState::verify_chain` (or `verify_file` on an export file from `HostLog::export`).
The host appends through the same `RoomState::apply` a peer runs, so it cannot write a chain peers would reject.
A peer rejects a broken `seq` or `prev`, a second `room.create`, an author key that is missing or repeated, a bad author or host signature, a message logged twice, a `seen` from the future, a kind over 64 bytes and a body over 64 KiB.

## Identity and tiers

Every mode signs with Charter's composite ML-DSA-65 + Ed25519 key, and identities are nids, as everywhere in Charter.
Modes differ only in how a nid gets a tier, behind the `IdentityProvider` trait: `Unknown`, `Member`, `GrantedAgent` or `Maintainer`, in that order.
An SSH key, a Tailscale `WhoIs` answer or a GitHub login may later bind a nid to a person, but never signs room entries.

In P2P mode, `P2pIdentity` reads a static `members.toml`:

```toml
[[member]]
nid = "z..."         # chart keys show
tier = "maintainer"  # maintainer | agent | member
name = "alice"       # optional
```

A nid not listed is `Unknown`: its entries are logged as data, and later slices taint any session that reads them.

## Resources and leases

A peer exports named mounts; nothing else on its machine is visible, and `peer://<owner nid>/<mount>/<path>` names a file in one.
Inside a mount a hard deny-list always wins, whatever a lease says: names starting with `.env`, names ending in `.pem`, anything named `.ssh` or under `~/.ssh`, and anything git ignores.
Git answers the last one itself (`git check-ignore --no-index`), so nested `.gitignore` files, `info/exclude` and global excludes all count, and a tracked file that matches an ignore rule is still denied; any other git failure denies.
The checks run on the path asked for and again on the path after following symlinks, so a symlink can neither leave the mount nor give a denied file an innocent name.

A lease is a `Grant` `[owner, grantee, scope, verbs, not_after, room, object_id]` signed by the resource owner.
It never goes on chain: only the owner checks it, against its own key and its own clock, on every request.
A `Request` `[uri, verb, lease, key, sig]` is signed by the grantee, so a lease is useless to anyone else.
The owner serves a `read` only when the request and lease signatures hold, the grantee, verb and scope match (scope covers its URI and everything below it), `now <= not_after`, and the file is a regular file of at most 1 MiB; larger files move over the out-of-band data plane (Phase 2).
A request carries no nonce yet, so a request captured on the wire could be replayed until the lease ends; it still reaches only the grantee's own channel, and the transports in slice 1d are encrypted.

## Taint rule and sandbox

Prompt wording is never a security control here; the rule is enforced in code on every tool call.
A `Session` records the tier of every item it takes in, and one `Unknown`-tier item taints it for the rest of its life.
A tainted session keeps only the read-only tools in `TAINTED_ALLOW` (`room_read`, `ctx_compile`).
It is an allowlist on purpose: a tool added later is denied to tainted sessions until someone decides otherwise.
`room_post` is not on it either, because a tainted agent's post would carry injected text into the room under a trusted key.

Commands a tainted session runs go through `Sandbox`: no network, no home directory (so no `~/.ssh`, no `CHARTER_HOME`, no agent logins), the workdir as the only writable path, and an environment cleared down to `PATH`, `LANG`, `TERM` and `HOME=<workdir>`.
Linux uses `bwrap --unshare-all` with the system directories bound read-only, so the network namespace has only `lo`; the repo's Linux dev shell ships `bubblewrap`.
macOS uses `sandbox-exec` with a profile that denies the network and everything under `/Users` and `/private/var/root`, then allows back only the workdir.
`Sandbox::new` runs a probe first and fails closed: where the sandbox does not work (no `bwrap`, or Ubuntu's AppArmor blocking unprivileged user namespaces), nothing tainted runs at all.
`birdcage`, the one cross-platform sandbox crate, was not used: it is archived and GPL-3.0.

## Cost

Each entry carries two composite signatures (2 x 3,373 bytes) and, once per author, a 1,984-byte public key.
That is about 7 KB per message on top of the body, held in a local file and sent between peers over the tailnet; nothing touches Arkiv, so no Charter operation gets slower or more expensive.

## Not in this slice

- `env://` and `conn://` resources, directory listing, and the data plane: Phase 2.
- The MCP server, the bridge to T3's `/mcp` and the room UI: slice 1d.
- GitHub and Charter identity providers and the `AnchorBackend` trait, behind `--features github,charter`: slice 1e, where they first have a caller.
- Membership changes after `room.create`, `room/1` policy hooks and MLS encryption of entries.
