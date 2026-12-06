# Rooms (`charter-room`)

A room is the live collaboration space for one work object: a Charter COB, a GitHub issue or pull request, or a P2P branch or task.
It sits next to Charter, not inside it: rooms are fast, off-chain and short-lived, while Charter stays the record of commits, merges, releases and money.
Rooms work in three modes that share all of this crate: pure P2P (no chain, wallet or GitHub), GitHub, and Charter.
Stock T3 Code reaches a room over MCP; nothing in T3 is forked.

## Log

Exactly one host keeps a room's log, an append-only SQLite table of encoded entries in `seq` order.
An author signs a `Message` `[room, author, kind, body, seen]` and hands the host a `Submission` (the message, the author's public key and the signature).
The host appends it as an `Entry` `[seq, prev, msg, key, sig, host_sig]`: `seq` is the next number, `prev` the hash of the previous entry, `key` the author's public key on their first entry only, and `host_sig` the host's countersignature over everything else.
Every value is a canonical CBOR array and is decoded by re-encoding, as in charter-core, so one entry has exactly one byte string.
`seen` is the highest `seq` the author had seen, which orders replies without trusting anyone's clock; it must be below the entry's own `seq`.

Entry 0 is a `room.create` signed and countersigned by the host.
Its body names `repo_id`, `object_id` and the members with their tiers, and the room id is `H("charter-room/room", [host, repo_id, object_id])`, so one host binds one room to one object.

There are no CRDTs and no merge rules: the host's order is the order.
Peers replicate entries read-only and verify the chain offline with `RoomState::verify_chain` (or `verify_file` on a copied database).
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

## Cost

Each entry carries two composite signatures (2 x 3,373 bytes) and, once per author, a 1,984-byte public key.
That is about 7 KB per message on top of the body, held in local SQLite and sent between peers over the tailnet; nothing touches Arkiv, so no Charter operation gets slower or more expensive.

## Not in this slice

- Resources, leases and the deny-list (`peer://`, `env://`, `conn://`): slice 1b.
- The taint rule and the OS sandbox: slice 1c.
- The MCP server, the bridge to T3's `/mcp` and the room UI: slice 1d.
- GitHub and Charter identity providers and the `AnchorBackend` trait, behind `--features github,charter`: slice 1e, where they first have a caller.
- Membership changes after `room.create`, `room/1` policy hooks and MLS encryption of entries.
