#!/usr/bin/env bash
# shellcheck disable=SC2029 # $dir and $cmd are meant to expand here, before ssh sends them
# Runs the CI suite (or any command) on a remote Linux host over ssh, for fast checks while
# developing and as the suite of the Arkiv CI runner, so keys stay local and builds go remote.
# Ships the working tree minus .git and gitignored files (the dev slot copies Cargo.lock back);
# each slot keeps its own source copy and cargo target, so builds are incremental and a dev
# run never races a CI run.
# Usage: scripts/remote-ci.sh [command...]   (default: the cargo steps of scripts/chart-ci.sh)
# Env: CHARTER_REMOTE       ssh host (default: az-core)
#      CHARTER_REMOTE_SLOT  slot name under ~/work/charter-ci on the host (default: dev)
#      CHARTER_REMOTE_MAX_GB  wipe the slot's target dir before a run once it is bigger (default: 12)
# As the CI runner's suite: CHARTER_CI_CMD="CHARTER_REMOTE_SLOT=ci $PWD/scripts/remote-ci.sh"
set -euo pipefail

host=${CHARTER_REMOTE:-az-core}
slot=${CHARTER_REMOTE_SLOT:-dev}
case $slot in *[!A-Za-z0-9_-]* | "") echo "remote-ci: bad slot name $slot" >&2; exit 2 ;; esac
max_gb=${CHARTER_REMOTE_MAX_GB:-12}
case $max_gb in *[!0-9]* | "") echo "remote-ci: bad CHARTER_REMOTE_MAX_GB $max_gb" >&2; exit 2 ;; esac
cmd=${*:-cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-features}
root=$(git rev-parse --show-toplevel)
dir=work/charter-ci/$slot

# Transport failures exit 255 like ssh does: chart-ci.sh posts nothing above 128 and retries.
ssh "$host" "mkdir -p $dir/src $dir/env" || exit 255
# The dev shell is evaluated from these three files only, so nix never copies the tree to the store.
rsync -a "$root/flake.nix" "$root/flake.lock" "$root/rust-toolchain.toml" "$host:$dir/env/" || exit 255
rsync -a --delete --exclude=.git --exclude=.worktrees --filter=':- .gitignore' "$root/" "$host:$dir/src/" || exit 255

# flock: one run per slot at a time; the target dir lives outside src so --delete keeps it.
# Line tables only and no incremental cache: a full-debug target of this workspace is about 45 GB.
# pwd -P: nix refuses a path: flake under a symlink, and ~/work is one on az-core.
# Every patch leaves stale test binaries in target/debug/deps (40 GB after a day of CI on a
# shared disk), so a target over the cap is wiped, under the slot lock, before the run. One
# workspace run adds up to about 25 GB, so a slot peaks near cap + 25 GB.
remote="cd $dir && d=\$(pwd -P) && s=\$(du -sm \$d/target 2>/dev/null | cut -f1) && \
  { [ \"\${s:-0}\" -lt $((max_gb * 1024)) ] || flock \$d/lock rm -rf \$d/target; } && cd src && exec flock ../lock env CARGO_TARGET_DIR=\$d/target \
  CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only \
  nix develop path:\$d/env -c sh -c $(printf %q "$cmd")"
echo "remote-ci: $host:$dir: $cmd" >&2
rc=0
ssh "$host" "$remote" || rc=$?
# Cargo may rewrite Cargo.lock remotely (a new crate or dependency); keep that change locally.
# Only from the dev slot: the ci slot runs patch code, and nothing flows back from it.
if [ "$slot" = dev ] && [ "$rc" -ne 255 ]; then
  rsync -a "$host:$dir/src/Cargo.lock" "$root/Cargo.lock" || echo "remote-ci: could not copy Cargo.lock back" >&2
fi
exit "$rc"
