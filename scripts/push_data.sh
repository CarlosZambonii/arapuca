#!/usr/bin/env bash
#
# Push the commit a scheduled job just made to main.
#
# main only takes changes through a pull request with green checks. The data
# jobs (live map, IoC feed, weekly report) are the exception, and they use a
# deploy key of their own because a personal repository cannot name the
# GitHub Actions app in a ruleset's bypass list. The key is read from
# DATA_PUSH_KEY, in this step only: nothing else in the job sees it.
set -euo pipefail

if [ "${GITHUB_REF:-}" != "refs/heads/main" ]; then
    echo "::error::the data jobs push to main, and this run is on ${GITHUB_REF:-no ref}" >&2
    exit 1
fi
if [ -z "${DATA_PUSH_KEY:-}" ]; then
    echo "::error::the DATA_PUSH_KEY secret is empty; see docs/REPOSITORY-PROTECTION.md" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(umask 077 && printf '%s\n' "$DATA_PUSH_KEY" > "$work/key")
unset DATA_PUSH_KEY
# GitHub's own host key, from https://api.github.com/meta.
printf '%s\n' "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" > "$work/known_hosts"

export GIT_SSH_COMMAND="ssh -F /dev/null -i $work/key -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$work/known_hosts"
remote="git@github.com:${GITHUB_REPOSITORY}.git"

# Main moves under a scheduled job; a push that loses the race rebases and
# retries instead of failing the day.
for _ in 1 2 3; do
    if git push "$remote" HEAD:refs/heads/main; then
        exit 0
    fi
    git pull --rebase origin main
done
git push "$remote" HEAD:refs/heads/main
