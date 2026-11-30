#!/bin/sh
# One-shot preparation of the demo vault, run by the `vault-init` service on every `docker compose up`.
# The first time, it copies demo/vault (mounted read-only at /seed) into the named volume mounted at /vault, makes
# it a git work tree with one initial commit and gives it to the app user (uid 10001). Later runs change nothing.
# The writer only ever changes this copy: demo/vault in the repository stays as it is.
set -eu

if [ -d /vault/.git ]; then
  echo "vault-init: the working copy already exists"
  exit 0
fi
if [ -n "$(ls -A /vault)" ]; then
  echo "vault-init: /vault is not empty and is not a git work tree: refusing to touch it" >&2
  exit 1
fi

cp -R /seed/. /vault/
cd /vault
git init -q -b main
git add -A
git -c user.name="Memory Gate demo" -c user.email="demo@memory-gate.invalid" -c commit.gpgsign=false \
  commit -q -m "demo vault"
files=$(git ls-files | wc -l | tr -d ' ')
# Last: after the chown, git (running as root) would refuse the work tree as owned by someone else.
chown -R 10001:10001 /vault
echo "vault-init: copied demo/vault into the volume and committed it (${files} files)"
