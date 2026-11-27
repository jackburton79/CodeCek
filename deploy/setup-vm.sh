#!/usr/bin/env bash
# One-time (and safely repeatable) preparation of the production VM for the SSH deploy pipeline.
#
# Run it as root from a checkout of the repository on the VM:
#   sudo deploy/setup-vm.sh /path/to/deploy_key.pub
#
# It creates the `deploy` user, installs deploy.sh as /usr/local/bin/codecheck-deploy (owned by
# root), binds the given public key to that single command, and creates /opt/codecheck.
# It does NOT create .env (secrets are never generated or stored by this script) and does not
# install Docker. Running it again only re-applies the same state.
set -euo pipefail

BASE="${CODECHECK_BASE:-/opt/codecheck}"
DEPLOY_USER="${CODECHECK_DEPLOY_USER:-deploy}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET=/usr/local/bin/codecheck-deploy

fail() { echo "setup-vm: $*" >&2; exit 1; }

(($# == 1)) || fail "usage: $0 <public key file>"
((EUID == 0)) || fail "run as root (sudo)"
[[ -f "$1" ]] || fail "public key file not found: $1"
[[ -f "$SCRIPT_DIR/deploy.sh" ]] || fail "deploy.sh not found next to this script"
command -v docker >/dev/null || fail "Docker is not installed (see docs/deployment.md)"
getent group docker >/dev/null || fail "group 'docker' does not exist"

# Exactly one ed25519 public key on one line: it is pasted into authorized_keys after the
# forced-command options, so anything else (options, extra lines) must be refused.
mapfile -t lines <"$1"
((${#lines[@]} == 1)) || fail "the key file must contain exactly one line"
key="${lines[0]}"
[[ "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/]+=*(\ [A-Za-z0-9._@-]+)?$ ]] ||
  fail "not a plain ssh-ed25519 public key"

if ! id "$DEPLOY_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$DEPLOY_USER"
  echo "created user $DEPLOY_USER"
fi
# NOTE: the docker group is root-equivalent on the host (see "Residual risk" in the docs).
usermod -aG docker "$DEPLOY_USER"

install -d -o "$DEPLOY_USER" -g "$DEPLOY_USER" -m 750 "$BASE"
install -o root -g root -m 755 "$SCRIPT_DIR/deploy.sh" "$TARGET"

home="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
install -d -o "$DEPLOY_USER" -g "$DEPLOY_USER" -m 700 "$home/.ssh"
opts="command=\"$TARGET\",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,restrict"
printf '%s %s\n' "$opts" "$key" >"$home/.ssh/authorized_keys"
chown "$DEPLOY_USER:$DEPLOY_USER" "$home/.ssh/authorized_keys"
chmod 600 "$home/.ssh/authorized_keys"

echo "installed $TARGET and the deploy key for $DEPLOY_USER"

# --- things the script cannot fix, only report --------------------------------------------
if [[ -f "$BASE/.env" ]]; then
  mode="$(stat -c %a "$BASE/.env")"
  [[ "$mode" == 600 ]] || echo "WARNING: $BASE/.env has mode $mode, expected 600"
else
  echo "TODO: create $BASE/.env (owner $DEPLOY_USER, mode 600), see docs/deployment.md"
fi
if command -v sshd >/dev/null; then
  pw="$(sshd -T 2>/dev/null | awk '$1 == "passwordauthentication" {print $2}')"
  [[ "$pw" == no ]] || echo "WARNING: sshd allows password logins (PasswordAuthentication=${pw:-unknown}); set it to no"
fi
if [[ -f /etc/ssh/ssh_host_ed25519_key.pub ]]; then
  echo "Host key fingerprint, to compare with the output of ssh-keyscan on your machine:"
  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
fi
