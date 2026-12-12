#!/bin/sh
# Nimstead agent installer. Usage (the token travels in the environment, never on a command line other users can see):
#   export NIMSTEAD_TOKEN=TOKEN; curl -fsSL --proto '=https' https://SERVER/install.sh | sudo --preserve-env=NIMSTEAD_TOKEN sh [-s -- --allow-remediation --allow-network-checks --no-containers --no-container-apps --no-runtime]
# Installs the agent, enrols this host, and adds systemd timers: inventory every 6 hours, and on hosts that allow
# remediation a check for approved fixes every 15 minutes. The agent updates itself from signed releases.
# On a Mac: the agent runs on its own Python, downloaded from your server into /Library/Application Support/Nimstead
# (the Command Line Tools' /usr/bin/python3 if the server has none yet), from a LaunchDaemon every 6 hours and at startup.
set -eu
if [ -x /usr/bin/sw_vers ]; then  # a Mac: its sudo keeps the caller's PATH, where /usr/local/bin can be a Homebrew user's
  PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
fi
SERVER="__SERVER__"
CHANNEL="__CHANNEL__"  # this server's release channel: the agent takes no less proven signed releases
TOKEN="${NIMSTEAD_TOKEN:-}"
EXTRA=""
while [ $# -gt 0 ]; do
  case "$1" in
    --token) TOKEN="$2"; echo "warning: --token is visible to other users in the process list; set NIMSTEAD_TOKEN instead" >&2; shift 2 ;;
    --allow-remediation) EXTRA="$EXTRA --allow-remediation"; shift ;;
    --allow-network-checks) EXTRA="$EXTRA --allow-network-checks"; shift ;;  # DECISIONS 129: local opt-in only
    --no-containers) EXTRA="$EXTRA --no-containers"; shift ;;  # DECISIONS 138: local opt-out of reading running containers
    --no-container-apps) EXTRA="$EXTRA --no-container-apps"; shift ;;  # DECISIONS 155: read containers' OS packages only
    --no-runtime) EXTRA="$EXTRA --no-runtime"; shift ;;  # DECISIONS 161: don't read what runs (local opt-out)
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$TOKEN" ] || { echo "error: set NIMSTEAD_TOKEN to your enrolment token (and run sudo with --preserve-env=NIMSTEAD_TOKEN)" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "error: run as root (sudo)" >&2; exit 1; }
INSECURE="" PROTO="=https"
rootonly() {  # $1 and every folder above it owned by root and writable by no one else (the admin group aside, as /Applications)
  p=$1
  while :; do
    set -- $(stat -f '%u %g %Lp' "$p" 2>/dev/null)
    [ $# -eq 3 ] && [ "$1" = 0 ] || return 1
    case $3 in *[2367]) return 1 ;; esac
    case $3 in *[2367]?) [ "$2" = 0 ] || [ "$2" = 80 ] || return 1 ;; esac
    [ "$p" = / ] && return 0
    p=$(dirname "$p")
  done
}
case "$SERVER" in http://*) INSECURE="--insecure-http" PROTO="=http,https"; echo "warning: plain HTTP server (dev only)" >&2 ;; esac

if [ "$(uname -s)" = Darwin ]; then
  # launchd runs the interpreter as root, so it must be one only root can change: never Homebrew's or a user's python3
  SHA256="shasum -a 256"
  ARCH="$(uname -m)"
  case "$ARCH" in arm64|x86_64) ;; *) echo "error: unsupported Mac architecture $ARCH" >&2; exit 1 ;; esac
  RTROOT="/Library/Application Support/Nimstead/runtime"
  AGENT_DIR="/Library/Application Support/Nimstead/agent"  # root:wheel all the way up: on Intel, Homebrew gives a user the usual lib folder
  install -d -o root -g wheel -m 0755 "/Library/Application Support/Nimstead" "$RTROOT" "$AGENT_DIR"
  TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
  if curl -fsSL --proto "$PROTO" --proto-redir "$PROTO" "$SERVER/agent/runtime/darwin-$ARCH.tar.gz" -o "$TMP/rt.tgz"; then
    RTSHA="$($SHA256 "$TMP/rt.tgz" | cut -d' ' -f1)"
    echo "runtime sha256: $RTSHA"  # the server checked it against the signed release; compare it yourself (docs/install.md)
    RT="$RTROOT/$(printf %s "$RTSHA" | cut -c1-12)"
    if [ ! -x "$RT/python/bin/python3" ]; then  # same hash, same runtime: a running agent may have it loaded
      rm -rf "$RT.new"; install -d -o root -g wheel -m 0755 "$RT.new"
      tar -xzf "$TMP/rt.tgz" -C "$RT.new"  # bsdtar refuses absolute paths and .. by default
      chown -R root:wheel "$RT.new"; chmod -R go-w "$RT.new"
      rm -rf "$RT"; mv "$RT.new" "$RT"
    fi
    PY="$RT/python/bin/python3"
  elif CLT="$(readlink -f /Library/Developer/CommandLineTools/usr/bin/python3 2>/dev/null)" && [ -x "$CLT" ] && rootonly "$CLT" \
       && "$CLT" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    # the Command Line Tools' own Python, checked before it runs as root: the /usr/bin shim runs whichever Python xcode-select
    # picks, which can be a user's Xcode.app (and on a Mac without the tools opens an install dialog)
    PY="$CLT"
    echo "note: the server has no signed Mac runtime yet; using the Command Line Tools' Python until a signed update brings one" >&2
  else
    echo "error: the server has no signed Mac runtime yet, and this Mac has no Command Line Tools Python that only root can change (xcode-select --install)" >&2; exit 1
  fi
else
  SHA256="sha256sum"
  command -v python3 >/dev/null || { echo "error: python3 is required" >&2; exit 1; }
  PY=python3
  AGENT_DIR=/usr/local/lib/nimstead
  install -d -m 0755 "$AGENT_DIR"
fi
AGENT="$AGENT_DIR/nimstead_agent.py"

curl -fsSL --proto "$PROTO" --proto-redir "$PROTO" "$SERVER/agent/nimstead_agent.py" -o "$AGENT"
chmod 0755 "$AGENT"
# This first copy is trusted to the server (later updates must be signed): compare it with the release's signed
# agent_sha256 (docs/install.md, "Install without trusting the server") if you want to be sure.
echo "agent sha256: $($SHA256 "$AGENT" | cut -d' ' -f1)"
agent() { "$PY" "$AGENT" $INSECURE "$@"; }  # quoted: a Mac's paths have a space
export NIMSTEAD_TOKEN="$TOKEN"  # a prefix assignment on a function call needn't reach its children in POSIX sh
agent enroll --server "$SERVER" --channel "$CHANNEL" $EXTRA
unset NIMSTEAD_TOKEN
agent report

agent schedule  # systemd timers, a LaunchDaemon on a Mac (or the cron line to add); kept current when the agent updates itself
echo "Nimstead agent installed."
