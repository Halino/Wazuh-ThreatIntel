#!/usr/bin/env bash
# Validate threat feeds, install the stock Wazuh CDB inputs, and reload Wazuh.
# Set WAZUH_MANAGER_CONTAINER for Docker mode. See README.md for configuration.
# License: MIT.
set -uo pipefail

MANAGER_CONTAINER="${WAZUH_MANAGER_CONTAINER:-}"
LIST_DIR="${WAZUH_LIST_DIR:-/var/ossec/etc/lists/malicious-ioc}"
WAZUH_CONTROL="${WAZUH_CONTROL:-/var/ossec/bin/wazuh-control}"
RELOAD_ACTION="${WAZUH_RELOAD_ACTION:-reload}"
LIST_OWNER="${WAZUH_LIST_OWNER:-wazuh:wazuh}"
MIN_IPS="${THREATINTEL_MIN_IPS:-500}"
CURL_TIMEOUT="${THREATINTEL_CURL_TIMEOUT:-45}"
USER_AGENT="${THREATINTEL_USER_AGENT:-Wazuh-ThreatIntel-Updater/1.0 (+https://github.com/)}"
STATE_FILE="${THREATINTEL_STATE_FILE:-/var/lib/wazuh-threatintel/feed-state.json}"
LOCAL_FEED="${THREATINTEL_LOCAL_FEED:-}"

warn() { printf 'WARN: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

if [[ $# -gt 1 || ( $# -eq 1 && $1 != --check ) ]]; then
  die "usage: $0 [--check]"
fi
check=("$@")
[[ $MIN_IPS =~ ^[1-9][0-9]{0,8}$ ]] || die "THREATINTEL_MIN_IPS must be a positive integer"
[[ $CURL_TIMEOUT =~ ^[1-9][0-9]{0,5}$ ]] || die "THREATINTEL_CURL_TIMEOUT must be a positive integer"
command -v curl >/dev/null 2>&1 || die "curl is required on this host"
command -v python3 >/dev/null 2>&1 || die "Python 3 is required on this host"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || die "cannot locate the feed collector"

manager() {
  if [[ -n $MANAGER_CONTAINER ]]; then
    docker exec "$MANAGER_CONTAINER" "$@"
  else
    "$@"
  fi
}

if [[ ${#check[@]} -eq 0 ]]; then
  command -v flock >/dev/null 2>&1 || die "flock is required on this host"
  (umask 077; mkdir -p -- "$(dirname -- "$STATE_FILE")") || die "cannot create feed state directory"
  exec 9>"$STATE_FILE.lock" || die "cannot open feed state lock"
  flock -n 9 || die "another threat-intel update is running"
  if [[ -n $MANAGER_CONTAINER ]]; then
    command -v docker >/dev/null 2>&1 || die "docker is required in container mode"
    [[ $(docker inspect -f '{{.State.Running}}' "$MANAGER_CONTAINER") == true ]] \
      || die "manager container '$MANAGER_CONTAINER' is unavailable"
  fi
fi

work=$(mktemp -d) || die "cannot create candidate directory"
staging=''
changed=()
reload_attempted=0

restore_files() {
  local name failed=0
  for name in "${changed[@]}"; do
    # The manager's shell expands the positional arguments.
    # shellcheck disable=SC2016
    manager sh -ec '
      previous="$1/previous-$3"
      target="$2/$3"
      if [ -e "$previous" ] || [ -L "$previous" ]; then
        cp -a -- "$previous" "$1/restore-$3"
        mv -fT -- "$1/restore-$3" "$target"
      else
        rm -f -- "$target"
      fi
    ' sh "$staging" "$LIST_DIR" "$name" || failed=1
  done
  return "$failed"
}

cleanup() {
  rm -rf -- "$work"
  if [[ -n $staging ]]; then
    if [[ ${#changed[@]} -gt 0 ]]; then
      if ! restore_files; then
        warn "rollback failed; previous files and candidates retained in $staging"
        return
      fi
      if [[ $reload_attempted == 1 ]] && ! manager "$WAZUH_CONTROL" "$RELOAD_ACTION"; then
        warn "previous files restored on disk; rollback reload failed, backups retained in $staging"
        return
      fi
      warn 'previous lists and provenance restored'
    fi
    manager rm -rf -- "$staging" || warn "could not remove manager staging directory"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

local_feed=()
[[ -z $LOCAL_FEED ]] || local_feed=(--local-feed="$LOCAL_FEED")
counts=$(python3 "$SCRIPT_DIR/threatintel-feeds.py" "${check[@]}" "${local_feed[@]}" \
         -- "$work" "$STATE_FILE" "$CURL_TIMEOUT" "$USER_AGENT") || die "feed validation failed; lists left unchanged"
read -r ip_count hash_count <<< "$counts"
if [[ $ip_count -lt $MIN_IPS ]]; then
  die "only $ip_count valid IPs collected (< $MIN_IPS); lists left unchanged"
fi
if [[ ${#check[@]} -gt 0 ]]; then
  printf 'threat-intel check: %s IPs and %s hashes accepted\n' "$ip_count" "$hash_count"
  exit 0
fi

names=(malicious-ip ip-evidence.tsv)
compiled=(malicious-ip.cdb)
if [[ $hash_count -gt 0 ]]; then
  names+=(malware-hashes)
  compiled+=(malware-hashes.cdb)
else
  warn "no malware hashes collected; leaving malware-hashes unchanged"
fi

# Stage every file alongside its destination before replacing any installed file.
manager mkdir -p -- "$LIST_DIR" || die "cannot create manager list directory"
staging=$(manager mktemp -d "$LIST_DIR/.threatintel.XXXXXX") || die "cannot create manager staging directory"
# The manager's shell expands the positional arguments.
# shellcheck disable=SC2016
manager sh -ec '
  stage=$1 destination=$2
  shift 2
  for name; do
    path="$destination/$name"
    if [ -e "$path" ] || [ -L "$path" ]; then
      cp -a -- "$path" "$stage/previous-$name"
    fi
  done
' sh "$staging" "$LIST_DIR" "${names[@]}" "${compiled[@]}" || die "failed to back up existing files"
for name in "${names[@]}"; do
  if [[ -n $MANAGER_CONTAINER ]]; then
    docker cp "$work/$name" "$MANAGER_CONTAINER:$staging/$name" || die "failed to stage $name"
  else
    cp -- "$work/$name" "$staging/$name" || die "failed to stage $name"
  fi
  manager chown "$LIST_OWNER" "$staging/$name" 2>/dev/null || true
  manager chmod 0640 "$staging/$name" || die "failed to set permissions on $name"
done
for name in "${names[@]}"; do
  changed+=("$name")
  manager mv -fT -- "$staging/$name" "$LIST_DIR/$name" || die "failed to install $name"
done
# An old CDB can look current after a same-second update. Unlink it so the
# manager rebuilds it while an existing reader can still use its open inode.
changed+=("${compiled[@]}")
manager rm -f -- "${compiled[@]/#/$LIST_DIR/}" || die 'failed to retire old compiled lists'
reload_attempted=1
manager "$WAZUH_CONTROL" "$RELOAD_ACTION" || die "manager '$RELOAD_ACTION' failed"
changed=()
printf 'threat-intel updated: %s IPs and %s malware hashes (%s)\n' "$ip_count" "$hash_count" "$(date '+%F %T')"
