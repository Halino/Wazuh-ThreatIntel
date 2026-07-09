#!/usr/bin/env bash
#
# threatintel-update.sh
# ---------------------------------------------------------------------------
# Populates the two Wazuh CDB lists that drive the STOCK "malicious-ioc"
# ruleset (rules 99901-99920). No custom rules are required.
#
#   etc/lists/malicious-ioc/malicious-ip     -> rules 99902-99916, 99919-99920
#                                               (srcip / dstip / ip_address from a
#                                                known-bad IP, e.g. 99904 sshd auth)
#   etc/lists/malicious-ioc/malware-hashes   -> rule 99901 (a FIM alert, 550/554,
#                                                whose sha256 matches known malware)
#
# It downloads several PUBLIC IP + malware-hash feeds, validates every entry
# (IPv4 octet sanity, private/reserved ranges excluded; sha256 = 64 hex), and
# writes the CDB lists. Wazuh compiles them to their binary form on reload.
#
# Two deployment modes, selected by WAZUH_MANAGER_CONTAINER (see CONFIG):
#   * Docker  : the manager runs in a container; lists are pushed with docker cp
#               and the manager is reloaded with docker exec.
#   * Package : the manager is installed on this host; lists are written to
#               local paths and reloaded with wazuh-control.
#
# No secrets, no notifications: on a feed failure it warns on stderr and
# continues; on total failure it exits non-zero so cron/CI can alert on it.
#
# License: MIT.
# ---------------------------------------------------------------------------
set -uo pipefail

# ===========================================================================
# CONFIG  (override any of these with environment variables)
# ===========================================================================

# Deployment mode.
#   Set WAZUH_MANAGER_CONTAINER to your manager's container name (e.g.
#   "wazuh.manager" or "single-node-wazuh.manager-1") to use docker exec/cp.
#   Leave it EMPTY for a package / on-manager install that writes local paths.
MANAGER_CONTAINER="${WAZUH_MANAGER_CONTAINER:-}"

# Directory that holds the CDB lists (path INSIDE the manager filesystem;
# for the Docker mode this is the path inside the container, which is the same).
LIST_DIR="${WAZUH_LIST_DIR:-/var/ossec/etc/lists/malicious-ioc}"

# wazuh-control binary and the reload action ("reload" is graceful; use
# "restart" on older Wazuh that lacks reload).
WAZUH_CONTROL="${WAZUH_CONTROL:-/var/ossec/bin/wazuh-control}"
RELOAD_ACTION="${WAZUH_RELOAD_ACTION:-reload}"

# Owner applied to the installed lists (best-effort; ignored if it fails).
LIST_OWNER="${WAZUH_LIST_OWNER:-wazuh:wazuh}"

# Safety guard: if fewer than this many valid IPs survive validation, ABORT
# and keep the previous lists (a mass feed outage must not blank the lists).
MIN_IPS="${THREATINTEL_MIN_IPS:-500}"

# curl behaviour.
CURL_TIMEOUT="${THREATINTEL_CURL_TIMEOUT:-45}"
USER_AGENT="${THREATINTEL_USER_AGENT:-Wazuh-ThreatIntel-Updater/1.0 (+https://github.com/)}"

# ---- Public IP reputation feeds (one IPv4 per line, or embedded in text) ----
IP_FEEDS=(
  "https://lists.blocklist.de/lists/all.txt"                             # blocklist.de: active brute/scan, last 48h
  "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"     # Emerging Threats: known compromised hosts
  "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt" # stamparm/ipsum level 3: IPs on >=3 blocklists (high confidence)
  "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"             # abuse.ch Feodo Tracker: botnet C2 (Emotet/Dridex/TrickBot)
  "https://cinsscore.com/list/ci-badguys.txt"                           # CINS Army (ci-badguys): low-false-positive malicious IPs
  "https://blocklist.greensnow.co/greensnow.txt"                        # GreenSnow: aggressive scanners / brute-forcers
)

# ---- Public malware-hash feeds (sha256, 64 hex per line) ----
HASH_FEEDS=(
  "https://bazaar.abuse.ch/export/txt/sha256/recent/"                   # abuse.ch MalwareBazaar: recent real-world samples
)

# ---- abuse.ch ThreatFox: current multi-type IOCs (IP:port C2 + sha256 + md5 +
# domains/URLs) as CSV. We feed it into BOTH extractors: IPs and sha256 are
# pulled out; domains/URLs are ignored here (no match field for them without
# Suricata/DNS logs). ---------------------------------------------------------
THREATFOX_URL="https://threatfox.abuse.ch/export/csv/recent/"

# ===========================================================================
# Implementation
# ===========================================================================

log()  { printf '%s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required on this host"

# In Docker mode, make sure the container is reachable before we do any work.
if [ -n "$MANAGER_CONTAINER" ]; then
  command -v docker >/dev/null 2>&1 || die "docker is required for WAZUH_MANAGER_CONTAINER mode"
  docker inspect -f '{{.State.Running}}' "$MANAGER_CONTAINER" >/dev/null 2>&1 \
    || die "manager container '$MANAGER_CONTAINER' not found or not running"
fi

RAW_IP="$(mktemp)"; RAW_H="$(mktemp)"; OUT_IP="$(mktemp)"; OUT_H="$(mktemp)"; TFRAW="$(mktemp)"
trap 'rm -f "$RAW_IP" "$RAW_H" "$OUT_IP" "$OUT_H" "$TFRAW"' EXIT

# fetch URL -> stdout (download always happens on THIS host).
fetch() { curl -fsS -m "$CURL_TIMEOUT" -A "$USER_AGENT" "$1"; }

# --- Download feeds (a single feed failing is non-fatal) --------------------
failed=0
for u in "${IP_FEEDS[@]}"; do
  if ! fetch "$u" >> "$RAW_IP"; then warn "IP feed unreachable: $u"; failed=$((failed+1)); fi
done
for u in "${HASH_FEEDS[@]}"; do
  if ! fetch "$u" >> "$RAW_H"; then warn "hash feed unreachable: $u"; failed=$((failed+1)); fi
done
# ThreatFox goes into both raws.
if fetch "$THREATFOX_URL" > "$TFRAW" && [ -s "$TFRAW" ]; then
  cat "$TFRAW" >> "$RAW_IP"
  cat "$TFRAW" >> "$RAW_H"
else
  warn "ThreatFox feed unreachable: $THREATFOX_URL"; failed=$((failed+1))
fi
[ "$failed" -gt 0 ] && warn "$failed feed(s) failed; continuing with what was collected"

# --- IP: extract candidates, validate octets, drop private/reserved ranges --
grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' "$RAW_IP" | awk -F. '
{
  ok = 1
  for (i = 1; i <= 4; i++) { if ($i + 0 > 255 || $i ~ /^0[0-9]/) ok = 0 }   # 0-255, no leading zero
  if (!ok) next
  if ($1 == 0 || $1 == 10 || $1 == 127) next                                 # this-net / RFC1918 / loopback
  if ($1 == 172 && $2 >= 16 && $2 <= 31) next                                # RFC1918
  if ($1 == 192 && $2 == 168) next                                           # RFC1918
  if ($1 == 169 && $2 == 254) next                                           # link-local
  if ($1 == 100 && $2 >= 64 && $2 <= 127) next                               # CGN (RFC6598)
  if ($1 >= 224) next                                                        # multicast / reserved
  print $1"."$2"."$3"."$4
}' | sort -u > "$OUT_IP"
IPCNT="$(wc -l < "$OUT_IP" | tr -d '[:space:]')"

# --- HASH: extract sha256 (64 hex), lowercase, dedup ------------------------
grep -Eioh '\b[a-f0-9]{64}\b' "$RAW_H" | tr 'A-F' 'a-f' | sort -u > "$OUT_H"
HCNT="$(wc -l < "$OUT_H" | tr -d '[:space:]')"

# --- Abort guard: IPs are the critical signal -------------------------------
if [ "$IPCNT" -lt "$MIN_IPS" ]; then
  die "only $IPCNT valid IPs collected (< $MIN_IPS); lists left unchanged"
fi

# --- Render CDB lists (key:value; the stock rules match on the key) ---------
sed 's/$/:malicious/' "$OUT_IP" > "$OUT_IP.cdb"
sed 's/$/:malware/'   "$OUT_H"  > "$OUT_H.cdb"
trap 'rm -f "$RAW_IP" "$RAW_H" "$OUT_IP" "$OUT_H" "$OUT_IP.cdb" "$OUT_H.cdb" "$TFRAW"' EXIT

# install_list SRC DESTNAME  -> place SRC at LIST_DIR/DESTNAME on the manager.
install_list() {
  local src="$1" name="$2" dest="$LIST_DIR/$2"
  if [ -n "$MANAGER_CONTAINER" ]; then
    docker exec "$MANAGER_CONTAINER" mkdir -p "$LIST_DIR" 2>/dev/null || true
    docker cp "$src" "$MANAGER_CONTAINER:$dest" >/dev/null 2>&1 || return 1
    docker exec "$MANAGER_CONTAINER" chown "$LIST_OWNER" "$dest" 2>/dev/null || true
  else
    mkdir -p "$LIST_DIR" 2>/dev/null || true
    cp "$src" "$dest" || return 1
    chown "$LIST_OWNER" "$dest" 2>/dev/null || true
    chmod 0640 "$dest" 2>/dev/null || true
  fi
}

reload_manager() {
  if [ -n "$MANAGER_CONTAINER" ]; then
    docker exec "$MANAGER_CONTAINER" "$WAZUH_CONTROL" "$RELOAD_ACTION" >/dev/null 2>&1
  else
    "$WAZUH_CONTROL" "$RELOAD_ACTION" >/dev/null 2>&1
  fi
}

install_list "$OUT_IP.cdb" "malicious-ip" || die "failed to install malicious-ip (manager down?)"

# Only overwrite malware-hashes when we actually have hashes: some days the
# feed is empty and we must not blank an otherwise-populated list.
if [ "$HCNT" -gt 0 ]; then
  install_list "$OUT_H.cdb" "malware-hashes" || warn "failed to install malware-hashes"
else
  warn "no malware hashes collected this run; leaving malware-hashes unchanged"
fi

if reload_manager; then
  log "threat-intel updated: $IPCNT malicious IPs + $HCNT malware hashes ($(date '+%F %T'))"
else
  die "lists written but manager '$RELOAD_ACTION' failed; check the manager"
fi
