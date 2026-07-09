# Wazuh threat-intel updater

A small, dependency-light updater that feeds Wazuh's **stock** threat-intel
detection. It downloads several public **IP reputation** and **malware-hash**
feeds, validates every entry, and writes the two Wazuh **CDB lists** that the
built-in `malicious-ioc` ruleset already watches. **No custom rules required.**

## What's included

| File | Purpose |
|------|---------|
| `threatintel-update.sh` | Download + validate feeds, write the two CDB lists, reload the manager |
| `wazuh/ossec-threatintel.conf.snippet` | The `<list>` declarations + a `cron.d` example |
| `tests/README.md`, `tests/sample-cdb-format.txt` | How to verify + the exact CDB format produced |

## What are CDB lists?

A **CDB list** (constant database) is a fast key/value lookup file on the Wazuh
manager. Rules reference a list with `<list ... lookup="...">path</list>` and
match a field (an IP, a hash) against the **keys**. Wazuh keeps a plain-text
`key:value` file under `etc/lists/...` and compiles it to a binary `.cdb` when
the manager reloads. This project just keeps two of those plain-text files
fresh; Wazuh does the matching.

## Detection: the stock `malicious-ioc` ruleset

Wazuh ships a `malicious-ioc` ruleset (rule IDs **99901-99920**) that is already
wired to these two lists. Populate the lists and the rules light up - nothing
custom to author.

| List (this script writes) | Stock rules that use it | Fires when |
|---------------------------|-------------------------|------------|
| `etc/lists/malicious-ioc/malicious-ip` | **99902-99916, 99919-99920** (e.g. **99904**) | An event's `srcip`/`dstip`/`ip_address` (sshd auth, web, Windows logon, firewall...) matches a known-bad IP |
| `etc/lists/malicious-ioc/malware-hashes` | **99901** | A **FIM** alert (syscheck 550/554) reports a file whose **sha256** is a known malware hash |

> The remaining stock IDs **99917-99918** key on a third list,
> `malicious-domains`, which only the Suricata rules can trigger. This script
> does **not** populate it: without Suricata/DNS logs there is no field to match
> a domain against, so populating it would be pure theater. Add it yourself if
> you run Suricata-in-Wazuh.

## Feeds

All feeds are **public**. IP feeds are parsed for IPv4 addresses; the hash feed
and ThreatFox are parsed for sha256.

| Feed | Type | Source |
|------|------|--------|
| blocklist.de - all | IP | <https://lists.blocklist.de/lists/all.txt> |
| Emerging Threats - compromised IPs | IP | <https://rules.emergingthreats.net/blockrules/compromised-ips.txt> |
| stamparm/ipsum - level 3 (>=3 lists) | IP | <https://github.com/stamparm/ipsum> |
| abuse.ch Feodo Tracker (botnet C2) | IP | <https://feodotracker.abuse.ch/downloads/ipblocklist.txt> |
| CINS Army - ci-badguys | IP | <https://cinsscore.com/list/ci-badguys.txt> |
| GreenSnow | IP | <https://blocklist.greensnow.co/greensnow.txt> |
| abuse.ch MalwareBazaar - recent sha256 | hash | <https://bazaar.abuse.ch/export/txt/sha256/recent/> |
| abuse.ch ThreatFox - recent CSV | IP + hash | <https://threatfox.abuse.ch/export/csv/recent/> |

### Validation

- **IPv4:** each octet `0-255`, no leading zeros; **private/reserved ranges are
  excluded** so you never blocklist your own traffic - `0/8`, `10/8`, `127/8`,
  `172.16-31`, `192.168/16`, `169.254/16` (link-local), `100.64-127` (CGN), and
  `224.0.0.0+` (multicast/reserved).
- **sha256:** exactly 64 hex chars, lowercased and de-duplicated.
- **Abort guard:** if fewer than **500** valid IPs survive (a feed outage), the
  script aborts non-zero and **keeps the previous lists** rather than blanking
  them. Tune with `THREATINTEL_MIN_IPS`.

## Requirements

- Wazuh 4.x manager with the stock `malicious-ioc` ruleset (see the snippet to
  confirm the two `<list>` entries are present in `ossec.conf`).
- `curl` and outbound HTTPS on the host that runs the script.
- For Docker mode: `docker` and permission to `docker exec`/`docker cp` into the
  manager container.

## Deployment

### Configuration (environment variables)

| Variable | Default | Meaning |
|----------|---------|---------|
| `WAZUH_MANAGER_CONTAINER` | *(empty)* | Container name -> **Docker mode**. Empty -> **package mode** (local paths). |
| `WAZUH_LIST_DIR` | `/var/ossec/etc/lists/malicious-ioc` | Where the lists live (inside the manager) |
| `WAZUH_CONTROL` | `/var/ossec/bin/wazuh-control` | Manager control binary |
| `WAZUH_RELOAD_ACTION` | `reload` | `reload` (graceful) or `restart` (older Wazuh) |
| `WAZUH_LIST_OWNER` | `wazuh:wazuh` | Owner applied to the lists (best-effort) |
| `THREATINTEL_MIN_IPS` | `500` | Abort if fewer valid IPs than this |
| `THREATINTEL_CURL_TIMEOUT` | `45` | Per-feed curl timeout (seconds) |

### Mode A - Docker single-node (manager in a container)

The script downloads on the host, then `docker cp`s the lists into the container
and reloads the manager with `docker exec`.

```bash
sudo install -m 0755 threatintel-update.sh /usr/local/bin/threatintel-update.sh

# Find your manager container name:
docker ps --format '{{.Names}}' | grep manager

WAZUH_MANAGER_CONTAINER=single-node-wazuh.manager-1 \
  /usr/local/bin/threatintel-update.sh
```

### Mode B - Package install (manager on this host)

Leave `WAZUH_MANAGER_CONTAINER` unset; the script writes local paths and reloads
with `wazuh-control`. Run as root (needs write access under `/var/ossec`).

```bash
sudo install -m 0755 threatintel-update.sh /usr/local/bin/threatintel-update.sh
sudo /usr/local/bin/threatintel-update.sh
```

### Cron (daily)

Install `/etc/cron.d/wazuh-threatintel` (full example in the snippet):

```cron
# Docker mode
17 4 * * * root WAZUH_MANAGER_CONTAINER=single-node-wazuh.manager-1 /usr/local/bin/threatintel-update.sh >> /var/log/wazuh-threatintel.log 2>&1
# Package mode
17 4 * * * root /usr/local/bin/threatintel-update.sh >> /var/log/wazuh-threatintel.log 2>&1
```

The script prints failed feeds on stderr and exits **non-zero** on total failure
(feeds unreachable / below the IP floor / manager reload failed), so cron mail or
CI can alert on the exit code. No notifications are built in.

## Verify

1. Confirm the lists were written and count entries:

   ```bash
   # package mode
   wc -l /var/ossec/etc/lists/malicious-ioc/malicious-ip
   wc -l /var/ossec/etc/lists/malicious-ioc/malware-hashes
   # docker mode
   docker exec single-node-wazuh.manager-1 wc -l /var/ossec/etc/lists/malicious-ioc/malicious-ip
   ```

2. Prove a rule fires. Pick any IP from the list and feed a matching event to
   `wazuh-logtest` (run it on the manager, or `docker exec -it <mgr> /var/ossec/bin/wazuh-logtest`):

   ```
   Jan  1 00:00:00 host sshd[1000]: Failed password for root from <IP-FROM-LIST> port 2222 ssh2
   ```

   Expected: the sshd auth-failure rule fires and Wazuh escalates to
   **rule 99904** (`Sample event from a malicious IP`) because the source IP is
   in `malicious-ip`. For hashes, rule **99901** fires when a FIM (syscheck)
   alert reports a file whose sha256 is in `malware-hashes`.

## Notes

- The lists hold only public, non-attributable indicators; no private ranges,
  hostnames, tokens, or internal infrastructure are written.
- `reload` applies the new lists without dropping agent connections; use
  `WAZUH_RELOAD_ACTION=restart` on Wazuh builds that don't support reload.

## License

MIT - see [LICENSE](LICENSE).
