# Wazuh threat-intel updater

A small updater for Wazuh's **stock** threat-intel detection. It validates
public IP feeds and optional local IP and SHA-256 indicators before updating
the two CDB lists used by the built-in `malicious-ioc` ruleset. **No custom
rules required.**

## What's included

| File | Purpose |
|------|---------|
| `threatintel-update.sh` | Stage and install validated lists, then reload the manager |
| `threatintel-feeds.py` | Download and validate each feed with the Python standard library |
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
| `etc/lists/malicious-ioc/malicious-ip` | **99902-99916, 99919-99920** (e.g. **99904**) | An event's `srcip`/`dstip`/`ip_address` (sshd auth, web, Windows logon, firewall...) matches a listed IP |
| `etc/lists/malicious-ioc/malware-hashes` | **99901** | A **FIM** alert (syscheck 550/554) reports a file whose **sha256** is a known malware hash |

> The remaining stock IDs **99917-99918** key on a third list,
> `malicious-domains`, which only the Suricata rules can trigger. This script
> does **not** populate it: without Suricata/DNS logs there is no field to match
> a domain against, so populating it would be pure theater. Add it yourself if
> you run Suricata-in-Wazuh.

## Feeds

| Feed | Category | Source |
|------|----------|--------|
| blocklist.de - all | `reputation` | <https://lists.blocklist.de/lists/all.txt> |
| Emerging Threats - compromised IPs | `compromised_host` | <https://rules.emergingthreats.net/blockrules/compromised-ips.txt> |
| stamparm/ipsum - level 3 (>=3 lists) | `reputation` | <https://github.com/stamparm/ipsum> |
| Feodo Tracker | `botnet_cc` | <https://feodotracker.abuse.ch/blocklist/> |
| CINS Army - ci-badguys | `reputation` | <https://cinsscore.com/list/ci-badguys.txt> |
| GreenSnow | `reputation` | <https://blocklist.greensnow.co/greensnow.txt> |

### Local IP and SHA-256 indicators

Set `THREATINTEL_LOCAL_FEED` to a UTF-8 CSV on the updater host with the
header `type,value,source,category`. Keep the file outside the repository.

- Use type `ip` for a single IPv4 or IPv6 host, `ip:port` for an endpoint
  such as `IPv4:port` or `[IPv6]:port`, and `sha256` for a 64-digit hex hash.
- Label each row with its `source` and `category`. Both fields accept 1 to 48
  ASCII letters, digits, dots, underscores or hyphens. Use `reputation`
  where an IP appears only in reputation signals. Categories are lowercased.
- To declare the snapshot date, add a comment line of the form
  `# Last updated: YYYY-MM-DD HH:MM:SS UTC`.

The legacy anonymous MalwareBazaar and ThreatFox exports now require
provider credentials. Supply any authorized indicators you use from those
services through the local CSV. [MalwareBazaar export documentation](https://bazaar.abuse.ch/export/),
[ThreatFox export documentation](https://threatfox.abuse.ch/export/)

### Validation and list updates

- IPs must be global unicast host literals. The updater skips ranges, scoped
  IPv6, IPv4-mapped IPv6, comments, and addresses embedded in unrelated text.
  It canonicalizes IPv6 and quotes IPv6 keys in the CDB text format.
- Feed age uses a declared content date or HTTP `Last-Modified`. Undated
  bodies expire after seven days with the same digest. The updater discards
  expired, malformed and incomplete responses before combining results. Feodo
  requires its closing entry count to match the valid addresses, including a
  dated zero-entry feed. The private host state tracks feed observations as
  digests and timestamps.
- A valid partial set can update the lists. Below `THREATINTEL_MIN_IPS`
  accepted IPs, the updater exits nonzero and preserves installed files. If
  no accepted hashes are available, the previous `malware-hashes` stays in place.
- Stock rules match IP keys. Keys keep the original `malicious` value. The local
  `ip-evidence.tsv` file records IP, source, category and any reported port
  for alert enrichment. An `ip:port` row stays in this file as endpoint evidence.
  Only a separate IP-wide indicator for that address adds it to the IP CDB.

## Requirements

- Wazuh 4.x manager with the stock `malicious-ioc` ruleset (see the snippet to
  confirm the two `<list>` entries are present in `ossec.conf`).
- Python 3.9.5 or later, `curl`, `flock`, and outbound HTTPS on the updater host.
- For Docker mode: `docker` and permission to `docker exec`/`docker cp` into the
  manager container.

## Deployment

### Configuration (environment variables)

| Variable | Default | Meaning |
|----------|---------|---------|
| `WAZUH_MANAGER_CONTAINER` | *(empty)* | Container name -> **Docker mode**. Empty -> **package mode** (local paths). |
| `WAZUH_LIST_DIR` | `/var/ossec/etc/lists/malicious-ioc` | Where the lists live (inside the manager) |
| `WAZUH_CONTROL` | `/var/ossec/bin/wazuh-control` | Manager control binary |
| `WAZUH_RELOAD_ACTION` | `reload` | Action passed to the manager control binary |
| `WAZUH_LIST_OWNER` | `wazuh:wazuh` | Owner applied to the lists (best-effort) |
| `THREATINTEL_MIN_IPS` | `500` | Abort if fewer valid IPs than this |
| `THREATINTEL_CURL_TIMEOUT` | `45` | Per-feed curl timeout (seconds) |
| `THREATINTEL_USER_AGENT` | `Wazuh-ThreatIntel-Updater/1.0 (+https://github.com/)` | User agent for the anonymous feed requests |
| `THREATINTEL_STATE_FILE` | `/var/lib/wazuh-threatintel/feed-state.json` | Host-side freshness state and lock location. Use one path per manager when the updater serves multiple managers. |
| `THREATINTEL_LOCAL_FEED` | *(empty)* | Optional local CSV path on the updater host |

### Mode A - Docker single-node (manager in a container)

The script downloads on the host, then `docker cp`s the lists into the container
and reloads the manager with `docker exec`.

```bash
sudo install -m 0755 threatintel-update.sh /usr/local/bin/threatintel-update.sh
sudo install -m 0644 threatintel-feeds.py /usr/local/bin/threatintel-feeds.py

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
sudo install -m 0644 threatintel-feeds.py /usr/local/bin/threatintel-feeds.py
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

The script reports per-feed counts and failures on stderr. A nonzero exit means
validation fell below the IP floor or the install or reload failed. A failed
install or reload restores the prior list files, compiled CDBs and provenance.
If the reload was attempted, the updater retries it once with the restored
files. A failed recovery retains the previous files in the manager staging
directory printed on stderr.
In Wazuh 4.x, the default control action restarts manager processes except
`wazuh-execd`. [Wazuh control documentation](https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-control.html)

## Verify

Run `./threatintel-update.sh --check` to validate candidates in a temporary
directory. This mode reads existing freshness state and reports the counts.
For offline regression checks with synthetic input, see [tests](tests/README.md).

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

## License

MIT - see [LICENSE](LICENSE).
