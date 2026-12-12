# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

- Validate individual transfers, public IPv4 and IPv6, typed indicators, and
  source freshness before replacing installed lists. Add `--check` for a
  read-only validation run against the manager and feed state.
- Preserve source, category and port in a local enrichment file. Endpoint
  evidence stays there, with IP-wide indicators retaining the stock CDB value.
- Accept an optional local CSV for IP, endpoint and SHA-256 indicators. Use it
  for data previously pulled from anonymous MalwareBazaar and ThreatFox exports.
- Validate Feodo's closing entry count. Stage manager files before replacing the
  installed files, restore the previous set on failure, and serialize updates
  with the host's feed state lock.

## Initial release

### Added
- Initial release: `threatintel-update.sh`, a public threat-intel updater for the
  stock Wazuh `malicious-ioc` ruleset (rules **99901-99920**) - no custom rules.
- Populates two CDB lists:
  - `etc/lists/malicious-ioc/malicious-ip` (drives IP rules 99902-99916,
    99919-99920, e.g. **99904** auth from a malicious IP).
  - `etc/lists/malicious-ioc/malware-hashes` (drives **99901**, FIM file with a
    known malware sha256).
- Public feeds: blocklist.de, Emerging Threats compromised-ips, stamparm/ipsum
  level 3, abuse.ch Feodo Tracker, CINS Army (ci-badguys), GreenSnow, abuse.ch
  MalwareBazaar (recent sha256), and abuse.ch ThreatFox (recent CSV -> IPs +
  sha256).
- IPv4 validation (octet range, no leading zeros) that **excludes**
  private/reserved ranges (0/8, 10/8, 127/8, 172.16-31, 192.168/16, 169.254/16,
  100.64-127 CGN, 224.0.0.0+), sha256 validation (64 hex, lowercased, deduped),
  and a `>=500` valid-IP abort guard that keeps the previous lists on a feed
  outage.
- Two deployment modes selected by `WAZUH_MANAGER_CONTAINER`: **Docker**
  (docker cp + docker exec reload) and **package / on-manager** (local paths +
  `wazuh-control reload`). All paths/behaviour configurable via env vars.
- `wazuh/ossec-threatintel.conf.snippet` (`<list>` declarations + `cron.d`
  example), `tests/` notes with a sample of the produced CDB format, MIT LICENSE,
  `.gitignore`.
