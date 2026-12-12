# Tests

This repo ships a **script**, not decoders/rules, so there are no `sample_logs.txt`
to run through `wazuh-logtest` for a custom ruleset. The detection is done by the
**stock** `malicious-ioc` rules (99901-99920) once the CDB lists are populated.

## Offline regression tests

From the repository root, run:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

The tests run the updater entry point with synthetic feed responses and a
throwaway manager directory. The network downloader, Docker CLI and reload
command are stubbed at their process boundaries.

## Manager verification

Use the [README walkthrough](../README.md#verify) on a Wazuh manager to verify
the actual compiled lists and stock rule matching. For IPv6, use an event
with the canonical representation of the test key and check that the
expected decoded field contains that same address.

`sample-cdb-format.txt` documents the plain-text `key:value` format. Its
addresses are from documentation ranges and its hash is synthetic.
