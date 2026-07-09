# Tests

This repo ships a **script**, not decoders/rules, so there are no `sample_logs.txt`
to run through `wazuh-logtest` for a custom ruleset. The detection is done by the
**stock** `malicious-ioc` rules (99901-99920) once the CDB lists are populated.

## What to verify

1. **Run the updater** and confirm the lists are populated:

   ```bash
   # Docker mode
   WAZUH_MANAGER_CONTAINER=single-node-wazuh.manager-1 ./threatintel-update.sh
   # Package mode
   sudo ./threatintel-update.sh
   ```

   It prints, e.g. `threat-intel updated: 41234 malicious IPs + 812 malware hashes`.

2. **Count the entries** on the manager:

   ```bash
   wc -l /var/ossec/etc/lists/malicious-ioc/malicious-ip
   wc -l /var/ossec/etc/lists/malicious-ioc/malware-hashes
   ```

3. **Prove a rule fires.** Take any IP from the list and feed a matching event to
   `wazuh-logtest`; the stock IP rule (e.g. **99904**, sshd auth from a malicious
   IP) should trigger. See the root `README.md` -> "Verify" for the exact command.

## Sample CDB format

`sample-cdb-format.txt` in this folder shows the **exact `key:value` shape** the
script writes (the plain-text form Wazuh compiles to a `.cdb` on reload). The IPs
and hashes there are **synthetic** (RFC 5737 documentation ranges and an all-`a`
hash) and are only there to illustrate the format - do not use them as a feed.
