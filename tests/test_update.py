import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
# Arbitrary literals used only with the offline stub below. No providers or
# manager are contacted and no fixture represents a real IOC.
SHA256 = 'a' * 64
BLOCKLIST = 'https://lists.blocklist.de/lists/all.txt'
EMERGING_THREATS = 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt'
IPSUM = 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt'
FEODO = 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt'
CINS = 'https://cinsscore.com/list/ci-badguys.txt'
GREENSNOW = 'https://blocklist.greensnow.co/greensnow.txt'


class UpdaterTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.lists = self.work / 'lists'
        self.lists.mkdir()
        self.state = self.work / 'state.json'
        self.reloaded = self.work / 'reloaded'
        bin_dir = self.work / 'bin'
        bin_dir.mkdir()
        self.responses = self.work / 'responses.json'
        curl = bin_dir / 'curl'
        curl.write_text(f'#!{sys.executable}\n' + '''
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
response = json.loads(Path(os.environ['FIXTURE_RESPONSES']).read_text()).get(args[-1])
if response is None:
    sys.exit(22)
body, headers, status = response
if '--dump-header' in args:
    Path(args[args.index('--dump-header') + 1]).write_text(headers)
    Path(args[args.index('--output') + 1]).write_text(body)
    print(200, end='')
else:
    print(body, end='')
sys.exit(status)
''')
        curl.chmod(0o700)
        control = bin_dir / 'manager-control'
        control.write_text('''#!/bin/sh
printf '%s\n' "$1" >> "$FIXTURE_RELOAD"
if [ "${FIXTURE_FAIL_RELOAD:-}" = 1 ] && [ "$(wc -l < "$FIXTURE_RELOAD")" -eq 1 ]; then
    cp "$WAZUH_LIST_DIR/malicious-ip" "$WAZUH_LIST_DIR/malicious-ip.cdb"
    exit 1
fi
''')
        control.chmod(0o700)
        self.env = {
            'PATH': os.pathsep.join([str(bin_dir), os.defpath]),
            'FIXTURE_RESPONSES': str(self.responses),
            'FIXTURE_RELOAD': str(self.reloaded),
            'WAZUH_LIST_DIR': str(self.lists),
            'WAZUH_LIST_OWNER': f'{os.getuid()}:{os.getgid()}',
            'WAZUH_CONTROL': str(control),
            'THREATINTEL_MIN_IPS': '1',
            'THREATINTEL_STATE_FILE': str(self.state),
        }

    def run_update(self, responses, *args):
        self.responses.write_text(json.dumps(responses))
        return subprocess.run([str(ROOT/'threatintel-update.sh'), *args],
                              env=self.env, capture_output=True, text=True, timeout=20)

    def test_installs_current_indicators_with_source_and_port(self):
        local = self.work / 'local.csv'
        local.write_text('type,value,source,category\n'
                         'ip:port,[2600:df00:beef:0::12]:443,local-sensor,botnet_cc\n'
                         'ip:port,45.67.89.104:8443,local-sensor,botnet_cc\n'
                         'ip:port,45.67.89.105]:80,local-sensor,botnet_cc\n'
                         'ip:port,45.67.89.102:65536,local-sensor,botnet_cc\n'
                         'ip,fe80::1%eth0,local-sensor,botnet_cc\n'
                         'ip,2600:df00:beef::12/64,local-sensor,botnet_cc\n'
                         'ip,::ffff:45.67.89.104,local-sensor,botnet_cc\n'
                         f'sha256,{SHA256.upper()},local-sensor,sample\n'
                         'url,https://example.test/11.22.33.44,local-sensor,payload\n')
        self.env['THREATINTEL_LOCAL_FEED'] = str(local)
        responses = {
            BLOCKLIST: ['45.67.89.101\n2600:DF00:BEEF:0000::12\n10.10.0.1\n', '', 0],
            EMERGING_THREATS: ['45.67.89.101 # overlap\n', '', 0],
            IPSUM: ['45.67.89.103\t4\n192.0.2.1\t4\n', '', 0],
        }
        check = self.run_update(responses, '--check')
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.reloaded.exists())
        self.assertEqual(list(self.lists.iterdir()), [])
        result = self.run_update(responses)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.lists / 'malicious-ip').read_text().splitlines(), [
            '"2600:df00:beef::12":malicious', '45.67.89.101:malicious', '45.67.89.103:malicious',
        ])
        self.assertEqual((self.lists / 'malware-hashes').read_text(), SHA256 + ':malware\n')
        evidence = (self.lists / 'ip-evidence.tsv').read_text().splitlines()
        self.assertIn('2600:df00:beef::12\tlocal-sensor\tbotnet_cc\t443', evidence)
        self.assertIn('45.67.89.104\tlocal-sensor\tbotnet_cc\t8443', evidence)
        self.assertFalse(any(row.startswith('45.67.89.105\t') for row in evidence))
        self.assertIn('45.67.89.101\tblocklist-de\treputation\t', evidence)
        self.assertIn('45.67.89.101\temergingthreats\tcompromised_host\t', evidence)
        self.assertEqual(self.reloaded.read_text(), 'reload\n')

    def test_rejects_stale_malformed_and_partial_transfers_without_installing(self):
        previous = {'malicious-ip': '45.67.89.101:malicious\n',
                    'malware-hashes': SHA256 + ':malware\n', 'ip-evidence.tsv': 'previous evidence\n'}
        for name, body in previous.items():
            (self.lists / name).write_text(body)
        fresh_header = time.strftime('Last-Modified: %a, %d %b %Y %H:%M:%S GMT', time.gmtime())
        result = self.run_update({
            BLOCKLIST: ['45.67.89.100\n', '', 28],
            FEODO: ['# Last updated: 2000-01-01 01:00:00 UTC #\n45.67.89.100\n# END 1 entries\n', fresh_header, 0],
            CINS: ['<html>\n45.67.89.100\n</html>\n', '', 0],
            GREENSNOW: ['# 45.67.89.100\nhttps://example.test/45.67.89.100\n192.0.2.5\n', '', 0],
        })
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('source date expired', result.stderr)
        self.assertIn('download failed', result.stderr)
        self.assertIn('HTML response', result.stderr)
        self.assertIn('no valid indicators', result.stderr)
        self.assertEqual({name: (self.lists / name).read_text() for name in previous}, previous)
        self.assertFalse(self.reloaded.exists())

    def test_undated_unchanged_feed_expires_and_check_leaves_persistent_state_alone(self):
        responses = {BLOCKLIST: ['45.67.89.100\n', '', 0]}
        result = self.run_update(responses)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.state.is_file())
        state = json.loads(self.state.read_text())
        state['blocklist-de']['changed_at'] -= 8 * 86400
        self.state.write_text(json.dumps(state))
        before = self.state.read_bytes()
        result = self.run_update(responses, '--check')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('undated content unchanged', result.stderr)
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual(self.reloaded.read_text(), 'reload\n')
        self.assertEqual((self.lists / 'malicious-ip').read_text(), '45.67.89.100:malicious\n')

    def test_feodo_requires_its_closing_entry_count_even_on_http_success(self):
        date = time.strftime('# Last updated: %Y-%m-%d %H:%M:%S UTC\n', time.gmtime())
        for body in ('45.67.89.100\n# END 2 entries\n', '45.67.89.100\n',
                     '# END 0 entries\n45.67.89.100\n'):
            with self.subTest(body=body):
                result = self.run_update({FEODO: [date + body, '', 0]}, '--check')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('feodo: missing or mismatched entry count', result.stderr)
        result = self.run_update({FEODO: [date + '45.67.89.100\n# END 1 entries\n', '', 0]})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.lists / 'malicious-ip').read_text(), '45.67.89.100:malicious\n')
        result = self.run_update({FEODO: [date + '# END 0 entries\n', '', 0],
                                  BLOCKLIST: ['45.67.89.101\n', '', 0]}, '--check')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('feodo: 0 IPv4, 0 IPv6', result.stderr)

    def test_missing_last_modified_does_not_make_an_unchanged_stale_feed_fresh(self):
        body = '45.67.89.100\n'
        outdated = 'HTTP/1.1 200 OK\nLast-Modified: Sat, 01 Jan 2000 01:00:00 GMT\n'
        result = self.run_update({BLOCKLIST: [body, outdated, 0]})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('source date expired', result.stderr)
        result = self.run_update({BLOCKLIST: [body, '', 0]})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('source date expired', result.stderr)
        self.assertFalse(self.reloaded.exists())

    def test_container_staging_failure_leaves_existing_files_intact(self):
        # A stand-in for the Docker CLI exercises the shell's staging path only.
        docker = self.work / 'bin' / 'docker'
        docker.write_text('''#!/bin/sh
case "$1" in
  inspect) printf 'true\n' ;;
  exec) shift 2; "$@" ;;
  cp)
    case "$3" in
      */ip-evidence.tsv) exit 1 ;;
    esac
    cp -- "$2" "${3#*:}"
    ;;
  *) exit 2 ;;
esac
''')
        docker.chmod(0o700)
        self.env['WAZUH_MANAGER_CONTAINER'] = 'fixture-manager'
        installed = self.lists / 'malicious-ip'
        installed.write_text('45.67.89.101:malicious\n')
        result = self.run_update({BLOCKLIST: ['45.67.89.100\n', '', 0]})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('failed to stage ip-evidence.tsv', result.stderr)
        self.assertEqual(installed.read_text(), '45.67.89.101:malicious\n')
        self.assertEqual(list(self.lists.iterdir()), [installed])
        self.assertFalse(self.reloaded.exists())

    def test_publish_failure_restores_old_lists_and_provenance(self):
        rename = self.work / 'bin' / 'mv'
        rename.write_text('''#!/bin/sh
case "$3" in
  */.threatintel.*/ip-evidence.tsv) exit 1 ;;
esac
exec /bin/mv "$@"
''')
        rename.chmod(0o700)
        self.assert_failed_update_restores_files()
        self.assertFalse(self.reloaded.exists())

    def test_failed_reload_restores_both_sources_and_compiled_lists_before_retry(self):
        self.env['FIXTURE_FAIL_RELOAD'] = '1'
        self.assert_failed_update_restores_files()
        self.assertEqual(self.reloaded.read_text(), 'reload\nreload\n')

    def assert_failed_update_restores_files(self):
        previous = {'malicious-ip': b'45.67.89.101:malicious\n', 'malicious-ip.cdb': b'compiled-v1',
                    'ip-evidence.tsv': b'previous evidence\n', 'malware-hashes': b'previous hashes\n'}
        for name, body in previous.items():
            (self.lists / name).write_bytes(body)
        result = self.run_update({BLOCKLIST: ['45.67.89.100\n', '', 0]})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('previous lists and provenance restored', result.stderr)
        self.assertEqual({path.name: path.read_bytes() for path in self.lists.iterdir()}, previous)

    def test_no_hashes_keeps_previous_hash_list(self):
        hashes = self.lists / 'malware-hashes'
        hashes.write_text(SHA256 + ':malware\n')
        result = self.run_update({BLOCKLIST: ['45.67.89.100\n', '', 0]})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(hashes.read_text(), SHA256 + ':malware\n')


if __name__ == '__main__':
    unittest.main()
