#!/usr/bin/env python3
"""Validate feeds and stage inputs for the Wazuh updater."""

import argparse
import csv
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


# Source categories describe what the feed reports, not the verdict of a rule.
PUBLIC_FEEDS = (
    ('blocklist-de', 'reputation', 'https://lists.blocklist.de/lists/all.txt'),
    ('emergingthreats', 'compromised_host', 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt'),
    ('ipsum', 'reputation', 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt'),
    ('feodo', 'botnet_cc', 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt'),
    ('cins', 'reputation', 'https://cinsscore.com/list/ci-badguys.txt'),
    ('greensnow', 'reputation', 'https://blocklist.greensnow.co/greensnow.txt'),
)
MAX_BYTES = 32 * 1024 * 1024
MAX_AGE = 7 * 86400


def download(url, work, timeout, user_agent):
    headers, payload = work/'headers', work/'payload'
    result = subprocess.run(
        ['curl', '--disable', '--fail', '--silent', '--max-time', str(timeout),
         '--max-filesize', str(MAX_BYTES), '--user-agent', user_agent,
         '--dump-header', str(headers), '--output', str(payload), '--write-out', '%{http_code}', url],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout + 5)
    if result.returncode or result.stdout != '200':
        raise ValueError('download failed')
    # A proxy can prepend its CONNECT response. Use headers from the final response.
    return read_body(payload), headers.read_text(encoding='latin-1').strip().rsplit('\n\n', 1)[-1]


def read_body(path):
    with path.open('rb') as stream:
        body = stream.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError('feed exceeds 32 MiB')
    try:
        return body.decode('utf-8-sig')
    except UnicodeError:
        raise ValueError('feed is not UTF-8') from None


def updated_at(body, headers):
    declared = re.search(r'^#[ \t]*Last updated:[ \t]*(.*)$', body, re.I | re.M)
    modified = re.search(r'^Last-Modified:[ \t]*(.*)$', headers, re.I | re.M)
    try:
        if declared:
            date = datetime.strptime(declared[1].strip().rstrip('#').strip(), '%Y-%m-%d %H:%M:%S UTC')
            return date.replace(tzinfo=timezone.utc).timestamp()
        if modified:
            date = parsedate_to_datetime(modified[1])
            if date.tzinfo is None:
                raise ValueError('missing timezone')
            return date.timestamp()
    except (ValueError, OverflowError) as error:
        raise ValueError('invalid feed date') from error
    return None


def public_ip(value):
    if '%' in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if not address.is_global or address.is_multicast or address.is_reserved:
        return None
    if address.version == 6 and (address.ipv4_mapped or address.is_site_local):
        return None
    return str(address)


def indicators(body, source, category):
    """Return IP evidence tuples and SHA-256 values from the expected columns."""
    lines = (line.strip() for line in body.splitlines() if line.strip() and not line.lstrip().startswith('#'))
    evidence, hashes = set(), set()
    if category is not None:
        for line in lines:
            line = line.split('#', 1)[0].strip()
            if source == 'ipsum' and re.fullmatch(r'\S+\s+[0-9]+', line):
                line = line.split()[0]
            ip = public_ip(line)
            if ip:
                evidence.add((ip, source, category, ''))
            elif source == 'feodo':
                raise ValueError('invalid Feodo address')
        return evidence, hashes

    # The local file uses a small provider-neutral schema. Validate metadata so
    # the TSV remains unambiguous and arbitrary feed text never enters alerts.
    rows = csv.DictReader(lines, strict=True)
    if rows.fieldnames != ['type', 'value', 'source', 'category']:
        raise ValueError('invalid local CSV header')
    for row in rows:
        if None in row or None in row.values():
            raise ValueError('invalid local CSV row')
        kind, value, source, category = (row[key].strip() for key in rows.fieldnames)
        if not all(re.fullmatch(r'[A-Za-z0-9._-]{1,48}', part) for part in (source, category)):
            continue
        category = category.lower()
        if kind == 'sha256' and re.fullmatch(r'[a-fA-F0-9]{64}', value):
            hashes.add(value.lower())
        port = ''
        if kind == 'ip:port':
            endpoint = re.fullmatch(r'(?:\[([a-fA-F0-9.]*:[a-fA-F0-9:.]+)\]|([0-9.]+)):([0-9]{1,5})', value)
            if not endpoint or not 1 <= int(endpoint[3]) <= 65535:
                continue
            value, port = endpoint[1] or endpoint[2], str(int(endpoint[3]))
        if kind in ('ip', 'ip:port') and (ip := public_ip(value)):
            evidence.add((ip, source, category, port))
    return evidence, hashes


def read_state(path):
    try:
        raw = path.read_text(encoding='utf-8')
    except FileNotFoundError:
        return {}
    state = json.loads(raw)
    if not isinstance(state, dict) or any(
            not isinstance(item, dict) or not re.fullmatch(r'[a-f0-9]{64}', str(item.get('digest')))
            or type(item.get('changed_at')) not in (int, float) or not math.isfinite(item['changed_at'])
            or ('updated_at' in item and (type(item['updated_at']) not in (int, float)
                                         or not math.isfinite(item['updated_at'])))
            for item in state.values()):
        raise ValueError('invalid feed state')
    return state


def collect(args):
    now = time.time()
    state = read_state(args.state_file)
    evidence, hashes = set(), set()
    feeds = list(PUBLIC_FEEDS)
    if args.local_feed:
        feeds.append(('local', None, None))
    for source, category, url in feeds:
        try:
            if url:
                body, headers = download(url, args.work, args.timeout, args.user_agent)
            else:
                body, headers = read_body(args.local_feed), ''
            if re.search(r'<(?:html|!doctype|body)\b', body, re.I):
                raise ValueError('HTML response')
            feed_evidence, feed_hashes = indicators(body, source, category)
            digest = hashlib.sha256(body.encode()).hexdigest()
            previous = state.get(source, {})
            same_content = digest == previous.get('digest')
            changed = previous['changed_at'] if same_content else now
            updated = updated_at(body, headers)
            if updated is None and same_content:
                updated = previous.get('updated_at')
            if updated is not None and updated > now + 86400:
                raise ValueError('feed date is in the future')
            empty = False
            if source == 'feodo':
                footer = body.rstrip().rsplit('\n', 1)[-1].strip()
                count = re.fullmatch(r'#[ \t]*END[ \t]+([0-9]{1,9})[ \t]+entries', footer, re.I)
                if not count or int(count[1]) != len(feed_evidence):
                    raise ValueError('missing or mismatched entry count')
                empty = updated is not None and int(count[1]) == 0
            if not feed_evidence and not feed_hashes and not empty:
                raise ValueError('no valid indicators')
            state[source] = {'digest': digest, 'changed_at': changed}
            if updated is not None:
                state[source]['updated_at'] = updated
            if updated is not None and now - updated > MAX_AGE:
                raise ValueError('source date expired')
            if updated is None and now - changed > MAX_AGE:
                raise ValueError('undated content unchanged for over seven days')
        except (OSError, subprocess.SubprocessError):
            print(f'WARN: {source}: download failed' if url else f'WARN: {source}: unable to read local feed',
                  file=sys.stderr)
        except (ValueError, csv.Error) as error:
            print(f'WARN: {source}: {error}', file=sys.stderr)
        else:
            evidence.update(feed_evidence)
            hashes.update(feed_hashes)
            ips = {row[0] for row in feed_evidence}
            ipv6 = sum(':' in ip for ip in ips)
            ipv4 = len(ips) - ipv6
            freshness = 'dated' if updated is not None else 'undated'
            print(f'{source}: {ipv4} IPv4, {ipv6} IPv6, {len(feed_hashes)} SHA-256 ({freshness})', file=sys.stderr)

    # Stock Wazuh rules match the address alone. Endpoint rows are deliberate
    # evidence only and must not turn a single port into an address match.
    ip_keys = {ip for ip, _, _, port in evidence if not port}
    with (args.work/'malicious-ip').open('w', encoding='utf-8') as output:
        for ip in sorted(ip_keys):
            key = f'"{ip}"' if ':' in ip else ip
            output.write(f'{key}:malicious\n')
    (args.work/'malware-hashes').write_text(''.join(f'{value}:malware\n' for value in sorted(hashes)), encoding='utf-8')
    with (args.work/'ip-evidence.tsv').open('w', encoding='utf-8') as output:
        output.write('ip\tsource\tcategory\tport\n')
        for row in sorted(evidence):
            output.write('\t'.join(row) + '\n')

    if not args.check:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=args.state_file.parent, delete=False) as output:
            temporary = Path(output.name)
            try:
                json.dump(state, output, sort_keys=True)
                output.flush()
                temporary.replace(args.state_file)
            finally:
                temporary.unlink(missing_ok=True)
    return len(ip_keys), len(hashes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('state_file', type=Path)
    parser.add_argument('timeout', type=int)
    parser.add_argument('user_agent')
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--local-feed', type=Path)
    args = parser.parse_args()
    try:
        print(*collect(args))
    except (OSError, ValueError, OverflowError) as error:
        parser.exit(1, f'ERROR: cannot prepare feed candidates: {error}\n')


if __name__ == '__main__':
    main()
