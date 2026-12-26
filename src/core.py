import ipaddress
import re
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import idna

MAX_DOMAINS = 25
MAX_LIST = 20
LABEL_RE = re.compile(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?$')
HIGH_ABUSE_TLDS = {
    'zip', 'mov', 'xyz', 'top', 'click', 'country', 'gq', 'tk', 'ml', 'cf', 'ga',
    'work', 'support', 'loan', 'rest', 'icu', 'cyou', 'buzz', 'monster',
}
SECOND_LEVEL = {'co', 'com', 'org', 'net', 'gov', 'edu', 'ac'}
CJK = {'CJK', 'HIRAGANA', 'KATAKANA', 'HANGUL', 'BOPOMOFO'}


def _normalize(raw):
    if not isinstance(raw, str):
        raise ValueError('entry must be a string')
    s = raw.strip()
    if not s:
        raise ValueError('entry is empty')
    if len(s) > 2048:
        raise ValueError('entry is longer than 2048 characters')
    if '@' in s and '://' not in s:
        raise ValueError('email addresses are not accepted; give a domain name')
    try:
        host = urlparse(s if '://' in s else '//' + s).hostname
    except ValueError:
        host = None
    if not host:
        raise ValueError('could not find a host name in the entry')
    host = host.rstrip('.')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError('IP addresses are not supported; give a domain name')
    try:
        ascii_host = idna.encode(host, uts46=True).decode('ascii')
    except (idna.IDNAError, UnicodeError) as e:
        raise ValueError('invalid domain name: ' + str(e))
    if len(ascii_host) > 253:
        raise ValueError('domain name is longer than 253 characters')
    labels = ascii_host.split('.')
    if len(labels) < 2:
        raise ValueError('domain needs at least a name and a TLD, for example example.com')
    for label in labels:
        if len(label) > 63 or not LABEL_RE.match(label):
            raise ValueError('invalid label in domain name: ' + label[:70])
    if labels[-1].isdigit():
        raise ValueError('TLD must not be all digits')
    return ascii_host


def _static_signals(ascii_host):
    labels = ascii_host.split('.')
    tld = labels[-1]
    uni_labels = idna.decode(ascii_host).split('.')
    sig = []
    if any(lb.startswith('xn--') for lb in labels):
        sig.append(('idn_punycode', 15))
    for lb in uni_labels:
        scripts = set()
        for ch in lb:
            if ch.isalpha():
                s = unicodedata.name(ch, 'UNKNOWN').split(' ')[0]
                scripts.add('CJK' if s in CJK else s)
        if len(scripts) > 1:
            sig.append(('mixed_script', 25))
            break
    if tld in HIGH_ABUSE_TLDS:
        sig.append(('high_abuse_tld', 15))
    idx = -2
    if len(labels) >= 3 and len(tld) == 2 and labels[-2] in SECOND_LEVEL:
        idx = -3
    reg = uni_labels[idx] if len(uni_labels) >= -idx else uni_labels[0]
    if reg.count('-') >= 3:
        sig.append(('many_hyphens', 10))
    if sum(c.isdigit() for c in reg) >= 4:
        sig.append(('many_digits', 10))
    if len(ascii_host) > 40:
        sig.append(('very_long_domain', 10))
    if len(labels) >= 5:
        sig.append(('deep_subdomains', 10))
    return sig


def _make_resolver():
    try:
        res = dns.resolver.Resolver()
    except dns.resolver.NoResolverConfiguration:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = ['1.1.1.1', '8.8.8.8']
    res.timeout = 3
    res.lifetime = 4
    return res


def _query(res, name, rtype):
    try:
        ans = res.resolve(name, rtype, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return 'nxdomain', []
    except dns.resolver.NoAnswer:
        return 'ok', []
    except dns.exception.DNSException as e:
        return 'error', type(e).__name__
    except Exception as e:
        return 'error', type(e).__name__
    if ans.rrset is None:
        return 'ok', []
    return 'ok', list(ans)


def _txt(rdata):
    return [b''.join(r.strings).decode('utf-8', 'replace') for r in rdata]


def _dns_info(host):
    res = _make_resolver()
    out = {'status': 'ok', 'error': None, 'errors': 0}
    plan = [('a', host, 'A'), ('aaaa', host, 'AAAA'), ('mx', host, 'MX'), ('ns', host, 'NS'),
            ('txt', host, 'TXT'), ('caa', host, 'CAA'), ('dmarc', '_dmarc.' + host, 'TXT')]
    raw = {}
    for key, name, rtype in plan:
        state, rdata = _query(res, name, rtype)
        if state == 'nxdomain':
            if key == 'a':
                out['status'] = 'not_found'
                return out
            rdata = []
        elif state == 'error':
            if key == 'a':
                out['status'] = 'dns_error'
                out['error'] = 'DNS lookup failed: ' + str(rdata)
                return out
            out['errors'] += 1
            rdata = []
        raw[key] = rdata
    out['a'] = [r.to_text() for r in raw['a']][:MAX_LIST]
    out['aaaa'] = [r.to_text() for r in raw['aaaa']][:MAX_LIST]
    out['mx'] = [str(r.preference) + ' ' + str(r.exchange).rstrip('.') for r in raw['mx']][:MAX_LIST]
    out['ns'] = sorted(str(r.target).rstrip('.') for r in raw['ns'])[:MAX_LIST]
    txts = _txt(raw['txt'])
    out['hasSpf'] = any(t.lower().startswith('v=spf1') for t in txts)
    dmarc = [t for t in _txt(raw['dmarc']) if t.lower().startswith('v=dmarc1')]
    out['hasDmarc'] = bool(dmarc)
    policy = None
    if dmarc:
        m = re.search(r'(?:^|;)\s*p\s*=\s*([A-Za-z]+)', dmarc[0])
        policy = m.group(1).lower() if m else None
    out['dmarcPolicy'] = policy
    out['hasCaa'] = len(raw['caa']) > 0
    return out


def _level(score):
    if score < 25:
        return 'low'
    if score < 50:
        return 'medium'
    return 'high'


def _check(args):
    raw, check_dns = args
    row = {
        'domain': raw if isinstance(raw, str) else str(raw),
        'normalizedDomain': None,
        'status': 'ok',
        'dnsChecked': False,
        'aRecords': [],
        'aaaaRecords': [],
        'mxRecords': [],
        'nsRecords': [],
        'hasSpf': None,
        'hasDmarc': None,
        'dmarcPolicy': None,
        'hasCaa': None,
        'riskScore': None,
        'riskLevel': 'unknown',
        'riskSignals': [],
        'summary': '',
        'error': None,
    }
    try:
        host = _normalize(raw)
    except ValueError as e:
        row['status'] = 'invalid_input'
        row['error'] = str(e)
        row['summary'] = 'Invalid input: ' + str(e)
        return row
    row['normalizedDomain'] = host
    signals = _static_signals(host)
    if check_dns:
        info = _dns_info(host)
        row['dnsChecked'] = True
        row['status'] = info['status']
        row['error'] = info['error']
        if info['status'] == 'not_found':
            signals.append(('does_not_resolve', 70))
        elif info['status'] == 'ok':
            row['aRecords'] = info['a']
            row['aaaaRecords'] = info['aaaa']
            row['mxRecords'] = info['mx']
            row['nsRecords'] = info['ns']
            row['hasSpf'] = info['hasSpf']
            row['hasDmarc'] = info['hasDmarc']
            row['dmarcPolicy'] = info['dmarcPolicy']
            row['hasCaa'] = info['hasCaa']
            has_mail = any(not m.endswith(' .') and not m.endswith(' ') for m in info['mx'])
            if not info['a'] and not info['aaaa'] and not has_mail:
                signals.append(('no_address_or_mail_records', 25))
            if has_mail and not info['hasSpf']:
                signals.append(('mail_without_spf', 10))
            if has_mail and not info['hasDmarc']:
                signals.append(('mail_without_dmarc', 10))
    score = min(100, sum(p for _, p in signals))
    row['riskScore'] = score
    row['riskLevel'] = _level(score)
    row['riskSignals'] = [c for c, _ in signals]
    codes = ', '.join(row['riskSignals']) or 'no risk signals found'
    row['summary'] = row['riskLevel'].capitalize() + ' risk (' + str(score) + '/100): ' + codes
    if row['status'] == 'dns_error':
        row['summary'] += ' [DNS lookup failed, score uses offline checks only]'
    return row


def run(data: dict) -> list[dict]:
    if not isinstance(data, dict):
        raise ValueError('input must be an object')
    domains = data.get('domains')
    if not isinstance(domains, list) or not domains:
        raise ValueError('domains must be a non-empty list of strings')
    if len(domains) > MAX_DOMAINS:
        raise ValueError('domains has more than ' + str(MAX_DOMAINS) + ' entries')
    check_dns = data.get('checkDns', True)
    if not isinstance(check_dns, bool):
        raise ValueError('checkDns must be true or false')
    jobs = [(d, check_dns) for d in domains]
    if check_dns:
        with ThreadPoolExecutor(max_workers=8) as ex:
            return list(ex.map(_check, jobs))
    return [_check(j) for j in jobs]
