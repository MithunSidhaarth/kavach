"""Passive phishing-URL feature extraction - runtime version (stdlib only).

Computes the validated subset of the Hannousse & Yahiouche (2021) phishing-URL
feature schema (arXiv:2010.12847, dataset: pirocheto/phishing-url, CC-BY-4.0).

Only features whose implementation was empirically validated against the
dataset's own precomputed columns (agreement >= 95% on its URLs) are kept.
Noisy/unreproducible columns (ip, nb_com, https_token, nb_subdomains,
char_repeat, prefix_suffix, random_domain, shortening_service,
abnormal_subdomain, phish_hints, brand_*) and all page/external features are
excluded from the model; brand/keyword patterns are captured by the companion
char-level URL model instead.
"""
import re
import os
from urllib.parse import urlparse

_DIR = os.path.dirname(os.path.abspath(__file__))

_exact = None
_wild = None
_exc = None


def _load_psl(path=None):
    global _exact, _wild, _exc
    if _exact is not None:
        return
    path = path or os.path.join(_DIR, 'public_suffixes.txt')
    exact, wild, exc = set(), set(), set()
    with open(path, encoding='utf-8') as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            if s.startswith('!'):
                exc.add(s[1:])
            elif s.startswith('*.'):
                wild.add(s[2:])
            else:
                exact.add(s)
    _exact, _wild, _exc = exact, wild, exc


def split_host(host):
    """Return (subdomain, domain, suffix) using the bundled public suffix list."""
    _load_psl()
    host = (host or '').lower().strip('.')
    if not host:
        return '', '', ''
    labels = host.split('.')
    # longest matching public suffix
    best = 0
    for i in range(len(labels)):
        cand = '.'.join(labels[i:])
        if cand in _exc:
            # exception: suffix is one label shorter
            best = max(best, len(labels) - i - 1)
            continue
        if cand in _exact:
            best = max(best, len(labels) - i)
        elif len(labels) - i >= 2:
            parent = '.'.join(labels[i + 1:])
            if parent in _wild:
                best = max(best, len(labels) - i)
    if best == 0:
        best = 1 if len(labels) > 1 else 0
    suffix = '.'.join(labels[len(labels) - best:]) if best else ''
    rest = labels[:len(labels) - best]
    domain = rest[-1] if rest else ''
    sub = '.'.join(rest[:-1]) if len(rest) > 1 else ''
    return sub, domain, suffix


SUSPICIOUS_TLDS = frozenset(
    'tk ml ga cf gq zip mov xyz top club work support country kim link click '
    'loan men stream download racing win bid webcam review date party trade '
    'accountant science cricket faith vip icu cam rest monster beauty hair '
    'quest lol mom boats autos yachts homes motorcycles cfd sbs bond cyou'
    .split())

_tok = re.compile(r'[^a-zA-Z0-9]+')


def _tokens(s):
    return [x for x in _tok.split(s) if x]


def _stats(ws):
    if not ws:
        return 0, 0, 0.0
    L = [len(w) for w in ws]
    return min(L), max(L), sum(L) / len(L)


FEATURES = [
    'length_url', 'length_hostname', 'nb_dots', 'nb_hyphens', 'nb_at',
    'nb_qm', 'nb_and', 'nb_or', 'nb_eq', 'nb_underscore', 'nb_tilde',
    'nb_percent', 'nb_slash', 'nb_star', 'nb_colon', 'nb_comma',
    'nb_semicolumn', 'nb_dollar', 'nb_space', 'nb_www', 'nb_dslash',
    'http_in_path', 'ratio_digits_url', 'ratio_digits_host', 'punycode',
    'port', 'tld_in_subdomain', 'suspecious_tld',
    'length_words_raw', 'shortest_words_raw', 'longest_words_raw',
    'avg_words_raw', 'shortest_word_host', 'longest_word_host',
    'avg_word_host', 'shortest_word_path', 'longest_word_path',
    'avg_word_path',
]


def extract_features(url):
    """Validated URL-lexical features, ordered per FEATURES."""
    raw = url if isinstance(url, str) else ''
    parse_in = raw if '://' in raw else 'http://' + raw
    try:
        p = urlparse(parse_in)
    except Exception:
        p = urlparse('http://x.invalid')
    host = (p.hostname or '').lower()
    path_q = (p.path or '') + ('?' + p.query if p.query else '')
    sub, domain, suffix = split_host(host)
    tld = suffix.split('.')[0] if suffix else ''

    f = {}
    f['length_url'] = len(raw)
    f['length_hostname'] = len(host)
    for ch, name in [('.', 'nb_dots'), ('-', 'nb_hyphens'), ('@', 'nb_at'),
                     ('?', 'nb_qm'), ('&', 'nb_and'), ('|', 'nb_or'),
                     ('=', 'nb_eq'), ('_', 'nb_underscore'), ('~', 'nb_tilde'),
                     ('%', 'nb_percent'), ('/', 'nb_slash'), ('*', 'nb_star'),
                     (':', 'nb_colon'), (',', 'nb_comma'), (';', 'nb_semicolumn'),
                     ('$', 'nb_dollar'), (' ', 'nb_space')]:
        f[name] = raw.count(ch)
    f['nb_www'] = host.count('www')
    f['nb_dslash'] = max(0, raw.count('//') - 1)
    f['http_in_path'] = 1 if 'http' in path_q.lower() else 0
    f['ratio_digits_url'] = sum(c.isdigit() for c in raw) / max(1, len(raw))
    f['ratio_digits_host'] = sum(c.isdigit() for c in host) / max(1, len(host))
    f['punycode'] = 1 if 'xn--' in host else 0
    try:
        port = p.port
    except ValueError:
        port = None
    f['port'] = 1 if port not in (None, 80, 443) else 0
    f['tld_in_subdomain'] = 1 if (tld and tld in sub.split('.')) else 0
    f['suspecious_tld'] = 1 if suffix.split('.')[-1] in SUSPICIOUS_TLDS else 0

    host_words = _tokens((sub + '.' + domain) if sub else domain)
    path_words = _tokens(path_q)
    raw_words = host_words + path_words
    f['length_words_raw'] = len(raw_words)
    s, l, a = _stats(raw_words)
    f['shortest_words_raw'], f['longest_words_raw'], f['avg_words_raw'] = s, l, a
    s, l, a = _stats(host_words)
    f['shortest_word_host'], f['longest_word_host'], f['avg_word_host'] = s, l, a
    s, l, a = _stats(path_words)
    f['shortest_word_path'], f['longest_word_path'], f['avg_word_path'] = s, l, a
    return [f[k] for k in FEATURES]
