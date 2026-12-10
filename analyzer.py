
"""analyzer.py: reads an email and lists the signs that it may be phishing, with a risk score.

It never opens a link or an attachment: it only reads the email file.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

TRUSTED_SERVER = 'mx.inbox.example'

KNOWN_DOMAINS = {
    'kestrelbank.example': 'Kestrel Bank',
    'parcelo.example': 'Parcelo',
    'cloudvault.example': 'CloudVault',
    'university.example': 'Greenfield University',
}

FREE_MAIL = {
    'freemail.test', 'gmail.com', 'outlook.com', 'hotmail.com',
    'yahoo.com', 'proton.me', 'rediffmail.com'
}

SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'ow.ly',
    'cutt.ly', 'rb.gy', 'tinylink.example'
}

TWO_PART_SUFFIXES = {
    'co.in', 'ac.in', 'gov.in', 'org.in', 'net.in',
    'edu.in', 'co.uk', 'ac.uk', 'com.au'
}

LOOK_ALIKE = {
    '0': 'o', '1': 'l', '3': 'e', '5': 's',
    '@': 'a', '$': 's', '|': 'l',
    chr(0x430): 'a', chr(0x435): 'e',
    chr(0x43E): 'o', chr(0x440): 'p',
    chr(0x441): 'c', chr(0x445): 'x',
    chr(0x456): 'i'
}

RISKY_EXTENSIONS = {
    '.exe', '.scr', '.com', '.bat', '.cmd', '.js',
    '.vbs', '.ps1', '.hta', '.html', '.htm', '.iso',
    '.img', '.lnk', '.jar', '.msi'
}

POINTS = {
    'spf fail': 20,
    'spf softfail': 10,
    'spf none': 5,
    'dkim fail': 20,
    'dkim none': 5,
    'dmarc fail': 25,
    'reply elsewhere': 15,
    'bounce elsewhere': 5,
    'name mismatch': 20,
    'free mail title': 15,
    'look-alike sender': 30,
    'link mismatch': 25,
    'ip link': 20,
    'shortener': 10,
    'punycode': 20,
    'look-alike link': 30,
    'http link': 5,
    'urgent': 15,
    'asks': 20,
    'generic greeting': 5,
    'risky attachment': 25,
}

LEVELS = [
    (80, 'Very high'),
    (50, 'High'),
    (20, 'Medium'),
    (0, 'Low')
]

URGENT = [
    r'within (?:\d+ hours?|the hour)',
    r'immediately',
    r'urgent(?:ly)?',
    r'\bact now',
    r'final notice',
    r'will be (?:suspended|deleted|closed|blocked|returned)',
    r'unusual (?:sign-in|activity)',
    r'legal action',
    r'late fee'
]

ASKS = [
    r'(?:enter|confirm|type|update) your (?:password|pin|card|bank)',
    r'(?:share|send|enter|tell us) (?:the|your|this) (?:otp|one-time code|code|pin)',
    r'the otp we send',
    r'verify your account',
    r'(?:pay|clear) the (?:fee|charge|amount)',
    r'gift cards?',
    r'send me the codes',
    r'open the attach(?:ed|ment)',
    r'keep this (?:confidential|between us)'
]

GREETING = (
    r'\bdear (?:customer|user|member|client|account holder|sir|madam|valued customer)\b'
)

TITLES = r'\b(?:principal|director|dean|ceo|cfo|manager|head|professor|hr)\b'


@dataclass
class Sender:
    """Who the email says it is from."""
    name: str
    address: str
    domain: str
    reply_domain: str
    return_domain: str


@dataclass
class Link:
    """A link's visible text and actual destination."""
    text: str
    href: str


@dataclass
class Finding:
    """A detected phishing sign."""
    sign: str
    message: str
    evidence: str = ''

    @property
    def points(self) -> int:
        return POINTS[self.sign]


@dataclass
class Analysis:
    file: str
    subject: str
    sender: Sender
    auth: dict
    route: list[str]
    links: list[Link]
    attachments: list[str]
    findings: list[Finding]
    score: int
    level: str


# Reading an email

def read_email(path) -> EmailMessage:
    with open(path, 'rb') as f:
        return BytesParser(policy=policy.default).parse(f)


def body_text(msg: EmailMessage) -> str:
    """Get the plain text of an email or remove HTML tags."""
    part = msg.get_body(preferencelist=('plain', 'html'))

    if part is None:
        return ''

    text = part.get_content()

    if part.get_content_type() == 'text/html':
        text = re.sub(r'<[^>]+>', ' ', text)

    return text


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self._href = dict(attrs).get('href') or ''
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == 'a' and self._href is not None:
            text = ' '.join(''.join(self._text).split())
            self.found.append(Link(text, self._href.strip()))
            self._href = None


def links(msg: EmailMessage) -> list[Link]:
    """Extract links from HTML and plain-text email parts."""
    found = []

    html = msg.get_body(preferencelist=('html',))

    if html is not None:
        parser = _Anchors()
        parser.feed(html.get_content())
        found += parser.found

    plain = msg.get_body(preferencelist=('plain',))

    if plain is not None:
        for url in re.findall(r'https?://[^\s<>"]+', plain.get_content()):
            url = url.rstrip('.,;:!?)')

            if all(url != link.href for link in found):
                found.append(Link(url, url))

    return found


def attachments(msg: EmailMessage) -> list[str]:
    return [
        part.get_filename() or '(no name)'
        for part in msg.iter_attachments()
    ]


def route(msg: EmailMessage) -> list[str]:
    """Read the route from Received headers."""
    hops = []

    for header in reversed(msg.get_all('Received', [])):
        text = ' '.join(str(header).split())

        sent = re.search(r'from (\S+)', text)
        ip = re.search(r'\[([0-9a-fA-F.:]+)\]', text)
        by = re.search(r'by (\S+)', text)

        hops.append(
            f'{sent.group(1) if sent else "?"} '
            f'[{ip.group(1) if ip else "?"}] -> '
            f'{by.group(1) if by else "?"}'
        )

    return hops


# Domain functions

def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or '').lower()
    except ValueError:
        return ''


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    """Find the registered domain."""
    host = host.lower().rstrip('.')

    if is_ip(host):
        return host

    labels = host.split('.')

    keep = 3 if '.'.join(labels[-2:]) in TWO_PART_SUFFIXES else 2

    return '.'.join(labels[-keep:])


def shown_host(text: str) -> str:
    """Find a web address shown in link text."""
    match = re.search(
        r'(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/:\s.,;!?)]|$)',
        text.lower()
    )

    return match.group(1) if match else ''


def edit_distance(a: str, b: str) -> int:
    """Calculate the number of character edits between two strings."""
    previous = list(range(len(b) + 1))

    for i, ca in enumerate(a, 1):
        current = [i]

        for j, cb in enumerate(b, 1):
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + (ca != cb)
                )
            )

        previous = current

    return previous[-1]


def skeleton(text: str) -> str:
    """Replace characters that look similar."""
    text = ''.join(
        LOOK_ALIKE.get(ch, ch)
        for ch in text.lower()
    )

    return text.replace('rn', 'm').replace('vv', 'w')


def decode_punycode(host: str) -> str:
    """Decode punycode domain labels."""
    labels = []

    for label in host.split('.'):
        try:
            if label.startswith('xn--'):
                labels.append(label.encode('ascii').decode('idna'))
            else:
                labels.append(label)

        except (UnicodeError, ValueError):
            labels.append(label)

    return '.'.join(labels)


# TODO 1: Sender information

def sender(msg: EmailMessage) -> Sender:
    """Read sender, Reply-To and Return-Path information."""
    name = ''
    address = ''
    domain = ''
    reply_domain = ''
    return_domain = ''

    from_header = msg['From']

    if from_header and from_header.addresses:
        info = from_header.addresses[0]
        name = info.display_name or ''
        address = info.addr_spec.lower()
        domain = (info.domain or '').lower()

    reply_header = msg['Reply-To']

    if reply_header and reply_header.addresses:
        reply_address = reply_header.addresses[0].addr_spec.lower()

        if '@' in reply_address:
            reply_domain = reply_address.rsplit('@', 1)[1].lower()

    return_header = msg.get('Return-Path', '')
    return_address = parseaddr(str(return_header))[1].lower()

    if '@' in return_address:
        return_domain = return_address.rsplit('@', 1)[1].lower()

    return Sender(name, address, domain, reply_domain, return_domain)


# TODO 2: SPF, DKIM and DMARC

def auth_results(
    msg: EmailMessage,
    trusted: str = TRUSTED_SERVER
) -> dict[str, str]:
    """Read authentication results only from the trusted server."""
    results = {
        'spf': 'none',
        'dkim': 'none',
        'dmarc': 'none'
    }

    headers = msg.get_all('Authentication-Results', [])

    for header in headers:
        parts = str(header).split(';', 1)
        server = parts[0].strip().lower()

        if server != trusted.lower():
            continue

        if len(parts) < 2:
            continue

        result_text = parts[1].lower()

        for method in ('spf', 'dkim', 'dmarc'):
            match = re.search(
                rf'\b{method}\s*=\s*([a-z]+)',
                result_text
            )

            if match:
                results[method] = match.group(1)

        break

    return results


# TODO 3: Look-alike domain detection

def lookalike(domain: str) -> str:
    """Find the known domain that a suspicious domain imitates."""
    if not domain:
        return ''

    domain = decode_punycode(domain.lower().rstrip('.'))

    # Check the complete domain as well as its registered domain.
    for known in KNOWN_DOMAINS:

        # The genuine domain and its subdomains are safe.
        if domain == known or domain.endswith('.' + known):
            continue

        # Detect a known brand followed by extra domain labels.
        if domain.startswith(known + '.'):
            return known

        registered = registered_domain(domain)

        if registered == known:
            continue

        if skeleton(registered) == skeleton(known):
            return known

        if edit_distance(registered, known) == 1:
            return known

        brand_name = known.split('.')[0]
        candidate_name = registered.split('.')[0]

        if brand_name in domain:
            return known

        if edit_distance(candidate_name, brand_name) == 1:
            return known

    return ''


# Header findings

AUTH_MESSAGES = {
    'spf fail': 'SPF failed: this server may not send for the domain',
    'spf softfail': 'SPF soft-failed: this server probably may not send for the domain',
    'spf none': 'No SPF result: the domain lists no servers that may send for it',
    'dkim fail': 'DKIM failed: the signature does not match, so it may have been changed',
    'dkim none': 'No DKIM signature: nothing proves which domain sent it',
    'dmarc fail': 'DMARC failed: neither SPF nor DKIM passed for the From domain',
}


def header_findings(s: Sender, auth: dict) -> list[Finding]:
    found = []

    for method in ('spf', 'dkim', 'dmarc'):
        sign = f'{method} {auth.get(method, "none")}'

        if sign in AUTH_MESSAGES:
            found.append(
                Finding(
                    sign,
                    AUTH_MESSAGES[sign],
                    f'{method}={auth.get(method, "none")}'
                )
            )

    mine = registered_domain(s.domain)

    if s.reply_domain and registered_domain(s.reply_domain) != mine:
        found.append(
            Finding(
                'reply elsewhere',
                f'Replies go to another domain: {s.reply_domain}',
                s.reply_domain
            )
        )

    if s.return_domain and registered_domain(s.return_domain) != mine:
        found.append(
            Finding(
                'bounce elsewhere',
                f'Bounces go to another domain: {s.return_domain}',
                s.return_domain
            )
        )

    known = lookalike(s.domain)

    if known:
        found.append(
            Finding(
                'look-alike sender',
                f"The sender's domain imitates {known}",
                s.address
            )
        )

    for domain, brand in KNOWN_DOMAINS.items():
        if brand.lower() in s.name.lower() and mine not in KNOWN_DOMAINS:
            found.append(
                Finding(
                    'name mismatch',
                    f'Uses the name {brand}, but comes from another domain',
                    s.name
                )
            )
            break

    else:
        shown = re.search(
            r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+',
            s.name
        )

        if shown and shown.group(0).lower() != s.address:
            found.append(
                Finding(
                    'name mismatch',
                    f'The name shows another address: {shown.group(0)}',
                    s.name
                )
            )

    if re.search(TITLES, s.name, re.IGNORECASE) and mine in FREE_MAIL:
        found.append(
            Finding(
                'free mail title',
                f'"{s.name}" uses a free email service',
                s.address
            )
        )

    return found


# TODO 4: Suspicious links

def link_findings(found_links: list[Link]) -> list[Finding]:
    """Find suspicious signs in email links."""
    found = []
    seen = set()

    for link in found_links:
        href = link.href.strip()

        if not href:
            continue

        host = host_of(href)

        if not host:
            continue

        checks = []
        visible_host = shown_host(link.text)

        if visible_host:
            visible_domain = registered_domain(visible_host)
            actual_domain = registered_domain(host)

            if visible_domain != actual_domain:
                checks.append((
                    'link mismatch',
                    f'Link shows {visible_host} but goes to {host}'
                ))

        if is_ip(host):
            checks.append((
                'ip link',
                f'Link goes to an IP address: {host}'
            ))

        if host in SHORTENERS:
            checks.append((
                'shortener',
                f'Link uses a URL shortener: {host}'
            ))

        if any(label.startswith('xn--') for label in host.split('.')):
            checks.append((
                'punycode',
                f'Link uses a punycode domain: {host}'
            ))

        known = lookalike(host)

        if known:
            checks.append((
                'look-alike link',
                f'Link domain {host} imitates {known}'
            ))

        if href.lower().startswith('http://'):
            checks.append((
                'http link',
                f'Link is not encrypted (HTTP): {host}'
            ))

        for sign, message in checks:
            key = (sign, message)

            if key not in seen:
                found.append(Finding(sign, message, href))
                seen.add(key)

    return found


# TODO 5: Phishing wording

def lure_findings(subject: str, text: str) -> list[Finding]:
    """Find urgent wording and requests for sensitive information."""
    combined = ' '.join((subject + ' ' + text).split()).lower()
    found = []

    def get_matches(patterns):
        matches = []

        for pattern in patterns:
            for match in re.finditer(pattern, combined):
                start = match.start()
                previous = combined[max(0, start - 20):start]

                if re.search(r"\b(?:not|never)\b|n't", previous):
                    continue

                phrase = match.group(0)

                if phrase not in matches:
                    matches.append(phrase)

        return matches

    urgent_matches = get_matches(URGENT)

    if urgent_matches:
        found.append(
            Finding(
                'urgent',
                'It pushes you to act fast',
                ', '.join(urgent_matches)
            )
        )

    asks_matches = get_matches(ASKS)

    if asks_matches:
        found.append(
            Finding(
                'asks',
                'It asks for a password, a code, a payment or a secret',
                ', '.join(asks_matches)
            )
        )

    greeting_matches = get_matches([GREETING])

    if greeting_matches:
        found.append(
            Finding(
                'generic greeting',
                'It does not greet you by name',
                ', '.join(greeting_matches)
            )
        )

    return found


# Attachment findings

def attachment_findings(names: list[str]) -> list[Finding]:
    found = []

    for name in names:
        lower = name.lower()
        ext = Path(lower).suffix

        if ext in RISKY_EXTENSIONS and len(Path(lower).suffixes) > 1:
            found.append(
                Finding(
                    'risky attachment',
                    f'A double extension hides the real file type: {name}',
                    name
                )
            )

        elif ext in RISKY_EXTENSIONS:
            found.append(
                Finding(
                    'risky attachment',
                    f'An attachment can run as a program or a web page: {name}',
                    name
                )
            )

    return found


# TODO 6: Risk score

def risk(findings: list[Finding]) -> tuple[int, str]:
    """Calculate the total risk score and its level."""
    total = 0
    unique_signs = set()

    for finding in findings:
        if finding.sign not in unique_signs:
            total += POINTS[finding.sign]
            unique_signs.add(finding.sign)

    score = min(total, 100)

    for minimum, level in LEVELS:
        if score >= minimum:
            return score, level

    return 0, 'Low'


# Everything together

def analyse(path) -> Analysis:
    """Analyse an email and return its findings and risk score."""
    msg = read_email(path)
    subject = str(msg['Subject'] or '')

    s = sender(msg)
    auth = auth_results(msg)

    found_links = links(msg)
    names = attachments(msg)

    findings = (
        header_findings(s, auth)
        + link_findings(found_links)
        + lure_findings(subject, body_text(msg))
        + attachment_findings(names)
    )

    findings.sort(key=lambda f: -f.points)

    score, level = risk(findings)

    return Analysis(
        Path(path).name,
        subject,
        s,
        auth,
        route(msg),
        found_links,
        names,
        findings,
        score,
        level
    )
