"""Network guard: the only place that decides whether a target host may be contacted.

Rules (SSRF protection): http/https only, ports 80/443 only, no credentials in the URL,
no IP literals, no localhost/internal names, every resolved address must be globally routable,
and the connection is made to the address we validated (not re-resolved), which blocks DNS rebinding.
Redirects are re-validated hop by hop by the scanner.
"""
import ipaddress
import re
import socket
import urllib.parse


class Blocked(Exception):
    pass


_BAD_SUFFIX = (".local", ".internal", ".localhost", ".lan", ".home", ".corp", ".intranet", ".arpa")
_HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def parse_target(raw):
    raw = (raw or "").strip()
    if not raw or len(raw) > 300:
        raise Blocked("Enter a website address like example.com")
    if "://" not in raw:
        raw = "https://" + raw
    u = urllib.parse.urlsplit(raw)
    if u.scheme not in ("http", "https"):
        raise Blocked("Only http and https addresses are allowed")
    if u.username or u.password or "@" in u.netloc:
        raise Blocked("Addresses with a username or password are not allowed")
    host = (u.hostname or "").lower().rstrip(".")
    try:
        port = u.port
    except ValueError:
        raise Blocked("Invalid port")
    if port not in (None, 80, 443):
        raise Blocked("Only the normal web ports (80 and 443) can be checked")
    try:
        ipaddress.ip_address(host)
        raise Blocked("Use a domain name, not an IP address")
    except ValueError:
        pass
    if host == "localhost" or host.endswith(_BAD_SUFFIX) or not _HOST_RE.match(host):
        raise Blocked("That does not look like a public website address")
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    return u.scheme, host, path


def resolve_public(host):
    """Return one validated public IP for host, or raise Blocked."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise Blocked("Could not find that website (DNS lookup failed)")
    good = []
    for fam, _, _, _, sa in infos:
        ip = ipaddress.ip_address(sa[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast:
            raise Blocked("That address points to a private or internal network, so it is blocked")
        good.append(ip)
    if not good:
        raise Blocked("Could not find that website")
    good.sort(key=lambda i: i.version)  # prefer IPv4
    return str(good[0])
