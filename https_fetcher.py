from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import ipaddress
import re
import socket
import ssl
import threading
from urllib.parse import urljoin, urlsplit, urlunsplit

import h11

MAX_URL_LENGTH = 4096
MAX_REDIRECTS = 3
MAX_BYTES = 5 * 1024 * 1024
MAX_HEADER_BYTES = 65536
TOTAL_TIMEOUT = 15.0
CONNECT_TIMEOUT = 5.0
MAX_CONNECT_ATTEMPTS = 3
ALLOWED_TYPES = frozenset(("text/html", "text/plain"))

_SSL_CONTEXT = ssl.create_default_context()
_SSL_CONTEXT.minimum_version = ssl.TLSVersion.TLSv1_2
_SSL_CONTEXT.check_hostname = True
_SSL_CONTEXT.verify_mode = ssl.CERT_REQUIRED
_DNS_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="airlock-dns")
# Count running + queued tasks; permit at most 4 queued behind 4 workers.
_DNS_CAPACITY = threading.BoundedSemaphore(8)


class FetchRejected(Exception):
    """This URL is rejected and must not produce a document."""


@dataclass(frozen=True)
class FetchedPage:
    url: str
    content_type: str
    body: bytes
    charset: str | None = None
    requested_url: str = ""


def validate_public_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise FetchRejected("invalid address") from exc
    if (not ip.is_global or ip.is_loopback or ip.is_link_local
            or ip.is_private or ip.is_multicast or ip.is_reserved
            or ip.is_unspecified or getattr(ip, "ipv4_mapped", None) is not None):
        raise FetchRejected("nonpublic address")
    return str(ip)


def validate_url(url: str) -> tuple[str, str, str]:
    if not isinstance(url, str) or not 0 < len(url) <= MAX_URL_LENGTH:
        raise FetchRejected("invalid URL")
    if any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise FetchRejected("invalid URL characters")
    try:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.netloc
                or parsed.username is not None or parsed.password is not None):
            raise FetchRejected("HTTPS hostname required")
        if parsed.port not in (None, 443):
            raise FetchRejected("port prohibited")
        hostname = parsed.hostname
        if not hostname:
            raise FetchRejected("hostname missing")
        hostname = hostname.encode("idna").decode("ascii").lower()
        if len(hostname) > 253 or hostname.endswith("."):
            raise FetchRejected("invalid hostname")
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            pass
        else:
            raise FetchRejected("IP literal prohibited")
        if hostname.endswith((".localhost", ".local", ".internal", ".home.arpa")):
            raise FetchRejected("local hostname prohibited")
        labels = hostname.split(".")
        if (len(labels) < 2 or any(not label or len(label) > 63
                or not label[0].isalnum() or not label[-1].isalnum()
                or any(not (c.isalnum() or c == "-") for c in label)
                for label in labels)):
            raise FetchRejected("invalid hostname")
        authority = hostname + (":443" if parsed.port == 443 else "")
        path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        canonical = urlunsplit(("https", authority, parsed.path or "/", parsed.query, ""))
        return hostname, path, canonical
    except (ValueError, UnicodeError) as exc:
        raise FetchRejected("invalid URL") from exc


def _resolve_sync(hostname: str) -> tuple[str, ...]:
    try:
        answers = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM,
                                      proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise FetchRejected("DNS unavailable") from exc
    if not answers:
        raise FetchRejected("no DNS answers")
    addresses = []
    for family, _, _, _, sockaddr in answers:
        if family not in (socket.AF_INET, socket.AF_INET6):
            raise FetchRejected("invalid address family")
        ip = validate_public_ip(sockaddr[0])
        if ip not in addresses:
            addresses.append(ip)
    return tuple(addresses)


async def resolve_public(hostname: str) -> tuple[str, ...]:
    if not _DNS_CAPACITY.acquire(blocking=False):
        raise FetchRejected("DNS capacity exhausted")
    def work():
        return _resolve_sync(hostname)
    try:
        future = _DNS_POOL.submit(work)
    except BaseException:
        _DNS_CAPACITY.release()
        raise
    # Concurrent future callback also fires when queued work is cancelled.
    future.add_done_callback(lambda _: _DNS_CAPACITY.release())
    return await asyncio.wrap_future(future)


def _ordered_addresses(addresses: tuple[str, ...]) -> list[str]:
    unique = []
    for value in addresses:
        ip = validate_public_ip(value)
        if ip not in unique:
            unique.append(ip)
    if not unique:
        raise FetchRejected("no public addresses")
    first = unique[0]
    opposite = next((ip for ip in unique[1:] if (":" in ip) != (":" in first)), None)
    ordered = [first]
    if opposite:
        ordered.append(opposite)
    ordered.extend(ip for ip in unique[1:] if ip not in ordered)
    return ordered[:MAX_CONNECT_ATTEMPTS]


async def _connect(hostname: str, addresses: tuple[str, ...]):
    last_error = None
    for address in _ordered_addresses(addresses):
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(host=address, port=443, ssl=_SSL_CONTEXT,
                                        server_hostname=hostname, ssl_handshake_timeout=CONNECT_TIMEOUT),
                timeout=CONNECT_TIMEOUT,
            )
        except ssl.SSLError as exc:
            raise FetchRejected("TLS validation failed") from exc
        except (OSError, asyncio.TimeoutError) as exc:
            last_error = exc
            continue
    raise FetchRejected("connection unavailable") from last_error


def _headers(event: h11.Response) -> dict[bytes, list[bytes]]:
    result: dict[bytes, list[bytes]] = {}
    total = 0
    for key, value in event.headers:
        total += len(key) + len(value) + 4
        if total > MAX_HEADER_BYTES:
            raise FetchRejected("headers too large")
        result.setdefault(key.lower(), []).append(value)
    return result


def _single(headers: dict[bytes, list[bytes]], key: bytes) -> bytes | None:
    values = headers.get(key, [])
    if len(values) > 1:
        raise FetchRejected("duplicate header")
    return values[0] if values else None


async def _request(hostname: str, target: str, addresses: tuple[str, ...], *, connect=None):
    if connect is None:
        connect = _connect
    reader, writer = await connect(hostname, addresses)
    try:
        protocol = h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_HEADER_BYTES)
        request = h11.Request(method="GET", target=target, headers=[
            ("Host", hostname), ("User-Agent", "mod_ai-Airlock/0.3"),
            ("Accept", "text/html,text/plain"), ("Accept-Encoding", "identity"),
            ("Connection", "close"),
        ])
        writer.write(protocol.send(request) + protocol.send(h11.EndOfMessage()))
        await writer.drain()
        headers = None
        body = bytearray()
        status = None
        informational_count = 0
        header_total = 0
        while True:
            event = protocol.next_event()
            if event is h11.NEED_DATA:
                data = await reader.read(65536)
                protocol.receive_data(data)
                continue
            if isinstance(event, h11.ConnectionClosed):
                raise FetchRejected("connection closed prematurely")
            if isinstance(event, h11.InformationalResponse):
                informational_count += 1
                header_total += sum(len(k) + len(v) + 4 for k, v in event.headers)
                if informational_count > 2 or header_total > MAX_HEADER_BYTES:
                    raise FetchRejected("too many interim headers")
                continue
            if isinstance(event, h11.Response):
                status = event.status_code
                headers = _headers(event)
                header_total += sum(len(k) + len(v) + 4 for k, v in event.headers)
                if header_total > MAX_HEADER_BYTES:
                    raise FetchRejected("headers too large")
                transfer = _single(headers, b"transfer-encoding")
                length = _single(headers, b"content-length")
                if transfer is not None and length is not None:
                    raise FetchRejected("ambiguous response framing")
                if transfer is not None and transfer.strip().lower() != b"chunked":
                    raise FetchRejected("unsupported transfer encoding")
                if status in (301, 302, 303, 307, 308):
                    return status, headers, b""
                if status != 200:
                    raise FetchRejected("upstream status rejected")
                content_header = _single(headers, b"content-type")
                if content_header is None or content_header.decode("latin-1").split(";", 1)[0].strip().lower() not in ALLOWED_TYPES:
                    raise FetchRejected("unsupported MIME type")
                encoding = _single(headers, b"content-encoding")
                if encoding is not None and encoding.strip().lower() != b"identity":
                    raise FetchRejected("encoded response rejected")
                if length is not None:
                    if re.fullmatch(rb"[0-9]+", length) is None:
                        raise FetchRejected("invalid content length")
                    n = int(length)
                    if n > MAX_BYTES:
                        raise FetchRejected("body too large")
                continue
            if isinstance(event, h11.Data):
                if status == 200:
                    if len(body) + len(event.data) > MAX_BYTES:
                        raise FetchRejected("body too large")
                    body.extend(event.data)
                continue
            if isinstance(event, h11.EndOfMessage):
                if headers is None:
                    raise FetchRejected("missing response")
                return status, headers, bytes(body)
            if event is h11.PAUSED:
                raise FetchRejected("unexpected response")
    except (h11.RemoteProtocolError, h11.LocalProtocolError, OSError, UnicodeError) as exc:
        raise FetchRejected("invalid HTTP response") from exc
    finally:
        writer.close()
        # Closing the transport is mandatory even on cancellation.
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
        except (OSError, ssl.SSLError, asyncio.TimeoutError):
            pass


async def fetch_https(url: str, *, total_timeout: float = TOTAL_TIMEOUT,
                      resolver=resolve_public, connect=None) -> FetchedPage:
    """Fetch a public HTTPS HTML/text resource; reject unsafe URLs individually."""
    if not isinstance(total_timeout, (int, float)) or not 0 < total_timeout <= 60:
        raise ValueError("invalid timeout")
    original_url = url
    current = url
    try:
        async with asyncio.timeout(total_timeout):
            for hop in range(MAX_REDIRECTS + 1):
                hostname, target, canonical = validate_url(current)
                addresses = await resolver(hostname)
                status, headers, body = await _request(hostname, target, addresses, connect=connect)
                if status in (301, 302, 303, 307, 308):
                    location = _single(headers, b"location")
                    if not location or hop >= MAX_REDIRECTS:
                        raise FetchRejected("redirect rejected")
                    try:
                        next_url = urljoin(canonical, location.decode("latin-1"))
                    except UnicodeError as exc:
                        raise FetchRejected("invalid redirect") from exc
                    validate_url(next_url)
                    current = next_url
                    continue
                if status != 200:
                    raise FetchRejected("upstream status rejected")
                content_header = _single(headers, b"content-type")
                if content_header is None:
                    raise FetchRejected("missing content type")
                parts = content_header.decode("latin-1").split(";")
                mime = parts[0].strip().lower()
                if mime not in ALLOWED_TYPES:
                    raise FetchRejected("unsupported MIME type")
                charset = None
                charset_seen = False
                # The downstream decoder must reject unknown encodings (LookupError)
                # and invalid byte sequences (UnicodeError); never decode with replacement.
                for part in parts[1:]:
                    key, sep, value = part.strip().partition("=")
                    if sep and key.strip().lower() == "charset":
                        if charset_seen:
                            raise FetchRejected("duplicate charset")
                        charset_seen = True
                        charset = value.strip().strip("\"'") or None
                        if charset is not None and len(charset) > 64:
                            raise FetchRejected("invalid charset")
                return FetchedPage(canonical, mime, body, charset, original_url)
            raise FetchRejected("redirect limit")
    except TimeoutError as exc:
        raise FetchRejected("fetch deadline exceeded") from exc
