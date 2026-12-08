"""Authentication: proxy header (SSO in front) or local login. Plus the initial setup token."""
import hashlib
import hmac
import ipaddress
import logging
import re
import secrets
import socket
import threading
import time
from contextlib import contextmanager

from fastapi import HTTPException, Request

from . import db

log = logging.getLogger("asn_blocker.auth")

SESSION_COOKIE = "asnb_session"
SESSION_TTL = 12 * 3600
_failed: dict[str, list[float]] = {}
_failed_lock = threading.Lock()
# scrypt needs 32 MiB per hash: limit concurrent hashes so a login flood cannot exhaust memory
_hashing = threading.BoundedSemaphore(2)
MAX_PASSWORD = 1024
# Headers that are set by clients or the proxy itself and must never be used as identity header
RESERVED_HEADERS = {"host", "user-agent", "origin", "referer", "cookie", "authorization", "accept", "accept-language",
                    "accept-encoding", "content-type", "content-length", "connection", "x-requested-with",
                    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-real-ip",
                    "forwarded", "via", "te", "upgrade", "cache-control", "pragma", "dnt"}


def check_user_header(name: str) -> str:
    if name.lower() in RESERVED_HEADERS or name.lower().startswith("sec-"):
        raise ValueError(f"{name} cannot be used as username header")
    return name


# --- Passwords (scrypt from the standard library) ----------------------------------------------

def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 2**20)
    return f"scrypt${salt.hex()}${h.hex()}"


_DUMMY = "scrypt$" + "00" * 16 + "$" + "00" * 64


@contextmanager
def hashing_slot():
    """One of the two scrypt slots, taken *before* an attempt is counted: a flood that keeps the slots busy only
    delays sign-ins, it cannot use up the admin's attempts."""
    if not _hashing.acquire(blocking=False):
        raise HTTPException(429, "Too many concurrent sign-in attempts, please try again")
    try:
        yield
    finally:
        _hashing.release()


def verify_password(pw: str, stored: str | None) -> bool:
    """Constant work: always runs scrypt (against a dummy hash if nothing is stored). Call inside hashing_slot()."""
    try:
        _, salt, h = (stored or _DUMMY).split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1,
                              maxmem=64 * 2**20)
        return hmac.compare_digest(calc.hex(), h) and bool(stored)
    except ValueError:
        return False


# --- Network / client IP ---------------------------------------------------------------------------------

# Trusted proxies are IPs/CIDRs or host names. A Docker container name (e.g. "gerbil") follows the proxy when the
# container is recreated and gets a new IP; Docker's DNS only answers names of containers on the same network.
_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_-]{1,63}){0,4}")
NAME_TTL = 30
_names: dict[str, tuple[frozenset, float]] = {}  # name -> (addresses, resolved at)
_reverse: dict[str, tuple[str | None, float]] = {}  # ip -> (name, looked up at)
_names_lock = threading.Lock()


def normalize_proxy(entry: str) -> str:
    """IP/CIDR in canonical form, or a lower-case host name. Raises ValueError."""
    entry = entry.strip()
    try:
        return str(ipaddress.ip_network(entry, strict=False))
    except ValueError:
        pass
    if _NAME.fullmatch(entry) and not entry.replace(".", "").isdigit():
        return entry.lower()
    raise ValueError(f"{entry} is neither an IP/CIDR nor a host name")


def _is_name(entry: str) -> bool:
    try:
        ipaddress.ip_network(entry, strict=False)
        return False
    except ValueError:
        return True


def resolve_name(name: str) -> frozenset:
    """Addresses of a proxy name, cached for NAME_TTL seconds. On a DNS failure the last answer is kept."""
    now = time.time()
    with _names_lock:
        hit = _names.get(name)
    if hit and now - hit[1] < NAME_TTL:
        return hit[0]
    try:
        addrs = frozenset(str(ipaddress.ip_address(i[4][0].split("%")[0])) for i in socket.getaddrinfo(name, None))
    except (OSError, UnicodeError, ValueError):
        addrs = hit[0] if hit else frozenset()
    with _names_lock:
        _names[name] = (addrs, now)
    return addrs


def ip_in(ip: str, entries) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for e in entries or []:
        if _is_name(e):
            if str(a) in resolve_name(e):
                return True
        elif a in ipaddress.ip_network(e, strict=False):
            return True
    return False


MAX_LOOKUPS = 8  # reverse lookups in flight: unauthenticated pages trigger them, a slow PTR must not pile up threads
_lookups = threading.BoundedSemaphore(MAX_LOOKUPS)
# Learning a proxy's name (only after a valid proxy sign-in, at most once per IP in 10 minutes) has its own slots, so
# a flood of unauthenticated lookups cannot keep it from working
_learn_lookups = threading.BoundedSemaphore(2)
_inflight: dict[str, tuple[threading.Thread, list]] = {}  # ip -> running lookup: one address holds one slot


def reverse_name(ip: str, timeout: float = 2.0, slots: threading.BoundedSemaphore | None = None) -> str | None:
    """Host name of an IP if it resolves back to that IP – in Docker the container name (e.g. 'gerbil.pangolin')."""
    slots = slots or _lookups
    with _names_lock:
        hit = _reverse.get(ip)
        if hit and time.time() - hit[1] < NAME_TTL:
            return hit[0]
        running = _inflight.get(ip)
        if running is None:
            if not slots.acquire(blocking=False):
                return None  # all slots busy (a flood of new addresses): no name, and nothing cached
            out = []
            t = threading.Thread(target=lambda: _lookup(ip, out, slots), daemon=True)
            _inflight[ip] = running = (t, out)
            try:
                t.start()
            except RuntimeError:  # no thread available
                del _inflight[ip]
                slots.release()
                return None
    t, out = running
    t.join(timeout)
    name = out[0] if out else None
    with _names_lock:
        if len(_reverse) > 256:
            _reverse.clear()
        _reverse[ip] = (name, time.time())
    return name


def _lookup(ip, out, slots):
    """PTR and the forward check in one bounded thread: the caller waits at most its timeout, and the PTR name (chosen
    by whoever owns the address) never enters the cache of trusted proxy names."""
    try:
        name = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
        if _NAME.fullmatch(name) and ip in {str(ipaddress.ip_address(i[4][0].split("%")[0]))
                                            for i in socket.getaddrinfo(name, None)}:
            out.append(name)
    except (OSError, UnicodeError, ValueError):
        pass
    finally:
        with _names_lock:
            _inflight.pop(ip, None)
        slots.release()


_learning: set[str] = set()


def learn_proxy_name(ip: str):
    """Replaces the trusted single-IP entry of a proxy by its Docker container name, so trust follows the proxy
    container when it is recreated with a new IP – and is not inherited by whatever container gets the old IP.
    Only called right after this IP delivered a valid proxy sign-in: a trusted IP that is no longer the proxy
    (e.g. another container got it after a restart) must never have its name learned."""
    try:
        a = ipaddress.ip_address(ip)
        if a.is_global:
            return None
        name = reverse_name(str(a), slots=_learn_lookups)
        if not name:
            return None
        with db.tx() as c:
            current = db.get("trusted_proxies") or []
            entry = next((e for e in current if not _is_name(e) and ipaddress.ip_network(e, strict=False)
                          == ipaddress.ip_network(f"{a}/{a.max_prefixlen}")), None)
            if entry is None:
                return None
            out = []
            for e in current:
                v = name if e == entry else e
                if v not in out:
                    out.append(v)
            db.put("trusted_proxies", out, c)
        db.audit("system", "proxy.name_learned", {"ip": str(a), "name": name})
        log.info("Trusted proxy %s is now identified by its container name %s", a, name)
        return name
    finally:
        with _names_lock:
            _learning.discard(ip)


_learn_tried: dict[str, float] = {}


def _learn_in_background(ip: str):
    now = time.time()
    with _names_lock:
        if ip in _learning or now - _learn_tried.get(ip, 0) < 600:
            return
        if len(_learn_tried) > 256:
            _learn_tried.clear()
        _learning.add(ip)
        _learn_tried[ip] = now
    threading.Thread(target=learn_proxy_name, args=(ip,), daemon=True).start()


def _trusted(ip: str) -> bool:
    return ip_in(ip, db.get("trusted_proxies"))


def peer_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def client_ip(request: Request) -> str:
    """Real client IP: only evaluate X-Forwarded-For if the direct peer is a trusted proxy."""
    peer = peer_ip(request)
    if not _trusted(peer):
        return peer
    chain = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
    for ip in reversed(chain):
        if not _trusted(ip):
            return ip
    return peer  # every hop trusted: the leftmost entry is client-controlled, so don't use it


def is_https(request: Request) -> bool:
    # Only used to make the cookie *stricter*, so an untrusted X-Forwarded-Proto is harmless here
    return request.url.scheme == "https" or "https" in request.headers.get("x-forwarded-proto", "").lower()


def untrusted_proxy(request: Request) -> str | None:
    """Peer IP if the request was evidently forwarded by a proxy that is not configured as trusted."""
    peer = peer_ip(request)
    if request.headers.get("x-forwarded-for") and not _trusted(peer):
        return peer
    return None


def broad_trusted_proxies() -> list[str]:
    """Trusted entries covering more than one address: every host in them could impersonate any user."""
    out = []
    for n in db.get("trusted_proxies") or []:
        if _is_name(n):
            if len(resolve_name(n)) > 1:
                out.append(n)
            continue
        net = ipaddress.ip_network(n, strict=False)
        if net.num_addresses > 1:
            out.append(str(net))
    return out


def denied_details(request: Request) -> dict:
    """Why proxy sign-in failed, for the 'No access' page: addresses and header *names*, never header values."""
    peer = peer_ip(request)
    header = db.get("auth_user_header") or ""
    return {"peer_ip": peer, "peer_name": reverse_name(peer, 1.0) if peer else None, "peer_trusted": _trusted(peer),
            "user_header_present": len(request.headers.getlist(header)) == 1 if header else False,
            "headers": sorted({k.lower()[:64] for k in request.headers.keys()})[:60]}


# --- Sessions ---------------------------------------------------------------------------------------------

def _h(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(user):
    token = secrets.token_urlsafe(32)
    with db.tx() as c:
        c.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (_h(token), user, time.time() + SESSION_TTL))
    return token


def drop_session(token):
    with db.tx() as c:
        c.execute("DELETE FROM sessions WHERE token_hash=?", (_h(token or ""),))


def drop_all_sessions(c=None):
    with db.tx_or(c) as c:
        c.execute("DELETE FROM sessions")


def _bucket(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip[:64]
    if a.version == 6:
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return str(ipaddress.ip_network(f"{a}/64", strict=False))  # one IPv6 customer = one /64
    return str(a)


def _wide_bucket(ip: str) -> str | None:
    """IPv6 /48 (one site): a second, coarser limit so rotating through /64s does not multiply the budget."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.version == 6 and not a.ipv4_mapped:
        return "w:" + str(ipaddress.ip_network(f"{a}/48", strict=False))
    return None


LIMITS = {"narrow": 5, "wide": 20}  # attempts per 15 minutes


def attempt(ip) -> list[str]:
    """Counts a sign-in attempt *before* the password check (so parallel requests cannot bypass the limit).
    At most 5 attempts per 15 min per IP (IPv6: per /64, and 20 per /48). Returns the bucket keys for forgive()."""
    keys = [(_bucket(ip), LIMITS["narrow"])]
    if wide := _wide_bucket(ip):
        keys.append((wide, LIMITS["wide"]))
    now = time.time()
    with _failed_lock:
        if len(_failed) > 10000:  # bounded memory under IP rotation: drop stale, then the least recently used
            for k in [k for k, v in _failed.items() if not v or now - v[-1] >= 900]:
                del _failed[k]
            for k in sorted(_failed, key=lambda k: _failed[k][-1])[:max(0, len(_failed) - 9000)]:
                del _failed[k]
        recent = {k: [t for t in _failed.get(k, []) if now - t < 900] for k, _ in keys}
        for k, limit in keys:
            if len(recent[k]) >= limit:
                _failed[k] = recent[k]
                raise HTTPException(429, "Too many failed attempts, please try again later")
        for k, _ in keys:
            _failed[k] = recent[k] + [now]
    return [k for k, _ in keys]


def forgive(keys):
    """Successful sign-in: the narrow bucket is cleared, the wide one only loses this attempt."""
    with _failed_lock:
        _failed.pop(keys[0], None)
        for k in keys[1:]:
            if _failed.get(k):
                _failed[k].pop()


# --- Request checks ------------------------------------------------------------------------------------------

def current_user(request: Request) -> str | None:
    mode = db.get("auth_mode")
    if mode == "proxy":
        if not _trusted(peer_ip(request)):
            return None
        values = request.headers.getlist(db.get("auth_user_header") or "")
        if len(values) != 1 or not values[0].strip():  # missing, or appended to a client-supplied value
            return None
        peer = peer_ip(request)
        if ip_in(peer, [e for e in db.get("trusted_proxies") or [] if not _is_name(e)]):
            _learn_in_background(peer)  # this IP is the proxy right now: tie trust to its container name
        return values[0].strip()
    if mode == "local":
        token = request.cookies.get(SESSION_COOKIE)
        if not token:
            return None
        r = db.q1("SELECT user FROM sessions WHERE token_hash=? AND expires>?", (_h(token), time.time()))
        return r["user"] if r else None
    return None


# --- Setup token ---------------------------------------------------------------------------------------------
# 144 bits of entropy: guessing is hopeless, so there is deliberately no throttle (it would only let
# anyone behind the same proxy IP lock the admin out of the setup). Only its hash is stored.

def new_setup_token() -> str:
    token = secrets.token_urlsafe(18)
    with db.tx() as c:
        db.put("setup_token_hash", _h(token), c)
    return token


def check_setup_token(token: str):
    stored = db.get("setup_token_hash")
    if not stored or not hmac.compare_digest(_h(token or ""), stored):
        raise HTTPException(403, "Wrong setup token (see the container log)")
