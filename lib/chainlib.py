#!/usr/bin/env python3
"""chainlib - shared SOCKS5 chaining + HTTP-over-chain primitives.

Everything in the opsec toolkit routes through this module, so there is exactly
one place where "how do we reach the network" is decided. Fail-closed by design:
if the chain cannot be built, no connection is ever made directly.
"""

import json
import os
import random
import socket
import ssl
import struct
import threading
import time

HOME = os.path.expanduser("~")
ROOT = os.path.join(HOME, "opsec")
ETC = os.path.join(ROOT, "etc")
RUN = os.path.join(ROOT, "run")
LOGS = os.path.join(ROOT, "logs")
PROFILES = os.path.join(ROOT, "profiles")

DEFAULTS = {
    "version": 2,
    "listen": {"socks": "127.0.0.1:9051", "http": "127.0.0.1:9052", "dns": "127.0.0.1:5353"},
    "tor": {"socks": "127.0.0.1:19050", "control": "127.0.0.1:19051",
            "data": "run/tor", "geo_port_base": 19061, "geo_control_base": 19161},
    "geo": {"countries": ["us", "de", "sg", "jp", "nl"], "strict": True,
            "rotate_on_connection": True, "rotate_seconds": 600},
    "route": {"active": "default", "routes": {"default": {"hops": [{"type": "torlane", "country": "auto"}]}}},
    "doh": {"endpoint": "https://cloudflare-dns.com/dns-query"},
    "browser": {"lang": "en-US", "tz": "UTC"},
    "killswitch": {"minutes": 20},
    "pool": {
        "file": "etc/pool.json",
        "sources": [
            "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks5&proxy_format=ipport&format=text",
            "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
            "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
            "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
        ],
        "probe": {
            "url": "http://ip-api.com/json?fields=status,countryCode,proxy,hosting,query",
            "timeout": 9,
            "workers": 12,
        },
    },
}

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")

REPLIES = {
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


class ChainError(RuntimeError):
    pass


def _deep_merge(dst, src):
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v
    return dst


def load_cfg():
    cfg = {}
    path = os.path.join(ETC, "config.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
    except Exception:
        cfg = {}
    return _deep_merge(json.loads(json.dumps(DEFAULTS)), cfg)


def save_cfg(cfg):
    os.makedirs(ETC, exist_ok=True)
    path = os.path.join(ETC, "config.json")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def split_hostport(value):
    host, _, port = value.rpartition(":")
    return host or "127.0.0.1", int(port)


def lane_port(cfg, country):
    """SOCKS port of a country lane, or the generic tor port for auto."""
    country = (country or "auto").lower()
    if country in ("auto", "any", "", "none"):
        return split_hostport(cfg["tor"]["socks"])[1]
    countries = [c.lower() for c in cfg["geo"]["countries"]]
    if country not in countries:
        raise ChainError(f"country lane '{country}' is not configured (geo countries: {countries})")
    return int(cfg["tor"]["geo_port_base"]) + countries.index(country)


def ready_lanes(cfg=None, max_age=180):
    """Countries whose lane has been verified end-to-end by the warmup probe."""
    cfg = cfg or load_cfg()
    try:
        with open(os.path.join(RUN, "lanes.json"), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if time.time() - data.get("ts", 0) > max_age:
            return []
        return [cc for cc, info in (data.get("lanes") or {}).items() if info.get("ok")]
    except Exception:
        return []


def resolve_hop(hop, cfg=None, rng=None):
    cfg = cfg or load_cfg()
    kind = hop.get("type", "socks5")
    if kind == "torlane":
        cc = (hop.get("country") or "auto").lower()
        if cc in ("auto", "random"):
            countries = [c.lower() for c in cfg["geo"]["countries"]]
            ready = ready_lanes(cfg)
            if not ready:
                ready = [c for c in countries if port_open("127.0.0.1", lane_port(cfg, c), 0.25)]
            if ready and cfg["geo"].get("rotate_on_connection", True):
                cc = (rng or random).choice(ready)
            elif ready:
                cc = ready[0]
            else:
                cc = "auto"
        port = lane_port(cfg, cc)
        return {"type": "socks5", "host": "127.0.0.1", "port": port, "name": f"tor:{cc}"}
    if kind == "socks5":
        return {"type": "socks5", "host": hop["host"], "port": int(hop["port"]),
                "user": hop.get("user"), "password": hop.get("password"),
                "name": hop.get("name") or f'{hop["host"]}:{hop["port"]}'}
    raise ChainError(f"unknown hop type: {kind}")


def route_hops(cfg=None, name=None):
    cfg = cfg or load_cfg()
    name = name or cfg["route"].get("active", "default")
    routes = cfg["route"]["routes"]
    if name not in routes:
        raise ChainError(f"route '{name}' not defined")
    return [resolve_hop(h, cfg) for h in routes[name]["hops"]]


def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ChainError("upstream closed the stream")
        out += chunk
    return bytes(out)


def _family(host):
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return fam
        except OSError:
            pass
    return None


def socks5_handshake(sock, host, port, user=None, password=None):
    """Perform a full SOCKS5 CONNECT on an already-connected socket."""
    if user:
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")
    ver = recv_exact(sock, 1)[0]
    method = recv_exact(sock, 1)[0]
    if ver != 5:
        raise ChainError("peer is not a SOCKS5 server")
    if method == 0x00:
        pass
    elif method == 0x02 and user:
        u = user.encode("utf-8")[:255]
        p = (password or "").encode("utf-8")[:255]
        sock.sendall(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
        _ver, status = recv_exact(sock, 2)
        if status != 0:
            raise ChainError("SOCKS5 authentication rejected")
    else:
        raise ChainError("SOCKS5 server offered no usable auth method")

    fam = _family(host)
    if fam == socket.AF_INET:
        addr = b"\x01" + socket.inet_pton(socket.AF_INET, host)
    elif fam == socket.AF_INET6:
        addr = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
    else:
        hb = host.encode("idna")[:255]
        addr = b"\x03" + bytes([len(hb)]) + hb
    sock.sendall(b"\x05\x01\x00" + addr + struct.pack(">H", int(port)))

    ver, rep, _rsv, atyp = recv_exact(sock, 4)
    if ver != 5:
        raise ChainError("bad SOCKS5 reply version")
    if rep != 0:
        raise ChainError(REPLIES.get(rep, f"SOCKS5 CONNECT failed (rep={rep})"))
    if atyp == 1:
        recv_exact(sock, 4)
    elif atyp == 4:
        recv_exact(sock, 16)
    elif atyp == 3:
        ln = recv_exact(sock, 1)[0]
        recv_exact(sock, ln)
    recv_exact(sock, 2)


def dial_chain(host, port, cfg=None, hops=None, timeout=25):
    """Open a TCP stream to host:port through the full hop chain. Never direct."""
    cfg = cfg or load_cfg()
    hs = hops if hops is not None else route_hops(cfg)
    if not hs:
        raise ChainError("empty hop chain (refusing to connect directly)")
    first = hs[0]
    sock = socket.create_connection((first["host"], int(first["port"])), timeout=timeout)
    sock.settimeout(timeout)
    try:
        for idx, hop in enumerate(hs):
            nxt = hs[idx + 1] if idx + 1 < len(hs) else None
            if nxt:
                target_host, target_port = nxt["host"], int(nxt["port"])
            else:
                target_host, target_port = host, int(port)
            socks5_handshake(sock, target_host, target_port,
                             hop.get("user"), hop.get("password"))
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _read_all(sock, limit=16 * 1024 * 1024):
    out = bytearray()
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        out += chunk
        if len(out) > limit:
            raise ChainError("response too large")
    return bytes(out)


def _dechunk(body):
    out = bytearray()
    i = 0
    while i < len(body):
        j = body.find(b"\r\n", i)
        if j < 0:
            break
        size = int(body[i:j].split(b";")[0] or b"0", 16)
        if size == 0:
            break
        i = j + 2
        out += body[i:i + size]
        i += size + 2
    return bytes(out)


def _parse_http(raw):
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not lines or not lines[0]:
        raise ChainError("empty HTTP response")
    parts = lines[0].split(b" ", 2)
    if len(parts) < 2:
        raise ChainError("malformed HTTP status line")
    status = int(parts[1])
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            k, _, v = line.partition(b":")
            headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = _dechunk(rest)
    else:
        body = rest
    return status, headers, body


def http_fetch(host, path="/", port=None, tls=None, method="GET", headers=None,
               body=None, cfg=None, hops=None, timeout=30):
    """HTTP/1.1 request through the chain. Returns dict(status, headers, body, ...)."""
    import time
    port = int(port or (443 if tls is not False else 80))
    tls = (port == 443) if tls is None else tls
    hdrs = {"Host": host, "Connection": "close", "Accept-Encoding": "identity",
            "User-Agent": DEFAULT_UA, "Accept-Language": "en-US,en;q=0.9"}
    if headers:
        hdrs.update(headers)
    payload = (body or b"")
    if isinstance(payload, str):
        payload = payload.encode()
    hdrs["Content-Length"] = str(len(payload))

    started = time.time()
    sock = dial_chain(host, port, cfg=cfg, hops=hops, timeout=timeout)
    try:
        if tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        req = [f"{method} {path} HTTP/1.1"]
        req += [f"{k}: {v}" for k, v in hdrs.items()]
        sock.sendall(("\r\n".join(req) + "\r\n\r\n").encode() + payload)
        raw = _read_all(sock)
    finally:
        try:
            sock.close()
        except Exception:
            pass
    status, resp_headers, resp_body = _parse_http(raw)
    return {"status": status, "headers": resp_headers, "body": resp_body,
            "elapsed": time.time() - started, "host": host}


def direct_fetch(host, path="/", port=None, tls=None, headers=None, timeout=15):
    """Explicit, opt-in direct request. Only used when the operator asks for it."""
    import time
    port = int(port or (443 if tls is not False else 80))
    tls = (port == 443) if tls is None else tls
    started = time.time()
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        if tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        hdrs = {"Host": host, "Connection": "close", "Accept-Encoding": "identity",
                "User-Agent": DEFAULT_UA, "Accept-Language": "en-US,en;q=0.9"}
        if headers:
            hdrs.update(headers)
        req = [f"GET {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
        sock.sendall(("\r\n".join(req) + "\r\n\r\n").encode())
        raw = _read_all(sock)
    finally:
        try:
            sock.close()
        except Exception:
            pass
    status, resp_headers, resp_body = _parse_http(raw)
    return {"status": status, "headers": resp_headers, "body": resp_body,
            "elapsed": time.time() - started, "host": host}


def port_open(host, port, timeout=1.5):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def doh_query(wire, cfg=None, timeout=20):
    """Resolve raw DNS wire bytes over DoH *through the chain*."""
    cfg = cfg or load_cfg()
    endpoint = cfg["doh"]["endpoint"]
    host, _, rest = endpoint.partition("://")[2].partition("/")
    path = "/" + rest if rest else "/"
    resp = http_fetch(host, path, port=443, tls=True, method="POST",
                      headers={"Content-Type": "application/dns-message",
                               "Accept": "application/dns-message"},
                      body=wire, cfg=cfg, timeout=timeout)
    if resp["status"] != 200:
        raise ChainError(f"DoH endpoint returned HTTP {resp['status']}")
    return resp["body"]


class _RR:
    __slots__ = ("name", "rtype", "data")

    def __init__(self, name, rtype, data):
        self.name, self.rtype, self.data = name, rtype, data


def dns_parse_name(msg, offset):
    labels = []
    jumped = False
    end = offset
    while True:
        if offset >= len(msg):
            raise ChainError("bad DNS name")
        length = msg[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if length & 0xC0 == 0xC0:
            ptr = ((length & 0x3F) << 8) | msg[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            offset = ptr
            continue
        labels.append(msg[offset + 1:offset + 1 + length].decode("latin1"))
        offset += 1 + length
        if not jumped:
            end = offset
    return ".".join(labels), end


def dns_query_name(name, rtype=1, cfg=None, timeout=20):
    import secrets
    qid = secrets.randbelow(65536)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        if label:
            q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", rtype, 1)
    resp = doh_query(q, cfg=cfg, timeout=timeout)
    if len(resp) < 12:
        raise ChainError("short DNS response")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", resp[:12])
    if rid != qid:
        raise ChainError("DNS transaction id mismatch")
    rcode = flags & 0xF
    if rcode != 0:
        raise ChainError(f"DNS rcode={rcode}")
    off = 12
    for _ in range(qd):
        _n, off = dns_parse_name(resp, off)
        off += 4
    answers = []
    for _ in range(an):
        name_, off = dns_parse_name(resp, off)
        rtype_, rclass, ttl, rdlen = struct.unpack(">HHIH", resp[off:off + 10])
        off += 10
        rdata = resp[off:off + rdlen]
        off += rdlen
        if rtype_ == 1 and rdlen == 4:
            answers.append((".".join(str(b) for b in rdata), rtype_, ttl))
        elif rtype_ == 28 and rdlen == 16:
            answers.append((socket.inet_ntop(socket.AF_INET6, rdata), rtype_, ttl))
        elif rtype_ == 5:
            target, _ = dns_parse_name(resp, off - rdlen)
            answers.append((target, rtype_, ttl))
    return answers


def exit_info(cfg=None, hops=None, timeout=20):
    """Exit IP + country in one shot (same connection, so they always match)."""
    info = {"ip": None, "country": None, "asn": None, "org": None,
            "hosting": None, "proxy": None}
    try:
        r = http_fetch("ip-api.com",
                       "/json/?fields=status,countryCode,as,org,query,proxy,hosting",
                       port=80, tls=False, cfg=cfg, hops=hops, timeout=timeout,
                       headers={"User-Agent": "curl/8"})
        data = json.loads(r["body"].decode("utf-8", "replace"))
        if data.get("status") == "success":
            info.update(ip=data.get("query"), country=data.get("countryCode"),
                        asn=data.get("as"), org=data.get("org"),
                        proxy=data.get("proxy"), hosting=data.get("hosting"))
            return info
    except Exception as exc:
        info["api_error"] = str(exc)
    try:
        r = http_fetch("api.ipify.org", "/?format=json", port=443, tls=True,
                       cfg=cfg, hops=hops, timeout=timeout)
        info["ip"] = json.loads(r["body"].decode()).get("ip")
    except Exception as exc:
        info["ip_error"] = str(exc)
    if not info["ip"]:
        return info
    try:
        r = http_fetch("ipapi.co", "/json/", port=443, tls=True,
                       cfg=cfg, hops=hops, timeout=timeout)
        data = json.loads(r["body"].decode())
        info["country"] = data.get("country_code") or data.get("country")
        info["asn"] = data.get("asn")
        info["org"] = data.get("org")
    except Exception as exc:
        info["geo_error"] = str(exc)
    return info


def exit_ip(cfg=None, hops=None, timeout=18):
    r = http_fetch("api.ipify.org", "/?format=json", port=443, tls=True,
                   cfg=cfg, hops=hops, timeout=timeout)
    return json.loads(r["body"].decode()).get("ip")


def tor_check(cfg=None, hops=None, timeout=25):
    try:
        r = http_fetch("check.torproject.org", "/api/ip", port=443, tls=True,
                       cfg=cfg, hops=hops, timeout=timeout)
        return json.loads(r["body"].decode())
    except Exception as exc:
        return {"error": str(exc)}


_counter = {"n": 0}
_counter_lock = threading.Lock()


def next_lane(cfg=None):
    """Round-robin country lane selection used by the proxy front-end."""
    cfg = cfg or load_cfg()
    countries = cfg["geo"]["countries"]
    if not countries:
        return None
    with _counter_lock:
        idx = _counter["n"] % len(countries)
        _counter["n"] += 1
    return countries[idx]
