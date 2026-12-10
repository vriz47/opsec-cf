#!/usr/bin/env python3
"""chainproxy - fail-closed SOCKS5/HTTP front-end over a rotating hop chain.

Clients talk to 127.0.0.1:9051 (SOCKS5) or 127.0.0.1:9052 (HTTP proxy).
Every stream is pushed through the configured hop chain (Tor lanes first, then
any extra country proxies). If a hop fails, the client connection is dropped -
the proxy never falls back to a direct connect.
"""

import argparse
import json
import os
import select
import signal
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import chainlib  # noqa: E402

MAX_CONNS = 256
LANE_CTR = {"n": 0}
LANE_LOCK = threading.Lock()
BUFSIZE = 65536

STATS = {"conns": 0, "active": 0, "failures": 0, "bytes": 0, "lanes": {}, "started": time.time()}
STATS_LOCK = threading.Lock()
STOP = threading.Event()


def log(msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n"
    sys.stdout.write(line)
    sys.stdout.flush()


def bump(**kw):
    with STATS_LOCK:
        for k, v in kw.items():
            if k == "lane":
                STATS["lanes"][v] = STATS["lanes"].get(v, 0) + 1
            else:
                STATS[k] = STATS.get(k, 0) + v


def relay(a, b):
    socks = [a, b]
    try:
        while not STOP.is_set():
            r, _, x = select.select(socks, [], socks, 5)
            if x:
                break
            if not r:
                continue
            for s in r:
                other = b if s is a else a
                try:
                    data = s.recv(BUFSIZE)
                except OSError:
                    return
                if not data:
                    try:
                        other.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    socks.remove(s)
                    if not socks:
                        return
                    continue
                try:
                    other.sendall(data)
                    bump(bytes=len(data))
                except OSError:
                    return
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def build_hops(cfg):
    active = cfg["route"]["active"]
    raw = cfg["route"]["routes"][active]["hops"]
    hops = []
    for idx, hop in enumerate(raw):
        auto = (hop.get("type") == "torlane" and
                (hop.get("country") or "auto").lower() in ("auto", "random"))
        if idx == 0 and auto:
            ready = chainlib.ready_lanes(cfg)
            if not ready:
                ready = [cc for cc in cfg["geo"]["countries"]
                         if chainlib.port_open("127.0.0.1", chainlib.lane_port(cfg, cc), 0.3)]
            if ready:
                with LANE_LOCK:
                    cc = ready[LANE_CTR["n"] % len(ready)]
                    LANE_CTR["n"] += 1
                hops.append({"type": "socks5", "host": "127.0.0.1",
                             "port": chainlib.lane_port(cfg, cc), "name": f"tor:{cc}"})
                continue
        hops.append(chainlib.resolve_hop(hop, cfg))
    return hops


def dial(dest_host, dest_port, cfg):
    hops = build_hops(cfg)
    lane = hops[0].get("name", "?")
    bump(lane=lane)
    return chainlib.dial_chain(dest_host, dest_port, cfg=cfg, hops=hops, timeout=30), lane


def handle_socks(client, cfg):
    try:
        ver, nmethods = client.recv(2)
        if ver != 5:
            return
        client.recv(nmethods)
        client.sendall(b"\x05\x00")
        head = chainlib.recv_exact(client, 4)
        _ver, cmd, _rsv, atyp = head
        if atyp == 1:
            host = socket.inet_ntoa(chainlib.recv_exact(client, 4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, chainlib.recv_exact(client, 16))
        elif atyp == 3:
            ln = chainlib.recv_exact(client, 1)[0]
            host = chainlib.recv_exact(client, ln).decode("ascii", "replace")
        else:
            client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port = int.from_bytes(chainlib.recv_exact(client, 2), "big")
        if cmd != 1:
            client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        try:
            upstream, lane = dial(host, port, cfg)
        except Exception as exc:
            bump(failures=1)
            log(f"SOCKS fail {host}:{port} -> {exc}")
            client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        log(f"SOCKS {lane} {host}:{port}")
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        relay(client, upstream)
    except Exception as exc:
        log(f"socks handler error: {exc!r}")
    finally:
        try:
            client.close()
        except OSError:
            pass


def _read_headers(client):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = client.recv(4096)
        if not chunk:
            return None
        data += chunk
        if len(data) > 65536:
            return None
    return bytes(data)


def handle_http(client, cfg):
    try:
        raw = _read_headers(client)
        if not raw:
            return
        head, _, rest = raw.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        parts = lines[0].split(b" ")
        if len(parts) < 3:
            return
        method, target = parts[0], parts[1].decode("latin1", "replace")

        if method == b"CONNECT":
            host, _, port = target.rpartition(":")
            port = int(port or 443)
            upstream, lane = dial(host, port, cfg)
            log(f"HTTP-CONNECT {lane} {host}:{port}")
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            relay(client, upstream)
            return

        if not target.startswith("http://"):
            client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n"
                           b"Content-Length: 0\r\n\r\n")
            return
        hostpart, _, path = target[7:].partition("/")
        path = "/" + path
        host, _, port_s = hostpart.partition(":")
        port = int(port_s or 80)
        upstream, lane = dial(host, port, cfg)
        keep = [f"{method.decode()} {path} HTTP/1.1"]
        has_host = False
        for line in lines[1:]:
            low = line.lower()
            if low.startswith(b"proxy-connection"):
                continue
            if low.startswith(b"host:"):
                has_host = True
            keep.append(line.decode("latin1"))
        if not has_host:
            keep.append(f"Host: {host}")
        keep.append("Connection: close")
        upstream.sendall(("\r\n".join(keep) + "\r\n\r\n").encode("latin1") + rest)
        log(f"HTTP {lane} {host}{path}")
        relay(client, upstream)
    except Exception as exc:
        bump(failures=1)
        log(f"HTTP fail -> {exc}")
    finally:
        try:
            client.close()
        except OSError:
            pass


def serve(listener, handler, cfg):
    while not STOP.is_set():
        try:
            client, _addr = listener.accept()
        except OSError:
            if STOP.is_set():
                break
            continue
        with STATS_LOCK:
            if STATS["active"] >= MAX_CONNS:
                client.close()
                continue
            STATS["active"] += 1
            STATS["conns"] += 1
        def run(c=client, h=handler):
            try:
                h(c, cfg)
            finally:
                with STATS_LOCK:
                    STATS["active"] -= 1
        threading.Thread(target=run, daemon=True).start()


def load_route(state):
    cfg = chainlib.load_cfg()
    name = cfg["route"].get("active", "default")
    try:
        hops = chainlib.route_hops(cfg)
        state["route"] = {"name": name,
                          "hops": [{"name": h.get("name", "?"), "host": h["host"], "port": h["port"]}
                                   for h in hops]}
    except Exception as exc:
        state["route"] = {"name": name, "error": str(exc)}
    return cfg


def warmup_loop(cfg, path):
    while not STOP.wait(45):
        rows = {}
        for cc in cfg["geo"]["countries"]:
            port = chainlib.lane_port(cfg, cc)
            if not chainlib.port_open("127.0.0.1", port, 0.5):
                rows[cc] = {"ok": False, "error": "closed"}
                continue
            try:
                info = chainlib.exit_info(
                    cfg=cfg, hops=[{"type": "socks5", "host": "127.0.0.1", "port": port}],
                    timeout=18)
                rows[cc] = {"ok": bool(info.get("ip")), "ip": info.get("ip"),
                            "country": info.get("country"), "asn": info.get("asn")}
            except Exception as exc:
                rows[cc] = {"ok": False, "error": str(exc)[:80]}
        tmp = path + ".tmp"
        try:
            with open(tmp, "w") as fh:
                json.dump({"ts": time.time(), "lanes": rows}, fh)
            os.replace(tmp, path)
        except Exception:
            pass
        ready = [cc for cc, r in rows.items() if r.get("ok")]
        log("lanes ready: " + (",".join(ready) if ready else "base only"))


def rotation_loop(cfg, interval):
    while not STOP.wait(interval):
        try:
            import torctl
            torctl.newnym()
            state = {}
            load_route(state)
            info = chainlib.exit_info(cfg=cfg, timeout=20)
            log(f"rotated -> exit {info.get('ip')} {info.get('country')}")
        except Exception as exc:
            log(f"rotation failed: {exc}")


def write_status(path, state):
    while not STOP.wait(10):
        payload = dict(STATS)
        payload.update(state)
        payload["uptime"] = int(time.time() - STATS["started"])
        tmp = path + ".tmp"
        try:
            with open(tmp, "w") as fh:
                json.dump(payload, fh)
            os.replace(tmp, path)
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--status-file", required=True)
    ap.add_argument("--rotate", type=int, default=0)
    args = ap.parse_args()

    cfg = chainlib.load_cfg()
    socks_host, socks_port = chainlib.split_hostport(cfg["listen"]["socks"])
    http_host, http_port = chainlib.split_hostport(cfg["listen"]["http"])

    state = {}
    cfg = load_route(state)
    if "error" in state["route"]:
        log(f"route error: {state['route']['error']}")
        sys.exit(2)

    listeners = []
    for host, port, handler, name in ((socks_host, socks_port, handle_socks, "socks"),
                                      (http_host, http_port, handle_http, "http")):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(128)
        listeners.append(srv)
        threading.Thread(target=serve, args=(srv, handler, cfg), daemon=True).start()
        log(f"{name} listening on {host}:{port}")

    log("route: " + " -> ".join(
        f'{h["name"]}({h["host"]}:{h["port"]})' for h in state["route"]["hops"]))

    def stop(_sig, _frm):
        STOP.set()
        for srv in listeners:
            try:
                srv.close()
            except OSError:
                pass
        log("stopping")
        time.sleep(0.3)
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def hup(_sig, _frm):
        try:
            import torctl
            torctl.newnym()
            log("rotation requested (SIGHUP)")
        except Exception as exc:
            log(f"rotation failed: {exc}")

    signal.signal(signal.SIGHUP, hup)

    threading.Thread(target=warmup_loop,
                     args=(cfg, os.path.join(chainlib.RUN, "lanes.json")), daemon=True).start()

    if args.rotate > 0:
        threading.Thread(target=rotation_loop, args=(cfg, args.rotate), daemon=True).start()
        log(f"auto-rotation every {args.rotate}s")
    threading.Thread(target=write_status, args=(args.status_file, state), daemon=True).start()

    try:
        while not STOP.wait(1):
            pass
    except KeyboardInterrupt:
        stop(None, None)


if __name__ == "__main__":
    main()
