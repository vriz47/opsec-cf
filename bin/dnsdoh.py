#!/usr/bin/env python3
"""dnsdoh - local DNS stub that resolves over DoH *through the proxy chain*.

Point tools at 127.0.0.1:5353 (udp+tcp). Queries never travel over plaintext
port 53, and the DoH connection itself is inside the same hide chain, so the
resolver only ever sees the exit node.
"""

import argparse
import os
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import chainlib  # noqa: E402

CACHE = {}
CACHE_LOCK = threading.Lock()
CACHE_TTL = 90


def log(msg):
    sys.stdout.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
    sys.stdout.flush()


def question_end(msg):
    off = 12
    while off < len(msg):
        ln = msg[off]
        if ln == 0:
            return off + 5
        off += 1 + ln
    return len(msg)


def servfail(query):
    if len(query) < 12:
        return b""
    qend = question_end(query)
    header = query[:2] + b"\x81\x82" + query[4:6] + b"\x00\x00\x00\x00\x00\x00"
    return header + query[12:qend]


def resolve(query, cfg):
    key = bytes(query[:2]) + bytes(query[12:])
    now = time.time()
    with CACHE_LOCK:
        hit = CACHE.get(key)
        if hit and hit[1] > now:
            return hit[0]
    try:
        answer = chainlib.doh_query(query, cfg=cfg)
    except Exception as exc:
        log(f"doh fail: {exc}")
        return servfail(query)
    with CACHE_LOCK:
        if len(CACHE) > 2048:
            CACHE.clear()
        CACHE[key] = (answer, now + CACHE_TTL)
    return answer


def udp_loop(addr, cfg):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(addr)
    log(f"udp listening on {addr[0]}:{addr[1]}")
    while True:
        data, peer = srv.recvfrom(4096)
        def work(q=data, p=peer):
            srv.sendto(resolve(q, cfg), p)
        threading.Thread(target=work, daemon=True).start()


def tcp_loop(addr, cfg):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(addr)
    srv.listen(32)
    log(f"tcp listening on {addr[0]}:{addr[1]}")
    while True:
        conn, _ = srv.accept()
        def work(c=conn):
            try:
                ln = struct.unpack(">H", chainlib.recv_exact(c, 2))[0]
                q = chainlib.recv_exact(c, ln)
                ans = resolve(q, cfg)
                c.sendall(struct.pack(">H", len(ans)) + ans)
            except Exception:
                pass
            finally:
                c.close()
        threading.Thread(target=work, daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen")
    args = ap.parse_args()
    cfg = chainlib.load_cfg()
    host, port = chainlib.split_hostport(args.listen or cfg["listen"]["dns"])
    threading.Thread(target=tcp_loop, args=((host, port), cfg), daemon=True).start()
    try:
        udp_loop((host, port), cfg)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
