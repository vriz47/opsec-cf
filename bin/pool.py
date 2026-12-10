#!/usr/bin/env python3
"""pool - country-tagged SOCKS5 pool: harvest, probe, rank, compose chains.

Candidates are always probed *through the Tor layer*, so the proxies never see
the real address while we measure them. Only proxies that answer with a clean
country and sane latency are kept.
"""

import argparse
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import chainlib  # noqa: E402

LINE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$")
URL_RE = re.compile(r"(?:socks5|socks4|https?)://([^/\s:]+):(\d+)")


def pool_path(cfg):
    path = cfg["pool"]["file"]
    return path if os.path.isabs(path) else os.path.join(chainlib.ROOT, path)


def load_pool(cfg):
    try:
        with open(pool_path(cfg), "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {"updated": 0, "proxies": []}


def save_pool(cfg, pool):
    path = pool_path(cfg)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(pool, fh, indent=2)
    os.replace(tmp, path)


def parse_candidates(text):
    found = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = LINE.match(line)
        if m:
            found.add((m.group(1), int(m.group(2))))
            continue
        for m in URL_RE.finditer(line):
            found.add((m.group(1), int(m.group(2))))
    return found


def fetch_source(url, cfg, through_chain=True):
    host, _, rest = url.partition("://")[2].partition("/")
    path = "/" + rest
    headers = {"User-Agent": "Mozilla/5.0"}
    if through_chain:
        try:
            r = chainlib.http_fetch(host, path, port=443, tls=True, cfg=cfg,
                                    headers=headers, timeout=25)
            return r["body"].decode("utf-8", "replace")
        except Exception:
            pass
    r = chainlib.direct_fetch(host, path, port=443, tls=True, headers=headers, timeout=20)
    return r["body"].decode("utf-8", "replace")


def cmd_refresh(cfg, args):
    url = cfg["pool"]["probe"]["url"]
    host, _, rest = url.partition("://")[2].partition("/")
    path = "/" + rest
    candidates = set()
    for src in cfg["pool"]["sources"]:
        try:
            text = fetch_source(src, cfg, through_chain=args.via_tor)
            got = parse_candidates(text)
            candidates |= got
            print(f"  {src.split('/')[2]:32} +{len(got)}")
        except Exception as exc:
            print(f"  {src.split('/')[2]:32} ! {exc}")
    out = os.path.join(chainlib.RUN, "pool.candidates.txt")
    with open(out, "w", encoding="utf-8") as fh:
        for host_, port in sorted(candidates):
            fh.write(f"{host_}:{port}\n")
    print(f"candidates: {len(candidates)} -> {out}")
    print(f"probe target: {host}{path}")


def probe_one(cand, cfg, timeout):
    host, port = cand
    probe = cfg["pool"]["probe"]
    hops = chainlib.route_hops(cfg) + [
        {"type": "socks5", "host": host, "port": port}]
    url = probe["url"]
    phost, _, rest = url.partition("://")[2].partition("/")
    ppath = "/" + rest
    started = time.time()
    try:
        r = chainlib.http_fetch(phost, ppath, port=80, tls=False, cfg=cfg, hops=hops,
                                headers={"User-Agent": "curl/8"}, timeout=timeout)
        data = json.loads(r["body"].decode("utf-8", "replace"))
    except Exception as exc:
        return {"host": host, "port": port, "error": str(exc)[:120]}
    if data.get("status") != "success":
        return {"host": host, "port": port, "error": "probe status != success"}
    ms = int((time.time() - started) * 1000)
    cc = (data.get("countryCode") or "??").lower()
    is_proxy = bool(data.get("proxy"))
    hosting = bool(data.get("hosting"))
    score = 1000 - min(ms, 900)
    score += 120 if not is_proxy else 0
    score += 60 if not hosting else 0
    return {"host": host, "port": port, "cc": cc, "ms": ms, "anonymity": not is_proxy,
            "hosting": hosting, "exit": data.get("query"), "score": score,
            "seen": int(time.time())}


def cmd_probe(cfg, args):
    path = os.path.join(chainlib.RUN, "pool.candidates.txt")
    if not os.path.exists(path):
        print("no candidates; run: opsec pool refresh")
        return 2
    cands = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = LINE.match(line.strip())
            if m:
                cands.append((m.group(1), int(m.group(2))))
    if args.country:
        wanted = set(c.strip().lower() for c in args.country.split(","))
    else:
        wanted = None
    cands = cands[: args.limit] if args.limit else cands
    print(f"probing {len(cands)} candidates through tor (workers={args.workers}) ...")

    pool = load_pool(cfg)
    by_key = {(p["host"], p["port"]): p for p in pool["proxies"]}
    ok = 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = [ex.submit(probe_one, c, cfg, cfg["pool"]["probe"]["timeout"]) for c in cands]
        for idx, fut in enumerate(futures, 1):
            res = fut.result()
            if "error" in res:
                continue
            if wanted and res["cc"] not in wanted:
                continue
            by_key[(res["host"], res["port"])] = res
            ok += 1
            print(f"  + {res['host']}:{res['port']:5} {res['cc']} {res['ms']:5}ms score={res['score']}")
            if idx % 25 == 0:
                print(f"    ... {idx}/{len(cands)}")
    pool["proxies"] = sorted(by_key.values(), key=lambda p: -p.get("score", 0))
    pool["updated"] = int(time.time())
    save_pool(cfg, pool)
    print(f"healthy: {ok} | pool size: {len(pool['proxies'])} -> {pool_path(cfg)}")
    return 0


def cmd_list(cfg, args):
    pool = load_pool(cfg)
    rows = pool["proxies"]
    if args.country:
        wanted = set(c.strip().lower() for c in args.country.split(","))
        rows = [r for r in rows if r.get("cc") in wanted]
    rows = rows[: args.limit] if args.limit else rows
    if not rows:
        print("pool empty; run: opsec pool refresh && opsec pool probe")
        return 1
    print(f"{'proxy':24} {'cc':3} {'ms':>6} {'anon':5} {'score':>5}  {'exit'}")
    for r in rows:
        print(f"{r['host']+':'+str(r['port']):24} {r.get('cc','??'):3} {r.get('ms',0):6} "
              f"{'yes' if r.get('anonymity') else 'no':5} {r.get('score',0):5}  {r.get('exit','-')}")
    return 0


def cmd_best(cfg, args):
    pool = load_pool(cfg)
    wanted = [c.strip().lower() for c in args.country.split(",")] if args.country else None
    rows = [r for r in pool["proxies"] if not wanted or r.get("cc") in wanted]
    rows = sorted(rows, key=lambda r: -r.get("score", 0))[: args.n]
    for r in rows:
        print(f"{r['host']}:{r['port']}")
    return 0 if rows else 1


def cmd_compose(cfg, args):
    pool = load_pool(cfg)
    countries = [c.strip().lower() for c in args.countries.split(",") if c.strip()]
    hops = [{"type": "torlane", "country": "auto"}]
    used = []
    for cc in countries:
        rows = sorted([r for r in pool["proxies"] if r.get("cc") == cc],
                      key=lambda r: -r.get("score", 0))
        if not rows:
            print(f"  ! no healthy proxy for {cc}")
            continue
        pick = rows[0]
        hops.append({"type": "socks5", "host": pick["host"], "port": pick["port"],
                     "name": f"{cc}:{pick['host']}"})
        used.append(cc)
    name = args.name or "custom"
    cfg["route"]["routes"][name] = {"hops": hops}
    cfg["route"]["active"] = name
    chainlib.save_cfg(cfg)
    print(f"route '{name}' -> " + " -> ".join(
        (h.get("name") or h.get("country") or "tor") for h in hops))
    print("restart the front-end to apply: opsec restart")
    return 0 if used else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("refresh")
    p.add_argument("--via-tor", action="store_true", default=True)
    p.add_argument("--direct", dest="via_tor", action="store_false")

    p = sub.add_parser("probe")
    p.add_argument("--limit", type=int, default=400)
    p.add_argument("--workers", type=int, default=12)
    p.add_argument("--country")

    p = sub.add_parser("list")
    p.add_argument("--country")
    p.add_argument("--limit", type=int, default=40)

    p = sub.add_parser("best")
    p.add_argument("--country", default="")
    p.add_argument("--n", type=int, default=3)

    p = sub.add_parser("compose")
    p.add_argument("--countries", required=True)
    p.add_argument("--name")
    args = ap.parse_args()

    cfg = chainlib.load_cfg()
    fn = {"refresh": cmd_refresh, "probe": cmd_probe, "list": cmd_list,
          "best": cmd_best, "compose": cmd_compose}[args.cmd]
    sys.exit(fn(cfg, args) or 0)


if __name__ == "__main__":
    main()
