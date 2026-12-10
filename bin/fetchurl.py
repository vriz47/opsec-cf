#!/usr/bin/env python3
"""fetchurl - request a URL through the opsec chain and show what the far side saw."""

import argparse
import json
import os
import ssl
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import chainlib  # noqa: E402


def parse_url(url):
    scheme, _, rest = url.partition("://")
    if scheme not in ("http", "https"):
        raise SystemExit("only http:// and https:// supported")
    hostport, _, path = rest.partition("/")
    path = "/" + path
    host, _, port = hostport.partition(":")
    return scheme, host, int(port or (443 if scheme == "https" else 80)), path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--body", action="store_true", help="print the full body")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--header", action="append", default=[], help="extra request header k:v")
    args = ap.parse_args()

    cfg = chainlib.load_cfg()
    scheme, host, port, path = parse_url(args.url)
    headers = {}
    for item in args.header:
        k, _, v = item.partition(":")
        headers[k.strip()] = v.strip()

    hops = chainlib.route_hops(cfg)
    resp = chainlib.http_fetch(host, path, port=port, tls=(scheme == "https"),
                               cfg=cfg, hops=hops, headers=headers, timeout=40)
    info = chainlib.exit_info(cfg=cfg, hops=hops, timeout=20)

    if args.json:
        print(json.dumps({"url": args.url, "status": resp["status"],
                          "elapsed_ms": int(resp["elapsed"] * 1000),
                          "headers": resp["headers"], "exit": info,
                          "body": resp["body"].decode("utf-8", "replace")}, indent=2))
        return

    print(f"GET {args.url} -> {resp['status']} ({int(resp['elapsed']*1000)} ms)")
    print(f"exit: {info.get('ip')} {info.get('country') or ''} {info.get('asn') or ''}")
    print("headers:")
    for k, v in resp["headers"].items():
        print(f"  {k}: {v}")
    body = resp["body"].decode("utf-8", "replace")
    print("\nbody:")
    print(body if args.body else body[:1500])


if __name__ == "__main__":
    main()
