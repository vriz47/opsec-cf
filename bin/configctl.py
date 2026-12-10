#!/usr/bin/env python3
"""configctl - tiny config front-end used by the opsec CLI."""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import chainlib  # noqa: E402


def die(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(2)


def parse_hop(token, cfg):
    token = token.strip()
    if not token:
        die("empty hop token")
    if token.startswith("socks5://"):
        hostport = token[len("socks5://"):]
        host, _, port = hostport.rpartition(":")
        if not host or not port.isdigit():
            die(f"bad socks5 hop: {token}")
        return {"type": "socks5", "host": host, "port": int(port),
                "name": f"socks:{host}:{port}"}
    if token == "tor":
        return {"type": "torlane", "country": "auto", "name": "tor:auto"}
    if token.startswith("tor:"):
        cc = token[4:].lower()
        countries = [c.lower() for c in cfg["geo"]["countries"]]
        if cc not in ("auto", "random") and cc not in countries:
            die(f"country '{cc}' not in geo lanes ({','.join(countries)}) - run: opsec geo set")
        return {"type": "torlane", "country": cc, "name": f"tor:{cc}"}
    die(f"unknown hop token: {token}")


def main():
    if len(sys.argv) < 2:
        die("usage: configctl <cmd> [args]")
    cmd = sys.argv[1]
    cfg = chainlib.load_cfg()

    if cmd == "geo-set":
        codes = [c.lower() for c in sys.argv[2].replace(",", " ").split()]
        if not codes:
            die("geo-set needs at least one country code")
        for cc in codes:
            if len(cc) != 2 or not cc.isalpha():
                die(f"invalid country code: {cc}")
        cfg["geo"]["countries"] = codes
        chainlib.save_cfg(cfg)
        print(json.dumps({"countries": codes}))

    elif cmd == "route-set":
        name, spec = sys.argv[2], sys.argv[3]
        hops = [parse_hop(tok, cfg) for tok in spec.split(",")]
        if not hops:
            die("route needs at least one hop")
        cfg["route"]["routes"][name] = {"hops": hops}
        chainlib.save_cfg(cfg)
        print(f"route '{name}' = " + " -> ".join(h["name"] for h in hops))

    elif cmd == "route-use":
        name = sys.argv[2]
        if name not in cfg["route"]["routes"]:
            die(f"no route named '{name}'")
        cfg["route"]["active"] = name
        chainlib.save_cfg(cfg)
        print(f"active route: {name}")

    elif cmd == "route-list":
        for name, route in cfg["route"]["routes"].items():
            mark = "*" if name == cfg["route"]["active"] else " "
            hops = " -> ".join(parse_hop(tok, cfg)["name"] if isinstance(tok, str) else
                               chainlib.resolve_hop(tok, cfg)["name"] for tok in route["hops"])
            print(f"{mark} {name:12} {hops}")

    elif cmd == "route-show":
        hops = chainlib.route_hops(cfg)
        print(json.dumps({"active": cfg["route"]["active"],
                          "hops": [{"name": h["name"], "host": h["host"], "port": h["port"]}
                                   for h in hops]}, indent=2))

    elif cmd == "get":
        node = cfg
        for part in sys.argv[2].split("."):
            node = node[part]
        print(node if isinstance(node, str) else json.dumps(node))

    elif cmd == "set-rotate":
        cfg["geo"]["rotate_seconds"] = int(sys.argv[2])
        chainlib.save_cfg(cfg)
        print(f"rotate_seconds = {sys.argv[2]}")

    else:
        die(f"unknown command: {cmd}")


if __name__ == "__main__":
    main()
