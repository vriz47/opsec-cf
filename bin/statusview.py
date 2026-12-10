#!/usr/bin/env python3
"""statusview - one screen of truth for the opsec stack."""

import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import chainlib  # noqa: E402

G, Y, R, C, D, B, E = "\033[32m", "\033[33m", "\033[31m", "\033[36m", "\033[2m", "\033[1m", "\033[0m"


def up(hostport):
    return chainlib.port_open(*chainlib.split_hostport(hostport), timeout=0.7)


def row(key, state, detail=""):
    color = {"UP": G, "DOWN": R, "PART": Y, "OFF": D}.get(state, C)
    print(f"  {B}{key:12}{E} {color}{state:5}{E} {D}{detail}{E}")


def main():
    cfg = chainlib.load_cfg()
    print(f"{B}opsec{E} {D}{time.strftime('%Y-%m-%d %H:%M:%S')}{E}")

    if up(cfg["listen"]["socks"]):
        detail = ""
        try:
            with open(os.path.join(chainlib.RUN, "chain.json")) as fh:
                st = json.load(fh)
            detail = f"conns {st.get('conns', 0)} active {st.get('active', 0)} fail {st.get('failures', 0)}"
            lanes = st.get("lanes") or {}
            if lanes:
                detail += " | " + " ".join(f"{k.split(':')[-1]}:{v}" for k, v in
                                           sorted(lanes.items(), key=lambda kv: -kv[1])[:6])
        except Exception:
            pass
        row("socks", "UP", f'{cfg["listen"]["socks"]} {detail}')
    else:
        row("socks", "DOWN", cfg["listen"]["socks"])

    row("http", "UP" if up(cfg["listen"]["http"]) else "DOWN", cfg["listen"]["http"])
    row("dns guard", "UP" if up(cfg["listen"]["dns"]) else "DOWN", cfg["listen"]["dns"])

    tor_socks = up(cfg["tor"]["socks"])
    bootstrap = ""
    try:
        import torctl
        st = torctl.status(cfg)
        if st.get("bootstrap"):
            for tok in st["bootstrap"].split():
                if tok.startswith("PROGRESS=") or tok.startswith("SUMMARY="):
                    bootstrap += tok + " "
            bootstrap = bootstrap.strip()
        if st.get("circuits") is not None:
            bootstrap += f" | circuits {st['circuits']}"
    except Exception:
        pass
    row("tor", "UP" if tor_socks else "DOWN", bootstrap or cfg["tor"]["socks"])

    lanes = []
    for cc in cfg["geo"]["countries"]:
        port = chainlib.lane_port(cfg, cc)
        lanes.append(f"{cc}:{port}{'' if up(f'127.0.0.1:{port}') else '(x)'}")
    row("geo lanes", "UP" if lanes else "OFF", " ".join(lanes))

    try:
        active = cfg["route"]["active"]
        raw = cfg["route"]["routes"][active]["hops"]
        parts = []
        for hop in raw:
            if hop.get("type") == "torlane":
                parts.append("tor:" + str(hop.get("country") or "auto"))
            else:
                parts.append(hop.get("name") or f'{hop.get("host")}:{hop.get("port")}')
        ready = chainlib.ready_lanes(cfg)
        detail = " -> ".join(parts)
        if ready:
            detail += f"  [{D}ready: {','.join(ready)}{E}]"
        row("route", "UP", f"{active}: {detail}")
    except Exception as exc:
        row("route", "DOWN", str(exc)[:70])

    try:
        with open(os.path.join(chainlib.RUN, "exit.json")) as fh:
            ex = json.load(fh)
        age = int(time.time() - ex.get("ts", 0))
        row("exit", "UP" if ex.get("ip") else "PART",
            f'{ex.get("ip")} {ex.get("country") or ""} {ex.get("asn") or ""} {D}({age}s ago){E}')
    except Exception:
        row("exit", "PART", "unknown (run: opsec newid)")

    try:
        with open(os.path.join(chainlib.RUN, "killswitch.json")) as fh:
            ks = json.load(fh)
        if ks.get("active"):
            row("killswitch", "UP", f'uid {ks.get("uid")} ({ks.get("pkg")}) until {ks.get("expires")}')
        else:
            row("killswitch", "OFF", "per-app firewall not engaged")
    except Exception:
        row("killswitch", "OFF", "per-app firewall not engaged")

    print(f"{D}  fail-closed: front-end never dials direct - a dead hop means a dead request{E}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
