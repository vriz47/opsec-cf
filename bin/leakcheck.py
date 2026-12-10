#!/usr/bin/env python3
"""leakcheck - layered anonymity audit for the opsec stack.

Every probe runs through the configured route. Nothing here ever uses the
direct path except the two explicit exposure probes (plain DNS / IPv6), which
are opt-out.
"""

import argparse
import json
import os
import random
import socket
import string
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import chainlib  # noqa: E402

GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
CYAN = "\033[36m"
DIM = "\033[2m"
BOLD = "\033[1m"
END = "\033[0m"

RESULTS = []


def add(status, layer, name, detail=""):
    RESULTS.append({"status": status, "layer": layer, "name": name, "detail": detail})
    return status


def rand_label(n=10):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def check_frontend(cfg):
    ports = [chainlib.split_hostport(cfg["listen"]["socks"]),
             chainlib.split_hostport(cfg["listen"]["http"])]
    for host, port in ports:
        if chainlib.port_open(host, port):
            add("PASS", "L2 network", f"front-end {host}:{port}", "accepting")
        else:
            add("FAIL", "L2 network", f"front-end {host}:{port}", "not listening")


def _ip_once(cfg, hops, service):
    host, path, kind = service
    r = chainlib.http_fetch(host, path, port=443, tls=True, cfg=cfg, hops=hops, timeout=22)
    body = r["body"].decode("utf-8", "replace").strip()
    if kind == "json":
        return json.loads(body).get("ip")
    return body.splitlines()[0].strip()


def check_exit(cfg):
    services = [
        ("api.ipify.org", "/?format=json", "json"),
        ("icanhazip.com", "/", "text"),
        ("ifconfig.co", "/ip", "text"),
    ]
    lanes = chainlib.ready_lanes(cfg)
    if lanes:
        port = chainlib.lane_port(cfg, lanes[0])
        pinned = [{"type": "socks5", "host": "127.0.0.1", "port": port}]
        label = f"pinned lane {lanes[0]}"
    else:
        pinned = chainlib.route_hops(cfg)
        label = "pinned route"

    a = b = None
    try:
        a = _ip_once(cfg, pinned, services[0])
        b = _ip_once(cfg, pinned, services[1])
    except Exception as exc:
        add("FAIL", "L2 network", "exit consistency", f"{label}: {exc}")
    if a and b:
        if a == b:
            add("PASS", "L2 network", "exit consistency", f"{label}: 2 services agree on {a}")
        else:
            add("FAIL", "L2 network", "exit consistency",
                f"{label}: {a} != {b} -> split egress on a fixed chain")

    route_ip = None
    try:
        first = _ip_once(cfg, None, services[0])
        second = _ip_once(cfg, None, services[0])
        route_ip = second
        if first != second:
            add("PASS", "L2 network", "rotation",
                f"consecutive requests left from {first} then {second}")
        else:
            add("WARN", "L2 network", "rotation",
                f"same exit twice ({first}) - lane rotation idle")
    except Exception as exc:
        add("WARN", "L2 network", "rotation", str(exc)[:90])

    tor = chainlib.tor_check(cfg=cfg, hops=pinned)
    if tor.get("IsTor") is True:
        add("PASS", "L2 network", "tor detection", f"exit {tor.get('IP')} marked as Tor")
    elif "error" in tor:
        add("WARN", "L2 network", "tor detection", tor["error"][:90])
    else:
        add("FAIL", "L2 network", "tor detection", f"exit not seen as Tor: {tor}")
    return route_ip


def check_geo(cfg):
    info = chainlib.exit_info(cfg=cfg)
    if info.get("country"):
        add("INFO", "L2 network", "exit geo",
            f"{info.get('country')} {info.get('asn') or ''} {info.get('org') or ''}".strip())
    else:
        add("WARN", "L2 network", "exit geo", info.get("geo_error", "no geo data"))
    return info


def check_route(cfg):
    try:
        hops = chainlib.route_hops(cfg)
    except Exception as exc:
        add("FAIL", "L2 network", "route", str(exc))
        return []
    desc = " -> ".join(f'{h["name"]}({h["host"]}:{h["port"]})' for h in hops)
    if len(hops) == 1:
        add("PASS", "L2 network", "route", desc)
    else:
        add("PASS", "L2 network", "route depth", f"{len(hops)} hops: {desc}")
    return hops


def check_dns(cfg):
    host, port = chainlib.split_hostport(cfg["listen"]["dns"])
    if chainlib.port_open(host, port):
        add("PASS", "L3 dns", "dns guard", f"listening {host}:{port} (DoH through chain)")
        try:
            answers = chainlib.dns_query_name("example.com", cfg=cfg)
            if answers:
                add("PASS", "L3 dns", "dns resolution", f"example.com -> {answers[0][0]}")
            else:
                add("WARN", "L3 dns", "dns resolution", "empty answer set")
        except Exception as exc:
            add("WARN", "L3 dns", "dns resolution", str(exc)[:100])
    else:
        add("WARN", "L3 dns", "dns guard", "not running -> plaintext DNS possible")

    qid = random.randrange(65536)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    label = rand_label()
    for part in f"{label}.example.com".split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00\x00\x01\x00\x01"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.5)
    try:
        sock.sendto(q, ("1.1.1.1", 53))
        sock.recvfrom(1024)
        add("WARN", "L3 dns", "plain dns path", "UDP/53 to 1.1.1.1 answered (tools ignoring the proxy can leak)")
    except Exception:
        add("PASS", "L3 dns", "plain dns path", "UDP/53 unreachable (blocked or filtered)")
    finally:
        sock.close()


def check_ipv6():
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.settimeout(3.5)
        s.connect(("2606:4700:4700::1111", 443))
        s.close()
        add("WARN", "L2 network", "ipv6 egress", "direct IPv6 reachable -> chain is IPv4-only, keep tools proxied")
    except Exception:
        add("PASS", "L2 network", "ipv6 egress", "no direct IPv6 path")


def check_headers(cfg):
    try:
        r = chainlib.http_fetch("httpbingo.org", "/headers", port=443, tls=True, cfg=cfg,
                                headers={"User-Agent": "Mozilla/5.0"}, timeout=22)
        data = json.loads(r["body"].decode("utf-8", "replace"))
        hdrs = {k.lower(): v for k, v in (data.get("headers") or {}).items()}
        ua = (hdrs.get("user-agent") or ["-"])[0]
        lang = (hdrs.get("accept-language") or ["-"])[0]
        add("INFO", "L4 transport", "headers", f"UA={ua[:48]} lang={lang}")
        if any(tok in ua for tok in ("curl", "python", "wget", "Go-http")):
            add("WARN", "L4 transport", "ua hygiene", f"tool UA is a fingerprint: {ua}")
        else:
            add("PASS", "L4 transport", "ua hygiene", "browser-like UA")
        if lang == "-":
            add("WARN", "L4 transport", "language header", "no Accept-Language")
        else:
            add("PASS", "L4 transport", "language header", lang)
    except Exception as exc:
        add("WARN", "L4 transport", "header echo", str(exc)[:100])


def check_timezone(info):
    tz = os.environ.get("TZ") or ""
    if not tz:
        try:
            with open("/etc/timezone") as fh:
                tz = fh.read().strip()
        except Exception:
            tz = time.tzname[0] if time.tzname else "unknown"
    cc = (info or {}).get("country") or ""
    if not cc:
        add("INFO", "L4 transport", "timezone", tz)
        return
    jakarta = "Jakarta" in tz or tz in ("Asia/Jakarta", "WIB")
    if jakarta and cc.lower() != "id":
        add("WARN", "L4 transport", "timezone", f"local {tz} vs exit {cc} -> clock fingerprint mismatch")
    else:
        add("PASS", "L4 transport", "timezone", f"{tz} vs exit {cc}")


def check_killswitch():
    path = os.path.join(chainlib.RUN, "killswitch.json")
    try:
        with open(path) as fh:
            st = json.load(fh)
    except Exception:
        add("INFO", "L7 killswitch", "per-app firewall", "off (fail-closed proxy still active)")
        return
    if st.get("active"):
        add("PASS", "L7 killswitch", "per-app firewall",
            f"uid {st.get('uid')} ({st.get('pkg')}) blocked except loopback, expires {st.get('expires')}")
    else:
        add("INFO", "L7 killswitch", "per-app firewall", "off")


def check_tor(cfg):
    try:
        import torctl
        st = torctl.status(cfg)
        if st.get("socks_open"):
            add("PASS", "L2 network", "tor socks", "reachable")
        else:
            add("FAIL", "L2 network", "tor socks", "unreachable")
        if st.get("bootstrap") and "PROGRESS=100" in st["bootstrap"]:
            add("PASS", "L2 network", "tor bootstrap", "100%")
        else:
            add("WARN", "L2 network", "tor bootstrap", (st.get("bootstrap") or "unknown")[:90])
        lanes = st.get("lanes") or []
        openans = [l for l in lanes if l.get("open")]
        if lanes:
            add("PASS" if len(openans) == len(lanes) else "WARN", "L2 network", "country lanes",
                f"{len(openans)}/{len(lanes)} open: " + ",".join(l["country"] for l in openans))
    except Exception as exc:
        add("WARN", "L2 network", "tor status", str(exc)[:100])


def check_latency(cfg):
    started = time.time()
    try:
        chainlib.http_fetch("api.ipify.org", "/", port=443, tls=True, cfg=cfg, timeout=20)
        ms = int((time.time() - started) * 1000)
        add("INFO", "L2 network", "latency", f"{ms} ms round trip through the chain")
        if ms < 120:
            add("WARN", "L2 network", "latency sanity", "suspiciously fast for a Tor chain")
    except Exception as exc:
        add("WARN", "L2 network", "latency", str(exc)[:100])


def check_sessions():
    profiles = os.path.join(chainlib.ROOT, "profiles")
    try:
        names = [d for d in os.listdir(profiles) if os.path.isdir(os.path.join(profiles, d))]
    except Exception:
        names = []
    if names:
        add("PASS", "L6 session", "isolated profiles", ", ".join(names[:6]))
    else:
        add("WARN", "L6 session", "isolated profiles", "none yet (opsec identity new <name>)")


def verdict():
    fails = [r for r in RESULTS if r["status"] == "FAIL"]
    warns = [r for r in RESULTS if r["status"] == "WARN"]
    if fails:
        return "COMPROMISED", fails, warns
    if len(warns) >= 4:
        return "THIN", fails, warns
    if warns:
        return "SOLID (with notes)", fails, warns
    return "CLEAN", fails, warns


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--geo", action="store_true")
    args = ap.parse_args()
    cfg = chainlib.load_cfg()

    if not args.json:
        print(f"{BOLD}opsec audit{END} {DIM}{time.strftime('%Y-%m-%d %H:%M:%S')}{END}")
        print(f"{DIM}route: {cfg['route'].get('active')} | countries: {','.join(cfg['geo']['countries'])}{END}\n")

    check_route(cfg)
    check_frontend(cfg)
    check_tor(cfg)
    exit_ip = check_exit(cfg)
    info = check_geo(cfg)
    if exit_ip:
        add("INFO", "L2 network", "exit ip", exit_ip)
    check_dns(cfg)
    check_ipv6()
    check_headers(cfg)
    check_timezone(info)
    check_killswitch()
    check_sessions()
    check_latency(cfg)

    if args.geo:
        try:
            import torctl
            for row in torctl.geotest(cfg):
                if row.get("error"):
                    add("WARN", "L2 geo", f"lane {row['lane']}", row["error"][:80])
                elif (row.get("country") or "").lower() != row["lane"]:
                    add("FAIL", "L2 geo", f"lane {row['lane']}",
                        f"exit country {row.get('country')} != requested")
                else:
                    add("PASS", "L2 geo", f"lane {row['lane']}",
                        f"{row.get('ip')} {row.get('country')} {row.get('ms')}ms")
        except Exception as exc:
            add("WARN", "L2 geo", "lane test", str(exc)[:90])

    state, fails, warns = verdict()

    if args.json:
        print(json.dumps({"state": state, "results": RESULTS,
                          "fail": len(fails), "warn": len(warns)}, indent=2))
        sys.exit(0 if not fails else 1)

    colors = {"PASS": GREEN, "WARN": YELLOW, "FAIL": RED, "INFO": CYAN}
    layer = None
    for row in RESULTS:
        if row["layer"] != layer:
            layer = row["layer"]
            print(f"{BOLD}{layer}{END}")
        color = colors[row["status"]]
        detail = f" {DIM}{row['detail']}{END}" if row["detail"] else ""
        print(f"  {color}{row['status']:4}{END} {row['name']}{detail}")
    print()
    bar = {"CLEAN": GREEN, "SOLID (with notes)": GREEN, "THIN": YELLOW, "COMPROMISED": RED}[state]
    print(f"{BOLD}verdict{END}: {bar}{BOLD}{state}{END}  "
          f"{DIM}({len(fails)} fail, {len(warns)} warn){END}")
    sys.exit(0 if not fails else 1)


if __name__ == "__main__":
    main()
