#!/data/data/com.termux/files/usr/bin/bash
# killswitch.sh - per-app fail-closed firewall (root required, never touches wifi)
set -uo pipefail

ROOT="${OPSEC_HOME:-$HOME/opsec}"
RUN="$ROOT/run"
STATE="$RUN/killswitch.json"
IPT="/system/bin/iptables"
IPT6="/system/bin/ip6tables"
SELF="$ROOT/bin/killswitch.sh"
ME="$(id -u)"

die() { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }
say() { printf '\033[36m%s\033[0m\n' "$*"; }

need_root() {
  su -c 'id -u' 2>/dev/null | grep -qx '0' || die "root tidak tersedia (KernelSU harus memberi izin su)"
}

case "${1:-}" in
  on|off|status|resolve) ;;
  *) echo "usage: killswitch.sh on --uid N [--pkg NAME] [--minutes M] [--force] | off | status"; exit 1 ;;
esac
CMD="$1"; shift

resolve_uid() {
  local pkg="$1"
  su -c "pm list packages -U | grep -F ' $pkg'" 2>/dev/null | grep -o 'uid:[0-9]*' | head -1 | cut -d: -f2
}

if [ "$CMD" = "resolve" ]; then
  pkg="${1:-}"; [ -n "$pkg" ] || die "butuh nama paket"
  uid=$(resolve_uid "$pkg")
  [ -n "$uid" ] || die "paket '$pkg' tidak ditemukan"
  echo "$uid"; exit 0
fi

if [ "$CMD" = "status" ]; then
  if [ -f "$STATE" ]; then cat "$STATE"; else echo '{"active": false}'; fi
  exit 0
fi

if [ "$CMD" = "off" ]; then
  if [ -f "$STATE" ]; then
    uid=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["uid"])' "$STATE" 2>/dev/null)
    [ -n "${uid:-}" ] && {
      cat > "$RUN/ks_restore.sh" <<EOF
$IPT -D OUTPUT -m owner --uid-owner $uid -o lo -j ACCEPT 2>/dev/null
$IPT -D OUTPUT -m owner --uid-owner $uid -j REJECT 2>/dev/null
$IPT6 -D OUTPUT -m owner --uid-owner $uid -o lo -j ACCEPT 2>/dev/null
$IPT6 -D OUTPUT -m owner --uid-owner $uid -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null
exit 0
EOF
      su -c "/system/bin/sh $RUN/ks_restore.sh" >/dev/null 2>&1
      say "killswitch dilepas untuk uid $uid"
    }
    rm -f "$STATE" "$RUN/ks_restore.sh"
  else
    say "killswitch memang tidak aktif"
  fi
  exit 0
fi

# --- on ---
UID_=""; PKG=""; MINUTES=20; FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --uid) UID_="${2:-}"; shift 2 ;;
    --pkg) PKG="${2:-}"; shift 2 ;;
    --minutes) MINUTES="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    *) die "arg tak dikenal: $1" ;;
  esac
done

if [ -z "$UID_" ] && [ -n "$PKG" ]; then
  UID_=$(resolve_uid "$PKG") || true
fi
[ -n "$UID_" ] || die "butuh --uid N atau --pkg <nama>"
[[ "$UID_" =~ ^[0-9]+$ ]] || die "uid tidak valid: $UID_"
[[ "$MINUTES" =~ ^[0-9]+$ ]] || die "minutes tidak valid"

if [ "$UID_" = "0" ] || [ "$UID_" = "1000" ] || [ "$UID_" = "2000" ] || [ "$UID_" -lt 10000 ]; then
  [ "$FORCE" -eq 1 ] || die "uid $UID_ adalah sistem - tolak. pakai --force kalau benar-benar paham risikonya"
fi
if [ "$UID_" = "$ME" ]; then
  die "uid $UID_ = Termux sendiri (tor & proxy jalan di uid ini) - diblokir justru mematikan rantai"
fi

need_root

cat > "$RUN/ks_apply.sh" <<EOF
#!/system/bin/sh
$IPT -C OUTPUT -m owner --uid-owner $UID_ -j REJECT 2>/dev/null && $IPT -D OUTPUT -m owner --uid-owner $UID_ -j REJECT 2>/dev/null
$IPT -C OUTPUT -m owner --uid-owner $UID_ -o lo -j ACCEPT 2>/dev/null && $IPT -D OUTPUT -m owner --uid-owner $UID_ -o lo -j ACCEPT 2>/dev/null
$IPT -I OUTPUT 1 -m owner --uid-owner $UID_ -o lo -j ACCEPT
$IPT -I OUTPUT 2 -m owner --uid-owner $UID_ -j REJECT --reject-with icmp-port-unreachable
$IPT6 -I OUTPUT 1 -m owner --uid-owner $UID_ -o lo -j ACCEPT
$IPT6 -I OUTPUT 2 -m owner --uid-owner $UID_ -j REJECT --reject-with icmp6-port-unreachable
exit 0
EOF
chmod 700 "$RUN/ks_apply.sh"
su -c "/system/bin/sh $RUN/ks_apply.sh" || die "gagal pasang aturan iptables"

rules=$(su -c "$IPT -S OUTPUT" 2>/dev/null | grep -c "uid-owner $UID_")
[ "$rules" -ge 2 ] || die "aturan tidak terpasang (cek: su -c '$IPT -S OUTPUT')"

expires=$(date -d "+${MINUTES} minutes" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "+${MINUTES}m")
python3 - "$STATE" "$UID_" "$PKG" "$MINUTES" "$expires" <<'PY'
import json, sys, time
path, uid, pkg, minutes, expires = sys.argv[1:6]
json.dump({"active": True, "uid": int(uid), "pkg": pkg,
           "minutes": int(minutes), "expires": expires,
           "ts": int(time.time())}, open(path, "w"), indent=2)
PY

say "killswitch aktif: uid $UID_${PKG:+ ($PKG)} -> hanya loopback, sisanya REJECT"
say "auto-restore dalam ${MINUTES} menit (opsec killswitch off untuk sekarang)"

if [ "${MINUTES}" -gt 0 ]; then
  setsid nohup bash -c "sleep $((MINUTES*60)); OPSEC_HOME='$ROOT' '$SELF' off >/dev/null 2>&1" \
    >/dev/null 2>&1 &
  echo $! > "$RUN/ks_watchdog.pid"
fi
