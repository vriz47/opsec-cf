#!/bin/bash
set -e
export HOME=/root
export PREFIX=/usr
ln -sfn /opt/opsec-cf /root/opsec
cd /opt/opsec-cf
./opsec up
exec python3 /opt/opsec-cf/cf-bridge.py
