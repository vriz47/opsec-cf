# opsec-cf

Fork opsec yang disiapkan untuk Cloudflare Container. Container menjalankan tor fleet + chainproxy, lalu `cf-bridge.py` menyediakan `/fetch` untuk Worker.

Deploy Worker akan memakai image `python:3.12-slim`, meng-clone repo ini, install `tor`, lalu start `cf-entrypoint.sh`.
