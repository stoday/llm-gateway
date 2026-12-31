"""容器健康檢查。用法：healthcheck.py unix <socket>｜tcp <port>｜alive <file>"""

import socket
import sys
import time
from pathlib import Path

kind, target = sys.argv[1:]
if kind == "alive":
    ok = time.time() - Path(target).stat().st_mtime < 30
elif kind == "unix":
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(target)
    s.sendall(b"GET /health HTTP/1.1\r\nHost: proxy\r\nConnection: close\r\n\r\n")
    ok = b" 200 " in s.recv(64)
else:
    socket.create_connection(("127.0.0.1", int(target)), 3).close()
    ok = True
sys.exit(0 if ok else 1)
