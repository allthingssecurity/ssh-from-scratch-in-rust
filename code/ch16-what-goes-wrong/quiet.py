#!/usr/bin/env python3
"""A caller who connects and never says a word (chapter 16, section 16.7).

    python3 ch16-what-goes-wrong/quiet.py PORT [SECONDS]

Connects to 127.0.0.1:PORT, reads what the box sends, and prints how long
the box kept the line open. Gives up by itself after SECONDS (10).
Standard library only.
"""
import socket
import sys
import time

port = int(sys.argv[1])
limit = float(sys.argv[2]) if len(sys.argv) > 2 else 10.0
s = socket.create_connection(("127.0.0.1", port))
s.settimeout(0.1)
start = time.time()
got = b""
closed = False
while time.time() - start < limit:
    try:
        b = s.recv(4096)
    except socket.timeout:
        continue
    if not b:
        closed = True
        break
    got += b
took = time.time() - start
line = got.split(b"\r\n")[0].decode("ascii", "replace")
print("the box sent %d bytes: %s" % (len(got), line))
if closed:
    print("the box closed the line after %.1f s" % took)
else:
    print("still open after %.1f s; the caller gives up" % took)
s.close()
