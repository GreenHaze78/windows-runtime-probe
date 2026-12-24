"""Test direct IPv4 TCP from this exact Python executable."""
import socket,sys
if len(sys.argv)!=2:
    raise SystemExit(2)
target=socket.inet_ntoa(socket.inet_aton(sys.argv[1]))
try:
    with socket.create_connection((target,443),timeout=4):
        print('TCP_CONNECTED', flush=True)
except OSError as exc:
    print('TCP_DENIED_OR_UNREACHABLE',type(exc).__name__,flush=True)
    raise SystemExit(1)
