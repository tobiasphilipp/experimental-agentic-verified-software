import pty, os, sys, time, select

cmd = ["ssh", "-tt", "-p", "2222", "-i", "keys/test_key",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
       "-o", "GlobalKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
       "user@127.0.0.1"]

pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
    os._exit(127)

out = b""
deadline = time.time() + 12
sent = False
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.5)
    if r:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        out += data
    if not sent and len(out) > 0:
        time.sleep(0.3)
        os.write(fd, b"echo PTY_MARKER_OK; uname -s; exit\n")
        sent = True

try:
    os.kill(pid, 9)
except OSError:
    pass
sys.stdout.buffer.write(out)
sys.stdout.flush()
