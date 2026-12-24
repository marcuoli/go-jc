"""Optional Linux PTY tests. Run in an isolated HOME with go-jc on PATH."""
import os
import pty
import re
import select
import subprocess
import tempfile
import time
from pathlib import Path

def capture(fd, seconds):
    end = time.monotonic() + seconds
    data = b""
    while time.monotonic() < end:
        if not select.select([fd], [], [], max(0, end - time.monotonic()))[0]:
            break
        try:
            part = os.read(fd, 65536)
        except OSError:
            break
        if not part:
            break
        data += part
    return re.sub(rb"\x1b\[[0-9;?]*[a-zA-Z]", b"", data)

def check(program, flag, setup, args):
    with tempfile.TemporaryDirectory() as tmp:
        comp = Path(tmp) / ("completion." + ("xsh" if program == "xonsh" else program))
        comp.write_bytes(subprocess.check_output(["go-jc", flag]))
        pid, fd = pty.fork()
        if pid == 0:
            os.environ.update(HOME=tmp, TERM="xterm", PS1="test> ", COLUMNS="120")
            os.execvp(program, [program, *args])
        try:
            os.write(fd, (setup + "source " + str(comp) + "\n").encode())
            startup = capture(fd, 1.5)
            for prefix in ["", "--platform linux ", "--variant linux ", "-h "]:
                # A successful completion selects the uptime parser. Without
                # it the partial argument is unknown and the CLI exits 100.
                os.write(fd, ("go-jc " + prefix + "--proc-uptim\t -h\n").encode())
                output = capture(fd, 0.65)
                if b"streaming=false" not in output:
                    raise AssertionError((program, prefix, startup[-500:], output[-380:]))
            for command, marker in [
                ("go-jc --env --ra\t </dev/null", b"{}"),
                ("go-jc -a --prett\t | grep -m1 standard_parser_count", b"parser_count"),
                ("go-jc -v --proc-uptim\t", b"Unrecognized option"),
                ("go-jc -h --env --proc-uptim\t", b"Unrecognized option"),
            ]:
                os.write(fd, (command + "\n").encode())
                output = capture(fd, 0.65)
                if marker not in output:
                    raise AssertionError((program, command, output[-380:]))
            print(program, "interactive completions passed", flush=True)
        finally:
            os.write(fd, b"\x03\nexit\n")
            os.close(fd)
            os.waitpid(pid, 0)

check("bash", "-B", "", ["--noprofile", "--norc", "-i"])
check("zsh", "-Z", "autoload -Uz compinit; compinit -D; ", ["-f", "-i"])
check("xonsh", "-X", "", ["--no-rc", "-i"])
