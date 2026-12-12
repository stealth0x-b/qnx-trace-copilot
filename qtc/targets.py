"""Where commands run.

* SimTarget  - no QNX needed; produces realistic traceprinter text. Used by the
               tests and for trying the tool before the QNX SDK is installed.
* SshTarget  - a QNX 8.0 virtual machine (QEMU) reached through ssh on 127.0.0.1
               only. Every remote command is built from a fixed template plus
               validated tokens; nothing typed by the AI is passed to a shell.
"""

from __future__ import annotations

import os
import random
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .security import (
    MAX_SOURCE_BYTES,
    MAX_TRACE_FILE_BYTES,
    SecurityError,
    Workspace,
    check_args,
    check_name,
    check_seconds,
    safe_child_env,
)

PROCESS_TIMEOUT_S = 60
REMOTE_DIR = "/tmp/qtc"


class Target(Protocol):
    def info(self) -> str: ...
    def build(self, ws: Workspace, name: str) -> str: ...
    def start(self, ws: Workspace, name: str, args: list[str]) -> str: ...
    def stop(self, name: str) -> str: ...
    def processes(self) -> str: ...
    def trace(self, ws: Workspace, seconds: float) -> str: ...


def _run(argv: list[str], timeout: int = PROCESS_TIMEOUT_S) -> tuple[int, str]:
    """Start a local program WITHOUT a shell and with a minimal environment."""
    try:
        p = subprocess.run(  # noqa: S603 - argv list, shell=False
            argv,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=safe_child_env(),
            shell=False,
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        return 127, f"program not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout} s"
    return p.returncode, (p.stdout or "") + (p.stderr or "")


# --------------------------------------------------------------------------- sim
_SIM_MARK = re.compile(r"qtc-sim:\s*(hog|chatty|normal)")


@dataclass
class _SimProc:
    name: str
    pid: int
    scenario: str


class SimTarget:
    """Pretend QNX 8.0 machine. Deterministic when seeded."""

    def __init__(self, seed: int = 7) -> None:
        self.rng = random.Random(seed)
        self.procs: dict[str, _SimProc] = {}
        self.built: dict[str, str] = {}
        self.next_pid = 401_000

    def info(self) -> str:
        return "SIMULATED target (no QNX connected): QNX 8.0.0 x86_64, 2 CPUs"

    def build(self, ws: Workspace, name: str) -> str:
        src = ws.path(f"src/{check_name(name)}.c")
        if not src.is_file():
            raise SecurityError("source file not found in workspace/src")
        text = src.read_text(errors="replace")[:MAX_SOURCE_BYTES]
        m = _SIM_MARK.search(text)
        self.built[name] = m.group(1) if m else "normal"
        return f"[sim] compiled src/{name}.c -> bin/{name} (scenario: {self.built[name]})"

    def start(self, ws: Workspace, name: str, args: list[str]) -> str:
        check_name(name)
        check_args(args)
        if name not in self.built:
            raise SecurityError("build the program first")
        self.next_pid += 1
        self.procs[name] = _SimProc(name, self.next_pid, self.built[name])
        return f"[sim] started {name} as pid {self.next_pid}"

    def stop(self, name: str) -> str:
        check_name(name)
        return "[sim] stopped" if self.procs.pop(name, None) else "[sim] not running"

    def processes(self) -> str:
        rows = ["     pid tid name", "       1   1 procnto-smp-instr", "  401000   1 io-sock"]
        rows += [f"  {p.pid:6d}   1 {p.name}" for p in self.procs.values()]
        return "\n".join(rows)

    def trace(self, ws: Workspace, seconds: float) -> str:
        seconds = check_seconds(seconds)
        return simulate_trace(seconds, list(self.procs.values()), self.rng)


def simulate_trace(seconds: float, procs: list[_SimProc], rng: random.Random) -> str:
    """traceprinter-like text (QNX 8.0 style timestamps s.mmm.uuu us)."""
    out = [
        "TRACE_FILE_NAME:: /tmp/qtc/trace.kev",
        "TRACE_SYSNAME:: QNX",
        "TRACE_SYS_RELEASE:: 8.0.0",
        "TRACE_CPU_NUM:: 2",
    ]
    for p in procs:
        out.append(f"t:0.000.001us CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:{p.pid} name:./{p.name}")
    t_us = 2
    end_us = int(seconds * 1e6)
    idle = (1, 1)
    normal = [(401000, 1), (401000, 2)]

    def ts(us: int) -> str:
        return f"{us // 1_000_000}.{(us // 1000) % 1000:03d}.{us % 1000:03d}us"

    while t_us < end_us:
        for cpu in (0, 1):
            hog = next((p for p in procs if p.scenario == "hog"), None)
            chatty = next((p for p in procs if p.scenario == "chatty"), None)
            if cpu == 0 and hog:
                who, slice_us = (hog.pid, 1), 4000
            elif cpu == 1 and chatty:
                who, slice_us = (chatty.pid, 1), 3000
            else:
                who = rng.choice(normal + [idle])
                slice_us = rng.randint(200, 2000)
            out.append(f"t:{ts(t_us)} CPU:{cpu:02d} THREAD  :THRUNNING pid:{who[0]} tid:{who[1]}")
            if chatty and who[0] == chatty.pid:
                for k in range(30):  # one tiny message every ~100 us
                    out.append(f"t:{ts(t_us + 10 + k*95)} CPU:{cpu:02d} KER_CALL:MSG_SENDV/11 coid:0x3")
            if rng.random() < 0.05:
                out.append(f"t:{ts(t_us + 50)} CPU:{cpu:02d} INT_ENTR:0x0000002a (42)")
                out.append(f"t:{ts(t_us + 58)} CPU:{cpu:02d} INT_EXIT:0x0000002a (42)")
            out.append(f"t:{ts(t_us + slice_us - 1)} CPU:{cpu:02d} THREAD  :THRUNNING pid:1 tid:1")
        t_us += 4000
    return "\n".join(out)


# --------------------------------------------------------------------------- ssh
@dataclass(frozen=True)
class SshConfig:
    port: int
    user: str
    key_file: Path
    known_hosts: Path
    qcc: str = "qcc"
    qcc_variant: str = "gcc_ntox86_64"

    def validate(self) -> None:
        if not (1024 <= self.port <= 65535):
            raise SecurityError("ssh port must be a local forwarded port (1024-65535)")
        check_name(self.user, "ssh user")
        check_name(self.qcc_variant, "qcc variant")
        for f in (self.key_file, self.known_hosts):
            if not f.is_file():
                raise SecurityError(f"missing file: {f.name}")


class SshTarget:
    """QNX VM on this PC. Host is hard-wired to 127.0.0.1: the tool cannot reach the LAN."""

    HOST = "127.0.0.1"

    def __init__(self, cfg: SshConfig) -> None:
        cfg.validate()
        self.cfg = cfg
        ssh = shutil.which("ssh")
        scp = shutil.which("scp")
        if not ssh or not scp:
            raise SecurityError("OpenSSH client (ssh/scp) not found")
        self.ssh, self.scp = ssh, scp

    def _opts(self, port_flag: str) -> list[str]:
        return [
            port_flag, str(self.cfg.port),
            "-i", str(self.cfg.key_file),
            "-o", "BatchMode=yes",
            "-o", "LogLevel=ERROR",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={self.cfg.known_hosts}",
            "-o", "ForwardAgent=no",
            "-o", "ForwardX11=no",
            "-o", "ClearAllForwardings=yes",
            "-o", "ConnectTimeout=5",
        ]

    def _remote(self, *tokens: str, timeout: int = PROCESS_TIMEOUT_S) -> tuple[int, str]:
        # Each token is quoted, so the remote shell sees plain words only.
        cmd = " ".join(shlex.quote(t) for t in tokens)
        return _run([self.ssh, *self._opts("-p"), f"{self.cfg.user}@{self.HOST}", "--", cmd], timeout)

    def info(self) -> str:
        return self._remote("uname", "-a")[1]

    def build(self, ws: Workspace, name: str) -> str:
        check_name(name)
        src = ws.path(f"src/{name}.c")
        out = ws.path(f"bin/{name}")
        out.parent.mkdir(exist_ok=True)
        if not src.is_file():
            raise SecurityError("source file not found in workspace/src")
        rc, text = _run([self.cfg.qcc, f"-V{self.cfg.qcc_variant}", "-O2", "-Wall", "-o", str(out), str(src)])
        return f"exit code {rc}\n{text}"

    def start(self, ws: Workspace, name: str, args: list[str]) -> str:
        check_name(name)
        check_args(args)
        binary = ws.path(f"bin/{name}")
        if not binary.is_file():
            raise SecurityError("build the program first")
        self._remote("mkdir", "-p", REMOTE_DIR)
        rc, text = _run([self.scp, *self._opts("-P"), str(binary), f"{self.cfg.user}@{self.HOST}:{REMOTE_DIR}/{name}"])
        if rc != 0:
            return f"upload failed (exit {rc})\n{text}"
        self._remote("chmod", "700", f"{REMOTE_DIR}/{name}")
        # Fixed template: program runs in the background, output to its own log file.
        quoted = " ".join(shlex.quote(a) for a in [f"{REMOTE_DIR}/{name}", *args])
        script = f"nohup {quoted} > {shlex.quote(REMOTE_DIR + '/' + name + '.log')} 2>&1 &"
        return _run([self.ssh, *self._opts("-p"), f"{self.cfg.user}@{self.HOST}", "--", script])[1] or "started"

    def stop(self, name: str) -> str:
        return self._remote("slay", "-f", check_name(name))[1] or "stopped"

    def processes(self) -> str:
        return self._remote("pidin", "-f", "abn")[1]

    def trace(self, ws: Workspace, seconds: float) -> str:
        seconds = check_seconds(seconds)
        kev = f"{REMOTE_DIR}/trace.kev"
        host = os.environ.get("QNX_HOST")
        if not host:
            return "QNX_HOST is not set; host traceprinter is unavailable"
        printer = Path(host) / "usr/bin/traceprinter"
        if not printer.is_file():
            return "Host traceprinter is missing from QNX_HOST"
        local = ws.path("traces/trace.kev")
        local.parent.mkdir(exist_ok=True)
        self._remote("mkdir", "-p", REMOTE_DIR)
        rc, text = self._remote("tracelogger", "-n", "0", "-s", f"{seconds:g}", "-f", kev, timeout=int(seconds) + 30)
        if rc != 0:
            return f"tracelogger failed (exit {rc}):\n{text}"
        local.unlink(missing_ok=True)
        rc, text = _run([self.scp, *self._opts("-P"), f"{self.cfg.user}@{self.HOST}:{kev}", str(local)])
        if rc != 0:
            local.unlink(missing_ok=True)
            return f"trace download failed (exit {rc}):\n{text}"
        if not local.is_file():
            return "trace download did not produce a file"
        if local.stat().st_size > MAX_TRACE_FILE_BYTES:
            local.unlink()
            return "trace file exceeds the size limit"
        rc, text = _run([str(printer), "-f", str(local)], timeout=60)
        if rc != 0:
            return f"traceprinter failed (exit {rc}):\n{text}"
        return text
