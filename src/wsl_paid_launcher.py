#!/usr/bin/env python3
"""Host-side WSL launcher for Antigravity CLI in PAID mode."""

import os
import queue
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading

BWRAP = "/usr/bin/bwrap"
SOCK_IN_SANDBOX = "/run/agunlocker-paid/proxy.sock"
INNER_IN_SANDBOX = "/run/agunlocker-paid/inner.py"
SYSTEM_MOUNTS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt")
PRIVATE_MOUNTS = ("/proc", "/dev", "/sys", "/tmp", "/run", "/var/tmp")
PROJECT_ROOTS = ("/mnt", "/media", "/srv", "/work")
UNSET_ENV = (
    "WSL_INTEROP",
    "DBUS_SESSION_BUS_ADDRESS",
    "DBUS_SYSTEM_BUS_ADDRESS",
    "SSH_AUTH_SOCK",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "TMPDIR",
    "VSCODE_IPC_HOOK_CLI",
    "GIT_ASKPASS",
)

KIND_OPEN = 1
KIND_DATA = 2
KIND_EOF = 3
KIND_CLOSE = 4
KIND_ACK = 5
ACK_BATCH = 16
HEADER_STRUCT = struct.Struct("!IBI")
MAX_FRAME = 256 * 1024


def read_exact(stream, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def create_session_dir():
    uid = os.geteuid()
    xdg = os.environ.get("XDG_RUNTIME_DIR", "")
    if xdg and os.path.isabs(xdg):
        try:
            st = os.lstat(xdg)
            if os.path.isdir(xdg) and st.st_uid == uid and (st.st_mode & 0o777) == 0o700:
                d = tempfile.mkdtemp(prefix="agunlocker-wsl-", dir=xdg)
                os.chmod(d, 0o700)
                return d
        except OSError:
            pass
    d = tempfile.mkdtemp(prefix=f"agunlocker-wsl-{uid}-", dir="/tmp")
    os.chmod(d, 0o700)
    return d


def send_frame(bridge_stdin, write_lock, conn_id, kind, payload=b""):
    header = HEADER_STRUCT.pack(conn_id, kind, len(payload))
    with write_lock:
        bridge_stdin.write(header)
        if payload:
            bridge_stdin.write(payload)
        bridge_stdin.flush()


class _ClientState:
    def __init__(self, conn_id, sock):
        self.conn_id = conn_id
        self.sock = sock
        # Leave space for EOF even with a full data queue.
        self.out = queue.Queue(maxsize=BridgeClients.DATA_SLOTS + 1)
        self.half_done = False
        self.eofq = False
        self.gone = False
        self.notify_close = False
        self.drain_timer = None
        self.pending = 0
        self.credit = threading.Semaphore(1)


class BridgeClients:
    DATA_SLOTS = 64

    def __init__(self, send, flow=False):
        self.flow = flow
        self.send = send
        self.lock = threading.Lock()
        self.conns = {}
        self.closed = False

    def add(self, conn_id, sock):
        rec = _ClientState(conn_id, sock)
        with self.lock:
            stale = self.closed or conn_id in self.conns
            if not stale:
                self.conns[conn_id] = rec
        if stale:
            sock.close()
            return
        threading.Thread(target=self._read_loop, args=(rec,), daemon=True,
                         name="bridge-read-%d" % conn_id).start()
        threading.Thread(target=self._write_loop, args=(rec,), daemon=True,
                         name="bridge-write-%d" % conn_id).start()

    def _drain_timeout(self, rec):
        if rec.drain_timer:
            rec.drain_timer.cancel()
        rec.drain_timer = threading.Timer(1, self._close_rec, args=(rec,))
        rec.drain_timer.daemon = True
        rec.drain_timer.start()

    def deliver(self, conn_id, kind, payload=b""):
        with self.lock:
            rec = self.conns.get(conn_id)
            if rec is None:
                return
            if kind == KIND_ACK:
                if self.flow:
                    rec.credit.release()
                return
            if kind == KIND_CLOSE and rec.pending:
                # A peer may abort its input after sending a final response.
                # Let the writer finish it, but never wait in the frame reader.
                if rec.drain_timer is None:
                    self._drain_timeout(rec)
                kind = KIND_EOF
            if kind == KIND_EOF:
                if not rec.eofq:
                    rec.eofq = True
                    rec.out.put_nowait(None)
                return
            if kind == KIND_DATA:
                if rec.eofq:
                    return
                if rec.out.qsize() < self.DATA_SLOTS:
                    rec.pending += 1
                    rec.out.put_nowait(payload)
                    return
                rec.notify_close = True
        self._close_rec(rec)

    def close_all(self):
        with self.lock:
            self.closed = True
            recs = list(self.conns.values())
        for rec in recs:
            self._close_rec(rec)

    def _close_rec(self, rec, notify=False, hard=True):
        with self.lock:
            if rec.gone:
                return
            rec.gone = True
            if rec.drain_timer:
                rec.drain_timer.cancel()
            notify = notify and not rec.notify_close and not rec.drain_timer
            rec.credit.release()
            self.conns.pop(rec.conn_id, None)
        try:
            rec.out.put_nowait(None)
        except queue.Full:
            pass
        if hard:
            try:
                rec.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        try:
            rec.sock.close()
        except OSError:
            pass
        if notify:
            try:
                self.send(rec.conn_id, KIND_CLOSE)
            except OSError:
                pass

    def _finish(self, rec):
        with self.lock:
            if not rec.half_done:
                rec.half_done = True
                return
        self._close_rec(rec, hard=False)

    def _read_loop(self, rec):
        try:
            with self.lock:
                if rec.gone:
                    return
            self.send(rec.conn_id, KIND_OPEN, b"flow" if self.flow else b"")
            sent = 0
            while True:
                data = rec.sock.recv(32768)
                if data:
                    with self.lock:
                        if rec.gone or rec.drain_timer:
                            return
                    self.send(rec.conn_id, KIND_DATA, data)
                    sent += 1
                    if self.flow and sent % ACK_BATCH == 0:
                        rec.credit.acquire()
                    continue
                with self.lock:
                    if rec.gone:
                        return
                self.send(rec.conn_id, KIND_EOF)
                self._finish(rec)
                return
        except OSError:
            self._close_rec(rec, notify=True)

    def _write_loop(self, rec):
        try:
            self._write_pending(rec)
        finally:
            # CLOSE may block on the reverse pipe. Only a worker may send it.
            if rec.notify_close:
                try:
                    self.send(rec.conn_id, KIND_CLOSE)
                except OSError:
                    pass

    def _write_pending(self, rec):
        received = 0
        while True:
            item = rec.out.get()
            if item is None:
                with self.lock:
                    if rec.gone:
                        return
                try:
                    rec.sock.shutdown(socket.SHUT_WR)
                except OSError:
                    self._close_rec(rec, notify=True)
                    return
                self._finish(rec)
                return
            try:
                rec.sock.sendall(item)
                with self.lock:
                    rec.pending -= 1
                    drained = rec.drain_timer and not rec.pending
                    if rec.drain_timer and rec.pending and not rec.gone:
                        self._drain_timeout(rec)
                if drained:
                    self._close_rec(rec)
                    return
                received += 1
                if self.flow and received % ACK_BATCH == 0:
                    self.send(rec.conn_id, KIND_ACK)
            except OSError:
                self._close_rec(rec, notify=True)
                return


def build_bwrap_cmd(sock_path, inner_py, real_agy, orig_agy, agy_args):
    home = os.path.realpath(os.environ.get("HOME", ""))
    if not home or not os.path.isdir(home) or any(
        home == p or home.startswith(p + "/") or p.startswith(home + "/")
        for p in PRIVATE_MOUNTS + SYSTEM_MOUNTS
    ):
        raise RuntimeError("Неверный домашний каталог.")

    cwd = os.path.realpath(os.getcwd())
    cmd = [
        BWRAP,
        "--unshare-user",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/var/tmp",
        "--perms",
        "0700",
        "--dir",
        "/run/agunlocker-paid",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run/agunlocker-paid",
    ]
    for path in SYSTEM_MOUNTS:
        if os.path.exists(path):
            cmd.extend(["--ro-bind", path, path])
    cmd.extend(["--bind", home, home, "--setenv", "HOME", home])

    if cwd == home or cwd.startswith(home + "/"):
        cmd.extend(["--chdir", cwd])
    elif any(cwd.startswith(root + "/") for root in PROJECT_ROOTS):
        cmd.extend(["--bind", cwd, cwd, "--chdir", cwd])
    else:
        cmd.extend(["--chdir", home])

    cmd.extend(["--ro-bind", sock_path, SOCK_IN_SANDBOX])
    cmd.extend(["--ro-bind", inner_py, INNER_IN_SANDBOX])
    for key in UNSET_ENV:
        cmd.extend(["--unsetenv", key])

    cmd.extend(
        [
            "--",
            "/usr/bin/python3",
            INNER_IN_SANDBOX,
            SOCK_IN_SANDBOX,
            real_agy,
            orig_agy,
            "--",
            *agy_args,
        ]
    )
    return cmd


def main():
    if len(sys.argv) < 5 or sys.argv[4] != "--":
        print("Usage: wsl_paid_launcher.py <win_exe> <real_agy> <orig_agy> -- [args...]", file=sys.stderr)
        return 2

    win_exe = sys.argv[1]
    real_agy = sys.argv[2]
    orig_agy = sys.argv[3]
    agy_args = sys.argv[5:]

    if not os.path.isfile(BWRAP):
        print(
            "AI Unlocker PAID (WSL): требуется bubblewrap для сетевой изоляции. "
            "Установите: sudo apt install -y bubblewrap",
            file=sys.stderr,
        )
        return 1

    if not os.path.isfile(win_exe):
        print(f"AI Unlocker PAID (WSL): не найден Windows-клиент {win_exe}", file=sys.stderr)
        return 1

    inner_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wsl_paid_inner.py")
    if not os.path.isfile(inner_py):
        print(f"AI Unlocker PAID (WSL): не найден {inner_py}", file=sys.stderr)
        return 1

    bridge = subprocess.Popen(
        [win_exe, "--wsl-paid-bridge", "--flow-control"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )

    try:
        line = bridge.stdout.readline()
    except OSError:
        line = b""

    if line not in (b"READY\n", b"READY FLOW\n"):
        msg = line.decode("utf-8", errors="replace").strip()
        if msg.startswith("ERR:"):
            msg = msg[4:].strip()
        if not msg:
            try:
                err = bridge.stderr.read().decode("utf-8", errors="replace").strip()
            except OSError:
                err = ""
            msg = err or "Мост PAID на Windows не запустился."
        print(f"AI Unlocker PAID (WSL): {msg}", file=sys.stderr)
        try:
            bridge.terminate()
            bridge.wait(timeout=2)
        except Exception:
            bridge.kill()
        return 1

    session_dir = create_session_dir()
    sock_path = os.path.join(session_dir, "proxy.sock")
    unix_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    write_lock = threading.Lock()
    stop_event = threading.Event()
    bwrap_holder = [None]

    def bridge_send(conn_id, kind, payload=b""):
        send_frame(bridge.stdin, write_lock, conn_id, kind, payload)

    clients = BridgeClients(bridge_send, flow=line == b"READY FLOW\n")

    def accept_loop():
        next_id = 1
        unix_srv.settimeout(0.2)
        while not stop_event.is_set() and not clients.closed:
            try:
                client, _ = unix_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn_id = next_id
            next_id += 1
            clients.add(conn_id, client)

    def bridge_read_loop():
        try:
            while not stop_event.is_set():
                hdr = read_exact(bridge.stdout, HEADER_STRUCT.size)
                if hdr is None:
                    break
                conn_id, kind, length = HEADER_STRUCT.unpack(hdr)
                if length > MAX_FRAME:
                    break
                payload = read_exact(bridge.stdout, length) if length > 0 else b""
                if payload is None:
                    break
                if kind in (KIND_DATA, KIND_EOF, KIND_CLOSE, KIND_ACK):
                    clients.deliver(conn_id, kind, payload)
        finally:
            stop_event.set()
            proc = bwrap_holder[0]
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass

    try:
        unix_srv.bind(sock_path)
        os.chmod(sock_path, 0o600)
        unix_srv.listen(128)

        threading.Thread(target=accept_loop, daemon=True).start()
        threading.Thread(target=bridge_read_loop, daemon=True).start()

        cmd = build_bwrap_cmd(sock_path, inner_py, real_agy, orig_agy, agy_args)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        proc = subprocess.Popen(cmd)
        bwrap_holder[0] = proc
        return proc.wait()
    except Exception as exc:
        print(f"AI Unlocker PAID (WSL): {exc}", file=sys.stderr)
        return 1
    finally:
        stop_event.set()
        try:
            unix_srv.close()
        except OSError:
            pass
        clients.close_all()
        try:
            bridge.stdin.close()
        except OSError:
            pass
        try:
            bridge.terminate()
            bridge.wait(timeout=2)
        except Exception:
            try:
                bridge.kill()
            except OSError:
                pass
        shutil.rmtree(session_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
