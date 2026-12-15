"""A tiny SSH server on 127.0.0.1 for the PAM tests (paramiko, no real shell).

Logs in one user with a password or a public key; the "shell" echoes what it gets
and answers each line with "out:<line>". Exec requests (CAKRA-61/62) answer a few
commands: reading /etc/os-release or uname, and chpasswd/sudo/passwd, which change
self.password (or fail when self.fail_change is set).
"""
from __future__ import annotations

import socket
import threading

import paramiko


class FakeSSH:
    def __init__(self, user: str = "pamtest", password: str = "", pubkey: paramiko.PKey | None = None):
        self.user, self.password, self.pubkey = user, password, pubkey
        self.host_key = paramiko.Ed25519Key.from_private_key(_new_key())
        self.logins: list[str] = []
        self.lines: list[str] = []
        self.commands: list[str] = []  # exec commands (never their stdin)
        self.os_release = 'NAME="Ubuntu"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\nID=ubuntu\nVERSION_ID="22.04"\n'
        self.uname = "Linux 5.15.0-91-generic"
        self.fail_change = False   # chpasswd exits 1 and changes nothing
        self.lie_change = False    # chpasswd exits 0 and changes nothing
        self.sudo_nopasswd = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self) -> None:
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass

    def _accept(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn) -> None:
        t = paramiko.Transport(conn)
        t.add_server_key(self.host_key)
        server = _Iface(self)
        try:
            t.start_server(server=server)
        except Exception:
            return
        chan = t.accept(20)
        if chan is None:
            t.close()
            return
        server.shell.wait(10)
        if server.exec_for(chan) is not None:
            # exec channels, one command each, as many as the client opens
            while chan is not None:
                command = server.exec_for(chan)
                if command is None:
                    break
                self._exec(chan, command)
                chan = t.accept(5)
                if chan is not None:
                    server.shell.wait(10)
            for _ in range(100):  # let the client read and hang up first
                if not t.is_active():
                    break
                threading.Event().wait(0.05)
            t.close()
            return
        chan.send(b"welcome\r\n$ ")
        buf = b""
        try:
            while True:
                data = chan.recv(1024)
                if not data:
                    break
                chan.send(data)
                buf += data
                while b"\r" in buf:
                    line, buf = buf.split(b"\r", 1)
                    text = line.decode(errors="replace").strip()
                    self.lines.append(text)
                    if text == "exit":
                        chan.send(b"\r\nbye\r\n")
                        chan.send_exit_status(0)
                        chan.close()
                        return
                    chan.send(("\r\nout:%s\r\n$ " % text).encode())
        except Exception:
            pass
        finally:
            t.close()


    def _exec(self, chan, command: str) -> None:
        self.commands.append(command)
        try:
            if "os-release" in command:
                out, code = self.os_release or (self.uname + "\n"), 0
                chan.sendall(out.encode())
            elif command == "sudo -n true":
                code = 0 if self.sudo_nopasswd else 1
            elif "chpasswd" in command:
                data = b""
                while True:
                    part = chan.recv(1024)
                    if not part:
                        break
                    data += part
                lines = data.decode().splitlines()
                if command.startswith("sudo -S"):
                    if not lines or lines.pop(0) != self.password:
                        lines = []
                pair = lines[0] if lines else ""
                user, _, new = pair.partition(":")
                code = 1
                if user == self.user and new and not self.fail_change:
                    if not self.lie_change:
                        self.password = new
                    code = 0
            else:
                code = 127
            chan.send_exit_status(code)
        except Exception:
            pass
        finally:
            try:
                chan.close()
            except Exception:
                pass


def _new_key():
    import io
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())
    return io.StringIO(pem.decode())


def new_client_key() -> tuple[str, paramiko.PKey]:
    text = _new_key().getvalue()
    import io
    return text, paramiko.Ed25519Key.from_private_key(io.StringIO(text))


class _Iface(paramiko.ServerInterface):
    def __init__(self, owner: FakeSSH) -> None:
        self.owner, self.shell = owner, threading.Event()
        self.cmds: dict[int, str] = {}  # channel id -> exec command
        self.cv = threading.Condition()

    def exec_for(self, chan, wait: float = 2.0):
        """The exec command of a channel (None = a shell channel)."""
        with self.cv:
            self.cv.wait_for(lambda: chan.get_id() in self.cmds or self.shell_seen, timeout=wait)
            return self.cmds.get(chan.get_id())

    shell_seen = False

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        if username == self.owner.user and self.owner.password and password == self.owner.password:
            self.owner.logins.append("password")
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        if username == self.owner.user and self.owner.pubkey is not None and \
                key.asbytes() == self.owner.pubkey.asbytes():
            self.owner.logins.append("key")
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_window_change_request(self, *a):
        return True

    def check_channel_shell_request(self, channel):
        with self.cv:
            self.shell_seen = True
            self.cv.notify_all()
        self.shell.set()
        return True

    def check_channel_exec_request(self, channel, command):
        with self.cv:
            self.cmds[channel.get_id()] = command.decode(errors="replace") if isinstance(command, bytes) else str(command)
            self.cv.notify_all()
        self.shell.set()
        return True
