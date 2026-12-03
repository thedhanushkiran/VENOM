"""
fake_shell.py — Fake interactive shell for the VENOM SSH honeypot.

Simulates a plausible Linux shell environment for attackers to poke at.
Every command typed is handed back to the caller for logging; this module
is only responsible for generating believable fake output, never for
actually executing anything the attacker sends.

No command here ever touches the real filesystem, network, or OS —
everything is static or templated text.
"""

from __future__ import annotations
import random
import time

FAKE_HOSTNAME = "prod-web-03"
FAKE_USER = "admin"

# A small fake filesystem so `ls`, `cat`, `pwd`, `cd` feel coherent across a session.
FAKE_FS = {
    "/": ["bin", "boot", "etc", "home", "lib", "opt", "root", "srv", "tmp", "usr", "var"],
    "/home": ["admin"],
    "/home/admin": [".bash_history", ".ssh", "backup.sh", "notes.txt"],
    "/root": [".bash_history", ".ssh", "id_rsa.bak"],
    "/etc": ["passwd", "shadow", "hosts", "ssh", "crontab"],
    "/var": ["log", "www", "backups"],
    "/var/log": ["auth.log", "syslog", "nginx"],
    "/var/www": ["html"],
    "/tmp": [],
    "/root": [".bash_history", ".ssh", "id_rsa.bak"],
}

FAKE_FILES = {
    "/home/admin/notes.txt": "TODO: rotate db creds before audit\nTODO: fix cron on backup job\n",
    "/home/admin/backup.sh": "#!/bin/bash\n# nightly backup\nrsync -az /var/www/ backup@10.0.0.9:/backups/\n",
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "admin:x:1000:1000:admin,,,:/home/admin:/bin/bash\n"
    ),
    "/etc/hosts": "127.0.0.1\tlocalhost\n10.0.0.9\tbackup\n10.0.0.5\tdb-primary\n",
}


class FakeShell:
    """Maintains per-session fake shell state (cwd) and renders command output."""

    def __init__(self, username: str):
        self.username = username
        self.cwd = f"/home/admin" if username != "root" else "/root"
        self.history: list[str] = []

    @property
    def prompt(self) -> str:
        user = self.username or FAKE_USER
        sigil = "#" if user == "root" else "$"
        short_cwd = self.cwd.replace("/home/admin", "~")
        return f"{user}@{FAKE_HOSTNAME}:{short_cwd}{sigil} "

    def run(self, line: str) -> str:
        """Takes a raw command line, returns fake terminal output (no trailing prompt)."""
        line = line.strip()
        if not line:
            return ""
        self.history.append(line)
        parts = line.split()
        cmd, args = parts[0], parts[1:]

        handler = getattr(self, f"_cmd_{cmd}", None)
        if handler:
            try:
                return handler(args)
            except Exception:
                return f"{cmd}: internal error"
        return f"bash: {cmd}: command not found"

    # ---- individual fake commands ----------------------------------

    def _cmd_whoami(self, args):
        return self.username or FAKE_USER

    def _cmd_id(self, args):
        user = self.username or FAKE_USER
        if user == "root":
            return "uid=0(root) gid=0(root) groups=0(root)"
        return f"uid=1000({user}) gid=1000({user}) groups=1000({user}),27(sudo)"

    def _cmd_uname(self, args):
        if "-a" in args:
            return (f"Linux {FAKE_HOSTNAME} 5.15.0-91-generic #101-Ubuntu SMP "
                     "x86_64 x86_64 x86_64 GNU/Linux")
        return "Linux"

    def _cmd_hostname(self, args):
        return FAKE_HOSTNAME

    def _cmd_pwd(self, args):
        return self.cwd

    def _cmd_ls(self, args):
        flags = [a for a in args if a.startswith("-")]
        target_args = [a for a in args if not a.startswith("-")]
        path = self._resolve(target_args[0]) if target_args else self.cwd
        entries = FAKE_FS.get(path)
        if entries is None:
            return f"ls: cannot access '{target_args[0] if target_args else path}': No such file or directory"
        if "-la" in flags or "-al" in flags or ("-l" in flags and "-a" in flags):
            lines = ["total {}".format(len(entries) * 4)]
            lines.append("drwxr-xr-x  2 admin admin 4096 Jan 12 09:14 .")
            lines.append("drwxr-xr-x  3 admin admin 4096 Jan 10 18:02 ..")
            for e in entries:
                lines.append(f"-rw-r--r--  1 admin admin  {random.randint(40,900)} Jan 12 09:14 {e}")
            return "\n".join(lines)
        return "  ".join(entries)

    def _cmd_cd(self, args):
        if not args:
            self.cwd = "/home/admin"
            return ""
        target = self._resolve(args[0])
        if target in FAKE_FS:
            self.cwd = target
            return ""
        return f"bash: cd: {args[0]}: No such file or directory"

    def _cmd_cat(self, args):
        if not args:
            return "cat: missing operand"
        path = self._resolve(args[0])
        if path in FAKE_FILES:
            return FAKE_FILES[path]
        if path in FAKE_FS:
            return f"cat: {args[0]}: Is a directory"
        return f"cat: {args[0]}: No such file or directory"

    def _cmd_echo(self, args):
        return " ".join(args)

    def _cmd_ps(self, args):
        return (
            "  PID TTY          TIME CMD\n"
            "    1 ?        00:00:02 systemd\n"
            "  842 ?        00:00:00 sshd\n"
            " 1311 pts/0    00:00:00 bash\n"
            " 1402 pts/0    00:00:00 ps"
        )

    def _cmd_wget(self, args):
        if args:
            time.sleep(0.4)
            return f"--{time.strftime('%Y-%m-%d %H:%M:%S')}--  {args[0]}\nConnecting... failed: Connection timed out."
        return "wget: missing URL"

    def _cmd_curl(self, args):
        if args:
            time.sleep(0.4)
            return "curl: (28) Connection timed out after 3000 milliseconds"
        return "curl: try 'curl --help' for more information"

    def _cmd_uptime(self, args):
        return " 09:41:12 up 47 days,  3:12,  1 user,  load average: 0.08, 0.05, 0.01"

    def _cmd_history(self, args):
        return "\n".join(f"  {i+1}  {c}" for i, c in enumerate(self.history))

    def _cmd_clear(self, args):
        return "\x1b[2J\x1b[H"

    def _cmd_sudo(self, args):
        if not args:
            return "usage: sudo [options] <command>"
        return f"[sudo] password for {self.username or FAKE_USER}: "

    def _cmd_exit(self, args):
        return "__EXIT__"

    def _cmd_logout(self, args):
        return "__EXIT__"

    # ---- helpers -----------------------------------------------------

    def _resolve(self, path: str) -> str:
        if path == "~":
            return "/home/admin"
        if path.startswith("/"):
            resolved = path.rstrip("/") or "/"
        else:
            resolved = (self.cwd.rstrip("/") + "/" + path).replace("//", "/")
        return resolved
