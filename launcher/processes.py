# Starts and stops the CA and the user instances as separate Python processes, with output going to data/logs/.

import subprocess
import sys
from pathlib import Path


class ProcessManager:
    """Keeps the running child processes by key ("ca", "user-alice", ...)."""
    def __init__(self, root: Path, log_dir: Path):
        self.root = root
        self.log_dir = log_dir
        self._procs = {}

    def start(self, key, module, *args):
        """Start `python -m module args...` unless it is already running."""
        proc = self._procs.get(key)
        if proc and proc.poll() is None:
            return
        self.log_dir.mkdir(parents=True, exist_ok=True)
        with open(self.log_dir / f"{key}.log", "ab") as log:
            self._procs[key] = subprocess.Popen(
                [sys.executable, "-m", module, *args],
                cwd=self.root, stdout=log, stderr=subprocess.STDOUT,
            )

    def stop(self, key):
        """Ask the process to stop, and kill it if it does not exit within 3 seconds."""
        proc = self._procs.pop(key, None)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def stop_all(self):
        """Stop every child process (when the launcher shuts down)."""
        for key in list(self._procs):
            self.stop(key)

    def state(self, key):
        """"running", "stopped" or "exited (code)"."""
        proc = self._procs.get(key)
        if proc is None:
            return "stopped"
        code = proc.poll()
        return "running" if code is None else f"exited ({code})"

    def log_tail(self, key, lines=20):
        """Last lines of a process's log, shown when it crashed."""
        path = self.log_dir / f"{key}.log"
        if not path.exists():
            return ""
        return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])
