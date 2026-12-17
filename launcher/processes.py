"""Member 6: starts and stops the CA and user instances as child processes of the app server.

Each child's stdout/stderr goes to data/logs/<key>.log.
"""

import subprocess
import sys
import threading
from pathlib import Path


class ProcessManager:
    def __init__(self, root: Path, log_dir: Path):
        self.root = root
        self.log_dir = log_dir
        self._procs = {}  # key -> subprocess.Popen
        self._lock = threading.Lock()

    def start(self, key, module, *args):
        with self._lock:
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
        with self._lock:
            proc = self._procs.pop(key, None)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def stop_all(self):
        for key in list(self._procs):
            self.stop(key)

    def state(self, key):
        """'running', 'stopped', or 'exited (<code>)' for a child that died on its own."""
        with self._lock:
            proc = self._procs.get(key)
        if proc is None:
            return "stopped"
        code = proc.poll()
        return "running" if code is None else f"exited ({code})"

    def log_tail(self, key, lines=20):
        path = self.log_dir / f"{key}.log"
        if not path.exists():
            return ""
        return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])
