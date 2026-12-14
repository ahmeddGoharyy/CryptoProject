"""Member 6: instance entry point. Run with: python -m messaging.main --id alice

Usually started by the app server (python -m launcher), which writes config/<id>.json first.
Startup order: load config -> build server app + web GUI -> sync peers from the app server's
directory -> keep the certificate valid (enroll, then renew after expiry) -> uvicorn on the
configured port (GUI at http://localhost:<port>/).
"""

import argparse
import threading
from pathlib import Path

import httpx
import uvicorn

from common import steps, x509_codec
from common.errors import CAUnavailableError, CertError, EnrollmentError
from messaging.server import create_app
from messaging.ui import UIHub, mount_ui
from pki import config as pki_config
from pki import storage
from pki.enrollment import ensure_certificate
from pki.verify import _now

ROOT = Path(__file__).resolve().parent.parent
PEER_SYNC_SECONDS = 3
CERT_CHECK_SECONDS = 5


def sync_peers(hub, directory_url, stop):
    """Poll the app server's user directory so newly added users appear in the GUI."""
    last = None
    while not stop.is_set():
        try:
            users = httpx.get(f"{directory_url}/api/users", timeout=2).json()["users"]
            peers = {u["name"]: u["url"] for u in users}
            if peers != last:
                hub.set_peers(peers)
                last = peers
        except (httpx.HTTPError, KeyError, ValueError):
            pass  # app server down or restarting; keep the last known peers
        stop.wait(PEER_SYNC_SECONDS)


def _missing_part(exc):
    """File whose stub raised NotImplementedError, e.g. rsa_dh/rsa.py."""
    tb = exc.__traceback__
    while tb.tb_next:
        tb = tb.tb_next
    path = Path(tb.tb_frame.f_code.co_filename)
    return path.relative_to(ROOT) if path.is_relative_to(ROOT) else path


class CertificateKeeper:
    """Keeps this instance's certificate valid and mirrors its status into the GUI.

    Enrolls at startup, renews automatically once the 300 s certificate has expired, and retries
    while the CA is starting. Each distinct problem is reported to the GUI once, not every retry.
    """

    def __init__(self, hub, identity):
        self.hub = hub
        self.identity = identity
        self._lock = threading.Lock()
        self._last_problem = None

    def _refresh(self):
        try:
            cert = x509_codec.parse_certificate(ensure_certificate(self.identity))
        except NotImplementedError as exc:
            raise RuntimeError(f"{_missing_part(exc)} is not implemented yet") from None
        self.hub.set_cert("VALID", cert["subject"], cert["issuer"], f"{cert['serial']:#x}", cert["not_after"])
        self._last_problem = None

    def check(self):
        with self._lock:
            try:
                self._refresh()
            except (RuntimeError, CAUnavailableError, EnrollmentError, CertError) as exc:
                if storage.load_certificate(self.identity) is None:
                    self.hub.set_cert("NONE")
                if str(exc) != self._last_problem:
                    self._last_problem = str(exc)
                    self.hub.error("Certificate not ready", str(exc))

    def run(self, stop):
        while not stop.is_set():
            self.check()
            stop.wait(CERT_CHECK_SECONDS)

    def renew(self):
        """Renew button. The CA only renews expired certificates, so a valid one is kept."""
        with self._lock:
            stored = storage.load_certificate(self.identity)
            if stored is not None:
                cert = x509_codec.parse_certificate(stored)
                if _now() < cert["not_after"]:
                    steps.emit("CERT", "Certificate still valid, nothing to renew",
                               f"the CA renews after expiry; automatic renewal at {cert['not_after']:%H:%M:%S} UTC")
                    return
            self._refresh()  # errors go back to the page through hub.run_action


def main():
    parser = argparse.ArgumentParser(description="SecureChat messaging instance")
    parser.add_argument("--id", required=True, help="identity, e.g. alice")
    args = parser.parse_args()

    try:
        config = pki_config.activate(args.id)
    except FileNotFoundError:
        raise SystemExit(f"config/{args.id}.json not found. Add the user from the app server first.")
    hub = UIHub(args.id, config["port"], directory_url=config["directory_url"])
    steps.subscribe(hub.step)
    keeper = CertificateKeeper(hub, args.id)
    hub.on_renew = keeper.renew

    app = create_app(args.id)
    mount_ui(app, hub)

    stop = threading.Event()
    threading.Thread(target=sync_peers, args=(hub, config["directory_url"], stop), daemon=True).start()
    threading.Thread(target=keeper.run, args=(stop,), daemon=True).start()

    try:
        uvicorn.run(app, host="127.0.0.1", port=config["port"], log_level="warning",
                    timeout_graceful_shutdown=2)
    finally:
        stop.set()


if __name__ == "__main__":
    main()
