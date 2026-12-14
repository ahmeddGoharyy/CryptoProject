"""Member 6: instance entry point. Run with: python -m messaging.main --id alice

Usually started by the app server (python -m launcher), which writes config/<id>.json first.
Startup order: load config -> build server app + web GUI -> sync peers from the app server's
directory -> ensure_certificate -> uvicorn on the configured port (GUI at http://localhost:<port>/).
"""

import argparse
import json
import threading
from pathlib import Path

import httpx
import uvicorn

from common import steps
from common.errors import CAUnavailableError, EnrollmentError
from messaging.server import create_app
from messaging.ui import UIHub, mount_ui

ROOT = Path(__file__).resolve().parent.parent
PEER_SYNC_SECONDS = 3


def load_config(identity):
    path = ROOT / "config" / f"{identity}.json"
    if not path.exists():
        raise SystemExit(f"{path} not found. Add the user from the app server first.")
    return json.loads(path.read_text())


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


def load_certificate(hub, identity):
    from pki.enrollment import ensure_certificate

    try:
        ensure_certificate(identity)
        # TODO(Member 6): hub.set_cert(...) from the returned certificate once Member 5's format is fixed.
    except NotImplementedError:
        pass  # Member 5's PKI client is not implemented yet
    except (CAUnavailableError, EnrollmentError) as exc:
        hub.error("Certificate enrollment failed", str(exc))


def main():
    parser = argparse.ArgumentParser(description="SecureChat messaging instance")
    parser.add_argument("--id", required=True, help="identity, e.g. alice")
    args = parser.parse_args()

    config = load_config(args.id)
    hub = UIHub(args.id, config["port"], directory_url=config["directory_url"])
    steps.subscribe(hub.step)

    app = create_app(args.id)
    mount_ui(app, hub)

    stop = threading.Event()
    threading.Thread(target=sync_peers, args=(hub, config["directory_url"], stop), daemon=True).start()
    threading.Thread(target=load_certificate, args=(hub, args.id), daemon=True).start()

    try:
        uvicorn.run(app, host="127.0.0.1", port=config["port"], log_level="warning",
                    timeout_graceful_shutdown=2)
    finally:
        stop.set()


if __name__ == "__main__":
    main()
