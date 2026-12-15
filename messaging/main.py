"""Member 6: instance entry point. Run with: python -m messaging.main --id alice

Usually started by the app server (python -m launcher), which writes config/<id>.json first.
Startup: load config -> build the Node, server app and web GUI -> first certificate check (enroll on
first start) -> uvicorn on the configured port (GUI at http://127.0.0.1:<port>/).
After that the open page polls /ui/state every second, which also refreshes the peer list and
renews the certificate when it expires (Node.refresh).
"""

import argparse

import uvicorn

from common import steps
from messaging.node import Node
from messaging.server import create_app
from messaging.ui import UIHub, mount_ui
from pki.config import ConfigError
from pki.config import load_config as load_pki_config


def load_config(identity):
    try:
        return load_pki_config(identity)
    except ConfigError as exc:
        raise SystemExit(str(exc)) from None


def main():
    parser = argparse.ArgumentParser(description="SecureChat messaging instance")
    parser.add_argument("--id", required=True, help="identity, e.g. alice")
    args = parser.parse_args()

    config = load_config(args.id)
    hub = UIHub(args.id, config["port"], directory_url=config.get("directory_url"))
    steps.subscribe(hub.step)

    node = Node(args.id, hub, directory_url=config.get("directory_url"))
    hub.on_handshake = node.start_handshake
    hub.on_send = node.send
    hub.on_renew = node.renew
    hub.on_refresh = node.refresh

    app = create_app(args.id, node)
    mount_ui(app, hub)

    node.refresh()  # first enrollment now; if the CA is not up yet, the page's polls retry
    uvicorn.run(app, host="127.0.0.1", port=config["port"], log_level="warning")


if __name__ == "__main__":
    main()
