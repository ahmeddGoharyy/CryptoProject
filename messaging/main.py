# Entry point of one user instance: python -m messaging.main --id alice

import argparse

import uvicorn

from common import steps
from messaging.node import Node
from messaging.server import create_app
from messaging.ui import UIHub, mount_ui
from pki.config import ConfigError
from pki.config import load_config as load_pki_config


def load_config(identity):
    """Load this user's config, or stop with a readable message."""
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
    # Every crypto step reported with emit() shows up in this instance's GUI.
    steps.subscribe(hub.step)

    node = Node(args.id, hub, directory_url=config.get("directory_url"))
    # Buttons in the GUI call these Node methods.
    hub.on_handshake = node.start_handshake
    hub.on_send = node.send
    hub.on_renew = node.renew
    hub.on_refresh = node.refresh

    app = create_app(args.id, node)
    mount_ui(app, hub)

    # Get a certificate before serving requests.
    node.refresh()
    uvicorn.run(app, host="127.0.0.1", port=config["port"], log_level="warning")


if __name__ == "__main__":
    main()
