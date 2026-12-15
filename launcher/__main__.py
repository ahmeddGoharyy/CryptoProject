"""Member 6: app server entry point. Run with: python -m launcher"""

import sys

try:
    import uvicorn

    from launcher.app import create_app
    from launcher.registry import load_settings
except ModuleNotFoundError as exc:
    sys.exit(f"Missing dependency: {exc.name}\n"
             "Run with the project virtualenv:  .venv/bin/python -m launcher\n"
             "First time only:  python3 -m venv .venv && .venv/bin/pip install -r requirements.txt")

if __name__ == "__main__":
    settings = load_settings()
    print(f"SecureChat app server running: http://127.0.0.1:{settings['port']}/  (Ctrl+C to stop)\n"
          f"CA on :{settings['ca_port']}, users from :{settings['first_user_port']}. Logs in data/logs/", flush=True)
    uvicorn.run(create_app(), host="127.0.0.1", port=settings["port"], log_level="warning")
