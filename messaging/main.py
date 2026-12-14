"""Member 6: instance entry point. Run with: python -m messaging.main --id alice

Startup order: pki.ensure_certificate -> start uvicorn (server.app) in a background thread -> Tkinter GUI on main thread.
"""
