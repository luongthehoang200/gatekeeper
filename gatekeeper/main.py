"""ASGI entry point: `uvicorn gatekeeper.main:app`."""

import logging

from .app import create_app

logging.basicConfig(level=logging.INFO, format="%(message)s")
app = create_app()
