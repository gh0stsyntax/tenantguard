"""Production entry point: `uvicorn --factory tenantguard.entrypoint:create`. Reads all settings from the environment and refuses to start without a strong JWT secret."""
from fastapi import FastAPI

from .app import create_app
from .settings import from_env


def create() -> FastAPI:
    return create_app(from_env())
