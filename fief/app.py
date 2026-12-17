import asyncio
from os import environ

import sentry_sdk
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from redis.exceptions import RedisError
from sentry_sdk.integrations.asgi import SentryAsgiMiddleware
from sentry_sdk.integrations.redis import RedisIntegration
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from fief import __version__
from fief.apps import api_app, auth_app, dashboard_app
from fief.dependencies.db import database_unavailable
from fief.dependencies.redis import get_redis
from fief.errors import APIErrorCode
from fief.lifespan import lifespan
from fief.middlewares.x_forwarded_host import XForwardedHostMiddleware
from fief.settings import settings

sentry_sdk.init(
    dsn=settings.sentry_dsn_server,
    environment=settings.environment.value,
    traces_sample_rate=0.1,
    release=settings.sentry_release or __version__,
    send_default_pii=False,
    max_request_body_size="never",
    include_local_variables=False,
    integrations=[RedisIntegration()],
)

app = FastAPI(lifespan=lifespan, openapi_url=None)

app.add_middleware(SentryAsgiMiddleware)
app.add_middleware(
    XForwardedHostMiddleware,
    trusted_hosts=environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1"),
)


@app.get("/admin")
async def get_admin():
    return RedirectResponse("/admin/", status_code=status.HTTP_308_PERMANENT_REDIRECT)


@app.get("/healthz")
async def healthz(request: Request):
    # Exercise a real checkout and round trip, without the authentication retry.
    try:
        async with asyncio.timeout(1):
            async with request.state.main_async_session_maker() as session:
                await session.execute(select(1))
    except (SQLAlchemyError, OSError) as exc:
        raise database_unavailable() from exc

    try:
        async with asyncio.timeout(0.75):
            await get_redis().ping()
    except (RedisError, OSError) as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=APIErrorCode.SERVER_REDIS_NOT_AVAILABLE,
        ) from e

    return {"message": "Everything is ready, my lord 🏰"}


app.mount("/admin/api", api_app)
app.mount("/admin", dashboard_app)
app.mount("/", auth_app)

__all__ = ["app"]
