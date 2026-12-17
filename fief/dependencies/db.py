import asyncio
import random
from collections.abc import AsyncGenerator

from fastapi import HTTPException, Request, status
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from fief.db import AsyncSession
from fief.errors import APIErrorCode
from fief.logger import logger

# Only retry checkout, never replay a handler or an in-flight transaction.
_READ_ROUTES = frozenset(
    {
        "well_known:openid_configuration",
        "well_known:jwks",
        "user:userinfo",
    }
)


def is_disconnect(error: BaseException) -> bool:
    if isinstance(error, DBAPIError):
        if error.connection_invalidated:
            return True
        original = error.orig
        code = getattr(original, "sqlstate", None) or ""
        return (
            isinstance(original, ConnectionError)
            or code.startswith("08")
            or code
            in {
                "57P01",
                "57P02",
                "57P03",
            }
        )
    return isinstance(error, ConnectionError)


def database_unavailable() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=APIErrorCode.SERVER_DATABASE_NOT_AVAILABLE,
        headers={"Retry-After": "2", "Cache-Control": "no-store"},
    )


async def get_main_async_session(
    request: Request,
) -> AsyncGenerator[AsyncSession, None]:
    route = getattr(request.scope.get("route"), "name", None)
    retry = request.method == "GET" and route in _READ_ROUTES
    for attempt in range(2 if retry else 1):
        if attempt:
            await asyncio.sleep(random.uniform(0.05, 0.15))
        async with request.state.main_async_session_maker() as session:
            if retry:
                try:
                    async with asyncio.timeout(1):
                        await session.connection()
                except (ConnectionError, TimeoutError, SQLAlchemyError) as exc:
                    if not attempt and (
                        is_disconnect(exc) or isinstance(exc, TimeoutError)
                    ):
                        continue
                    raise database_unavailable() from exc
            try:
                yield session
            except Exception as exc:
                try:
                    await session.rollback()
                except Exception:  # noqa: BLE001 - preserve the original request error
                    logger.error("Failed to rollback session during error handling")
                if isinstance(exc, (SQLAlchemyError, ConnectionError)):
                    raise database_unavailable() from exc
                raise
            return
