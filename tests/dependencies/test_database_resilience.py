from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import httpx
import pytest
from fastapi import HTTPException, Request
from sqlalchemy.exc import SQLAlchemyError

from fief.app import app, healthz
from fief.dependencies.db import get_main_async_session

pytestmark = pytest.mark.asyncio
checkout = asynccontextmanager(get_main_async_session)


def request_for(*sessions, method="GET", name="well_known:openid_configuration"):
    for session in sessions:
        session.__aenter__.return_value = session
    return Request(
        {
            "type": "http",
            "method": method,
            "state": {"main_async_session_maker": Mock(side_effect=sessions)},
            "route": SimpleNamespace(name=name),
        }
    )


@pytest.mark.parametrize(
    "name", ["well_known:openid_configuration", "well_known:jwks", "user:userinfo"]
)
async def test_reset_retries_only_checkout(name):
    first, second = AsyncMock(), AsyncMock()
    first.connection.side_effect = ConnectionResetError()
    async with checkout(request_for(first, second, name=name)) as current:
        first.__aexit__.assert_awaited_once()
        assert current is second
        second.connection.assert_awaited_once()


@pytest.mark.parametrize(
    "error,attempts",
    [(ConnectionRefusedError(), 2), (TimeoutError(), 2), (SQLAlchemyError(), 1)],
)
async def test_checkout_failure(error, attempts):
    session = AsyncMock()
    session.connection.side_effect = error
    with pytest.raises(HTTPException) as exc:
        async with checkout(request_for(session, session)):
            pytest.fail("handler ran")
    assert session.connection.await_count == attempts
    assert exc.value.status_code == 503
    assert exc.value.headers["Retry-After"] == "2"


@pytest.mark.parametrize(
    "method,name",
    [("POST", "user:userinfo"), ("GET", "authorize"), ("GET", "well_known:jwks")],
)
async def test_never_replay_handler(method, name):
    session = AsyncMock()
    with pytest.raises(HTTPException) as exc:
        async with checkout(request_for(session, method=method, name=name)):
            raise ConnectionResetError()
    session.rollback.assert_awaited_once()
    assert session.connection.await_count == int(name == "well_known:jwks")
    assert exc.value.status_code == 503


async def test_probe_checks_database_then_redis():
    session, redis = AsyncMock(), AsyncMock()
    with patch("fief.app.get_redis", return_value=redis):
        session.execute.side_effect = ConnectionResetError()
        with pytest.raises(HTTPException) as exc:
            await healthz(request_for(session))
        assert exc.value.status_code == 503
        redis.ping.assert_not_awaited()
        session.execute.side_effect = None
        redis.ping.side_effect = TimeoutError()
        with pytest.raises(HTTPException) as exc:
            await healthz(request_for(session))
        assert exc.value.status_code == 503
        redis.ping.side_effect = None
        assert "message" in await healthz(request_for(session))


@pytest.mark.parametrize(
    "path",
    ["/.well-known/openid-configuration", "/.well-known/jwks.json", "/api/userinfo"],
)
async def test_public_route_returns_retryable_503_after_two_resets(path):
    session = AsyncMock()
    session.__aenter__.return_value = session
    session.connection.side_effect = ConnectionResetError()

    async def with_state(scope, receive, send):
        scope["state"] = {"main_async_session_maker": Mock(return_value=session)}
        await app(scope, receive, send)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=with_state), base_url="https://example.org"
    ) as client:
        response = await client.get(path)
    assert session.connection.await_count == 2
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "2"
    assert response.headers["Cache-Control"] == "no-store"
