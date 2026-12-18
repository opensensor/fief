import time
from types import SimpleNamespace

import pytest
from jwcrypto import jwt

from fief.crypto.access_token import InvalidAccessToken, read_access_token
from fief.repositories import UserRepository
from fief.services.email_template.renderers import EmailTemplateLoader
from fief.services.email_template.types import EmailTemplateType
from fief.services.user_manager import (
    RESET_PASSWORD_TOKEN_AUDIENCE,
    RESET_TOKEN_TYPE,
    InvalidResetPasswordTokenError,
    UserManager,
)


def sign(tenant, claims, purpose=None, kid=None):
    key = tenant.get_sign_jwk()
    header = {"alg": "RS256", "kid": kid or key["kid"]}
    if purpose is not None:
        header["typ"] = purpose
    token = jwt.JWT(header=header, claims=claims)
    token.make_signed_token(key)
    return token.serialize()


@pytest.fixture
def profile(test_data):
    user = test_data["users"]["regular"]
    tenant = user.tenant
    now = int(time.time())
    return tenant, {
        "iss": tenant.get_host(),
        "sub": str(user.id),
        "iat": now,
        "exp": now + 1800,
    }


@pytest.mark.parametrize(
    "failure",
    [
        "expired",
        "future",
        "overlong",
        "no_exp",
        "no_iat",
        "aud",
        "iss",
        "kid",
        "purpose",
        "legacy",
    ],
)
def test_reset_rejects_wrong_profile(profile, failure):
    tenant, claims = profile
    claims.update(aud=RESET_PASSWORD_TOKEN_AUDIENCE, password_fgpt="fixture")
    purpose = RESET_TOKEN_TYPE
    if failure == "expired":
        claims["iat"] -= 1800
        claims["exp"] -= 1800
    elif failure == "future":
        claims["iat"] += 600
    elif failure == "overlong":
        claims["exp"] += 1
    elif failure in {"no_exp", "no_iat"}:
        del claims[failure[3:]]
    elif failure in {"aud", "iss"}:
        claims[failure] = "different"
    elif failure == "purpose":
        purpose = "at+jwt"
    elif failure == "legacy":
        purpose = None
        del claims["iat"], claims["exp"], claims["iss"]
    token = sign(tenant, claims, purpose, "other" if failure == "kid" else None)
    with pytest.raises(InvalidResetPasswordTokenError):
        UserManager.read_reset_token(token, tenant)


@pytest.mark.parametrize("purpose", [None, "at+jwt"])
def test_current_and_transition_access_tokens(profile, purpose):
    tenant, claims = profile
    claims.update(
        azp="fixture", aud=["fixture"], scope="openid", permissions=[], acr="1"
    )
    token = sign(tenant, claims, purpose)
    assert read_access_token(tenant.get_sign_jwk(), token, tenant.get_host()) == claims


@pytest.mark.parametrize("failure", ["aud", "iss", "expired", "typ", "id_token", "kid"])
def test_reject_other_token_profiles(profile, failure):
    tenant, claims = profile
    claims.update(
        azp="fixture", aud=["fixture"], scope="openid", permissions=[], acr="1"
    )
    purpose = "at+jwt"
    if failure == "aud":
        claims["aud"] = ["other"]
    elif failure == "iss":
        claims["iss"] = "https://other.example"
    elif failure == "expired":
        claims["iat"] -= 1800
        claims["exp"] -= 1800
    elif failure == "typ":
        purpose = RESET_TOKEN_TYPE
    elif failure == "id_token":
        purpose = None
        del claims["scope"], claims["permissions"]
    token = sign(tenant, claims, purpose, "other" if failure == "kid" else None)
    with pytest.raises(InvalidAccessToken):
        read_access_token(tenant.get_sign_jwk(), token, tenant.get_host())


@pytest.mark.asyncio
async def test_userinfo_requires_tenant_client(profile, test_client_auth):
    tenant, claims = profile
    claims.update(
        azp="unregistered",
        aud=["unregistered"],
        scope="openid",
        permissions=[],
        acr="1",
    )
    token = sign(tenant, claims, "at+jwt")
    response = await test_client_auth.get(
        "/api/userinfo", headers={"Authorization": "Bearer " + token}
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_stale_password_update_cannot_overwrite_winner(test_data, main_session):
    repo = UserRepository(main_session)
    user = test_data["users"]["regular"]
    previous = user.hashed_password
    assert await repo.replace_password(user, previous, "fixture-one")
    assert not await repo.replace_password(user, previous, "fixture-two")
    stored = await repo.get_by_id(user.id)
    assert stored.hashed_password == "fixture-one"


def test_legacy_reset_template():
    template = SimpleNamespace(
        type=EmailTemplateType.FORGOT_PASSWORD,
        content="This link is only valid for 1 hour. This password reset link is only valid for the next hour.",
    )
    content = EmailTemplateLoader([template])("FORGOT_PASSWORD")
    assert content.count("30 minutes") == 2
    assert "hour" not in content
