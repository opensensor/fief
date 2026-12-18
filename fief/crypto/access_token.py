from datetime import UTC, datetime
from typing import Any

from jwcrypto import jwk, jwt

from fief.crypto.signed_claims import read_signed_claims
from fief.models import Client, User
from fief.services.acr import ACR


class InvalidAccessToken(Exception):
    pass


def generate_access_token(
    key: jwk.JWK,
    host: str,
    client: Client,
    authenticated_at: datetime,
    acr: ACR,
    user: User,
    scope: list[str],
    permissions: list[str],
    lifetime_seconds: int,
) -> str:
    iat = int(datetime.now(UTC).timestamp())
    exp = iat + lifetime_seconds

    claims = {
        "iss": host,
        "sub": str(user.id),
        "aud": [client.client_id],
        "exp": exp,
        "iat": iat,
        "auth_time": int(authenticated_at.timestamp()),
        "acr": str(acr),
        "azp": client.client_id,
        "scope": " ".join(scope),
        "permissions": permissions,
    }

    token = jwt.JWT(
        header={"typ": "at+jwt", "alg": "RS256", "kid": key["kid"]}, claims=claims
    )
    token.make_signed_token(key)

    return token.serialize()


def read_access_token(key: jwk.JWK, token: str, issuer: str) -> dict[str, Any]:
    try:
        claims = read_signed_claims(token, key, issuer, purpose="at+jwt")
    except ValueError as exc:
        raise InvalidAccessToken() from exc
    client_id = claims.get("azp")
    if (
        not isinstance(client_id, str)
        or not client_id
        or claims.get("aud") != [client_id]
    ):
        raise InvalidAccessToken()
    if not isinstance(claims.get("scope"), str) or not isinstance(
        claims.get("permissions"), list
    ):
        raise InvalidAccessToken()
    return claims
