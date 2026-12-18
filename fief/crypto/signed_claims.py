"""Verification shared by the two Fief-issued bearer formats."""

import json
import time
from typing import Any

from jwcrypto import jwk, jwt
from jwcrypto.common import JWException


class InvalidSignedToken(ValueError):
    """Signature, context or time checks failed."""


def read_signed_claims(
    token: str,
    key: jwk.JWK,
    issuer: str,
    *,
    purpose: str,
    max_age: int | None = None,
) -> dict[str, Any]:
    try:
        verified = jwt.JWT(jwt=token, key=key, algs=["RS256"], expected_type="JWS")
        header = json.loads(verified.header)
        claims = json.loads(verified.claims)
    except (
        JWException,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
    ) as exc:
        raise InvalidSignedToken() from exc

    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise InvalidSignedToken()
    # Pre-upgrade access tokens have no typ. They still have to pass the
    # access-only claim checks in read_access_token. Never allow untyped resets.
    legacy = purpose == "at+jwt" and "typ" not in header
    if header.get("kid") != key["kid"] or (not legacy and header.get("typ") != purpose):
        raise InvalidSignedToken()
    if claims.get("iss") != issuer or not isinstance(claims.get("sub"), str):
        raise InvalidSignedToken()
    now = int(time.time())
    issued, expiry = claims.get("iat"), claims.get("exp")
    if type(issued) is not int or type(expiry) is not int:
        raise InvalidSignedToken()
    if issued > now + 30 or expiry <= now or expiry <= issued:
        raise InvalidSignedToken()
    if max_age is not None and (expiry - issued > max_age or issued > now):
        raise InvalidSignedToken()
    return claims
