"""Manage add on auth."""

import logging
from typing import Any

from google.oauth2 import id_token
from google.auth.transport import requests as googleRequests
import httpx
from fastapi import HTTPException

from auth_user_service.schemas.google import OAuthGoogleToken
from auth_user_service.core.config import settings

logger = logging.getLogger(__name__)

# Fixed client-facing details (S1A, N20): the exception text of a failed
# exchange never reaches the client.
_EXCHANGE_FAILED_DETAIL = "Token exchange with Google failed."
_AUTHENTICATION_ERROR = "Authentication error."
# Log event names, passed as arguments: static analysers read a format string
# that names a credential as one that logs it, though only the exception type
# and the upstream status are ever interpolated.
_EXCHANGE_FAILED_EVENT = "google_token_exchange.failed"
_EXCHANGE_ERROR_EVENT = "google_token_exchange.error"


_TOKEN_REQUEST_URI = "https://oauth2.googleapis.com/token"  # nosec B105 - OAuth endpoint URL, not a credential


async def _request_google_tokens(data: dict[str, str]) -> Any:
    """POST the authorization-code exchange and return Google's token response."""
    async with httpx.AsyncClient() as client:
        response = await client.post(_TOKEN_REQUEST_URI, data=data)
        response.raise_for_status()
        return response.json()


def _verify_id_token(token_data: Any, client_id: str) -> Any:
    """Verify the response's ``id_token`` for this client; ``400`` otherwise."""
    if "id_token" not in token_data:
        raise HTTPException(
            status_code=400, detail="Missing id_token in token response."
        )
    try:
        return id_token.verify_oauth2_token(
            token_data["id_token"],
            googleRequests.Request(),
            client_id,
            clock_skew_in_seconds=10,
        )
    except Exception as e:
        logger.warning("id_token verification error", exc_info=True)
        raise HTTPException(status_code=400, detail="Invalid id_token") from e


def _exchange_failure(ex: Exception) -> HTTPException:
    """Log a failed exchange and return the fixed answer for it (S1A, N20).

    Only the type and upstream status are logged; the exception text can
    carry the request, and nothing upstream reaches the client.
    """
    if isinstance(ex, httpx.HTTPStatusError):
        logger.warning(
            "event=%s error=%s upstream_status=%d",
            _EXCHANGE_FAILED_EVENT,
            type(ex).__name__,
            ex.response.status_code,
        )
        return HTTPException(status_code=400, detail=_EXCHANGE_FAILED_DETAIL)
    if isinstance(ex, httpx.HTTPError):
        logger.warning(
            "event=%s error=%s upstream_status=-",
            _EXCHANGE_FAILED_EVENT,
            type(ex).__name__,
        )
        return HTTPException(status_code=400, detail=_EXCHANGE_FAILED_DETAIL)
    logger.error("event=%s error=%s", _EXCHANGE_ERROR_EVENT, type(ex).__name__)
    return HTTPException(status_code=500, detail=_AUTHENTICATION_ERROR)


class OAuthController:
    """Manage add on auth."""

    @staticmethod
    async def get_google_access_token(
        code: str, code_verifier: str, redirect_uri: str
    ) -> OAuthGoogleToken:
        """
        get and verrify google access token from OAuth callback
        """
        if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
            raise HTTPException(
                status_code=503, detail="Google OAuth is not configured."
            )
        client_id = settings.GOOGLE_CLIENT_ID.get_secret_value()
        data = {
            "code": code,
            "client_id": client_id,
            "client_secret": settings.GOOGLE_CLIENT_SECRET.get_secret_value(),
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
            "code_verifier": code_verifier,
        }
        try:
            token_data = await _request_google_tokens(data)
            id_info = _verify_id_token(token_data, client_id)
            return OAuthGoogleToken(
                access_token=token_data.get("access_token"),
                expires_in=token_data.get("expires_in"),
                refresh_token=token_data.get("refresh_token"),
                user_id=id_info.get("sub"),
                email=id_info.get("email"),
                email_verified=id_info.get("email_verified"),
                name=id_info.get("name"),
                picture=id_info.get("picture"),
            )
        except HTTPException:
            raise
        except Exception as ex:
            raise _exchange_failure(ex) from ex
