"""Deprecated Google callback alias: ``GET /google-auth/oauth-callback/`` (C4).

Identical behaviour to ``GET /oauth/google/callback/``
(:mod:`auth_user_service.routes.oauth`), kept so a deployment whose
``GOOGLE_OAUTH_REDIRECT_URI`` (and Google Console registration) names this
path keeps working. Deprecated, not removed.
"""

from fastapi import APIRouter
from fastapi.responses import RedirectResponse

from auth_user_service.core.deps import SessionDep
from auth_user_service.routes.oauth import (
    CodeQuery,
    ProviderErrorQuery,
    RegistryDep,
    StateQuery,
    complete_callback,
    require_google,
)

router = APIRouter(prefix="/google-auth", tags=["google-auth"])


@router.get("/oauth-callback/", deprecated=True)
async def google_auth_callback(
    session: SessionDep,
    registry: RegistryDep,
    state: StateQuery,
    code: CodeQuery = None,
    error: ProviderErrorQuery = None,
) -> RedirectResponse:
    """Google's redirect back; alias of ``GET /oauth/google/callback/``."""
    return await complete_callback(
        session, require_google(registry), code, state, provider_error=error
    )
