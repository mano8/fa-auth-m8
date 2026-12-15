"""R20 — every password input refuses more than 72 UTF-8 bytes with ``422``.

``bcrypt`` 5.x raises ``ValueError`` above 72 bytes, so before ``2.5.1`` a
73-to-128-character password, or a shorter multibyte one, passed the schema
and failed in the hash with an unhandled ``500``. Each case here goes through
the real app and router, so the request body is validated by FastAPI as in
production. The route's own dependencies (auth, database, Redis, the private
scope gate) are replaced by stubs: the test is about the body, and the
handler must never run. ``get_password_hash`` and ``verify_password`` are
patched to prove that nothing is hashed or checked.
"""

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from auth_user_service.core.config import settings
from auth_user_service.core.password_policy import PASSWORD_MAX_BYTES

_PREFIX = settings.API_PREFIX
_OK = "Aa1!" + "x" * 8

# 73 ASCII bytes, and 37 two-byte characters (74 bytes, only 37 characters,
# well inside the 128-character schema bound).
_TOO_LONG_ASCII = "a" * (PASSWORD_MAX_BYTES + 1)
_TOO_LONG_MULTIBYTE = "é" * 37
_AT_LIMIT = "a" * PASSWORD_MAX_BYTES


@dataclass(frozen=True)
class PasswordRoute:
    """One password field of one route."""

    method: str
    path: str  # under the API prefix, as the router declares it
    url: str  # the concrete URL to call
    field: str
    body: Callable[[str], dict[str, Any]]

    @property
    def id(self) -> str:
        return f"{self.method} {self.path} {self.field}"


_USER_ID = "00000000-0000-0000-0000-000000000001"

ROUTES = [
    PasswordRoute(
        "POST",
        "/users/new_user/",
        "/users/new_user/",
        "password",
        lambda pw: {"email": "new@example.com", "provider": "password", "password": pw},
    ),
    PasswordRoute(
        "POST",
        "/users/signup/",
        "/users/signup/",
        "password",
        lambda pw: {"email": "new@example.com", "password": pw},
    ),
    PasswordRoute(
        "PATCH",
        "/users/update/{user_id}/",
        f"/users/update/{_USER_ID}/",
        "password",
        lambda pw: {"password": pw},
    ),
    PasswordRoute(
        "PATCH",
        "/profile/update/me/",
        "/profile/update/me/",
        "current_password",
        lambda pw: {"email": "moved@example.com", "current_password": pw},
    ),
    PasswordRoute(
        "PATCH",
        "/profile/me/password/",
        "/profile/me/password/",
        "current_password",
        lambda pw: {"current_password": pw, "new_password": _OK},
    ),
    PasswordRoute(
        "PATCH",
        "/profile/me/password/",
        "/profile/me/password/",
        "new_password",
        lambda pw: {"current_password": _OK, "new_password": pw},
    ),
    PasswordRoute(
        "POST",
        "/private/users/",
        "/private/users/",
        "password",
        lambda pw: {"email": "new@example.com", "password": pw, "full_name": "N"},
    ),
]


def _route(method: str, path: str) -> APIRoute:
    """The route as its own router declares it (the app includes routers lazily)."""
    from auth_user_service.routes import private, profile, users

    for router in (users.router, profile.router, private.router):
        for route in router.routes:
            if (
                isinstance(route, APIRoute)
                and route.path == path
                and method in route.methods
            ):
                return route
    raise AssertionError(f"no route {method} {path}")


def _stub() -> MagicMock:
    """A dependency stand-in that takes no request parameters."""
    return MagicMock()


@pytest.fixture
def client_for() -> Iterator[Callable[[PasswordRoute], TestClient]]:
    """A client on the real app whose route dependencies are stubbed out."""
    from auth_user_service.main import app

    overridden: list[Callable[..., Any]] = []

    def build(case: PasswordRoute) -> TestClient:
        route = _route(case.method, case.path)
        for dependant in route.dependant.dependencies:
            assert dependant.call is not None
            app.dependency_overrides[dependant.call] = _stub
            overridden.append(dependant.call)
        return TestClient(app, raise_server_exceptions=False)

    try:
        yield build
    finally:
        for call in overridden:
            app.dependency_overrides.pop(call, None)


@pytest.fixture
def crypto() -> Iterator[tuple[MagicMock, MagicMock]]:
    with (
        patch(
            "auth_user_service.core.security.SecurityHelper.get_password_hash",
            return_value="hashed",
        ) as hash_,
        patch(
            "auth_user_service.core.security.SecurityHelper.verify_password",
            return_value=False,
        ) as verify,
    ):
        yield hash_, verify


def _send(client: TestClient, case: PasswordRoute, password: str):
    return client.request(case.method, _PREFIX + case.url, json=case.body(password))


@pytest.mark.parametrize("case", ROUTES, ids=lambda c: c.id)
@pytest.mark.parametrize(
    "password",
    [_TOO_LONG_ASCII, _TOO_LONG_MULTIBYTE],
    ids=["73-ascii-bytes", "37-two-byte-chars"],
)
def test_over_72_bytes_is_422_naming_the_limit(
    client_for, crypto, case: PasswordRoute, password: str
) -> None:
    response = _send(client_for(case), case, password)

    assert response.status_code == 422, response.text
    errors = [e for e in response.json()["detail"] if e["loc"] == ["body", case.field]]
    assert len(errors) == 1, response.json()
    assert "72 bytes" in errors[0]["msg"]
    hash_, verify = crypto
    hash_.assert_not_called()
    verify.assert_not_called()


@pytest.mark.parametrize("case", ROUTES, ids=lambda c: c.id)
def test_the_422_never_repeats_the_password(client_for, crypto, case) -> None:
    password = "Zq7!" + "unique-sentinel-" * 5  # 84 bytes
    response = _send(client_for(case), case, password)

    assert response.status_code == 422
    assert "unique-sentinel" not in response.text
    for error in response.json()["detail"]:
        assert set(error) <= {"type", "loc", "msg", "ctx"}


@pytest.mark.parametrize("case", ROUTES, ids=lambda c: c.id)
def test_lone_surrogate_is_422_not_500(client_for, crypto, case) -> None:
    # The stdlib JSON parser accepts a lone ``\ud800`` escape; pydantic refuses
    # the string. FastAPI's default 422 repeated it in ``input``, could not
    # encode it, and answered 500.
    body = json.dumps(case.body("PLACEHOLDER")).replace(
        '"PLACEHOLDER"', '"abcdefgh\\ud800"'
    )
    response = client_for(case).request(
        case.method,
        _PREFIX + case.url,
        content=body,
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 422, response.text
    errors = [e for e in response.json()["detail"] if e["loc"] == ["body", case.field]]
    assert len(errors) == 1, response.json()
    assert "unicode" in errors[0]["msg"].lower()
    crypto[0].assert_not_called()
    crypto[1].assert_not_called()


def test_lone_surrogate_in_a_body_key_is_422_not_500(client_for, crypto) -> None:
    """A refused key lands in ``loc``: it is made encodable there too."""
    case = ROUTES[-1]  # private user create: a plain pydantic model
    body = '{"email": "u@example.com", "full_name": "N", "pass\\ud800": "x"}'
    response = client_for(case).request(
        case.method,
        _PREFIX + case.url,
        content=body,
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 422, response.text
    assert ["body", "password"] in [e["loc"] for e in response.json()["detail"]]


def test_invalid_json_is_422_without_the_body(client_for, crypto) -> None:
    case = ROUTES[0]
    response = client_for(case).request(
        case.method,
        _PREFIX + case.url,
        content='{"password": "unique-sentinel-1234", ',
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 422
    [error] = response.json()["detail"]
    assert error["type"] == "json_invalid"
    assert "unique-sentinel" not in response.text


@pytest.mark.parametrize("case", ROUTES, ids=lambda c: c.id)
def test_exactly_72_bytes_passes_validation(
    client_for, crypto, case: PasswordRoute
) -> None:
    response = _send(client_for(case), case, _AT_LIMIT)

    # The stubbed handler may answer anything else; the body is not refused.
    assert response.status_code != 422, response.text
