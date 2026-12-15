"""R20 — the shared password byte bound, and every schema that applies it."""

from typing import Any, Callable

import bcrypt
import pytest
from pydantic import BaseModel, ValidationError

from auth_user_service.core.password_policy import (
    PASSWORD_MAX_BYTES,
    PASSWORD_NOT_ENCODABLE_MESSAGE,
    PASSWORD_TOO_LONG_MESSAGE,
    check_password_bytes,
    password_byte_problem,
)
from auth_user_service.db_models.shared import NewPassword
from auth_user_service.db_models.users import (
    UpdatePassword,
    UserAdminCreate,
    UserCreate,
    UserRegister,
    UserUpdate,
    UserUpdateMe,
)
from auth_user_service.routes.private import PrivateUserCreate

_OK = "Aa1!" + "x" * 8


# ── the bound itself ─────────────────────────────────────────────────────────


def test_limit_is_bcrypts() -> None:
    """The bound is exactly where the locked bcrypt starts refusing input."""
    salt = bcrypt.gensalt(rounds=4)
    bcrypt.hashpw(b"a" * PASSWORD_MAX_BYTES, salt)
    with pytest.raises(ValueError):
        bcrypt.hashpw(b"a" * (PASSWORD_MAX_BYTES + 1), salt)


@pytest.mark.parametrize(
    "value",
    ["a" * 72, "é" * 36, "€" * 24, "😀" * 18, "a" * 8],
    ids=["72-ascii", "36x2-bytes", "24x3-bytes", "18x4-bytes", "short"],
)
def test_at_or_under_72_bytes_passes(value: str) -> None:
    assert password_byte_problem(value) is None
    assert check_password_bytes(value) == value


@pytest.mark.parametrize(
    "value",
    ["a" * 73, "é" * 37, "€" * 25, "😀" * 19, "a" * 128],
    ids=["73-ascii", "37x2-bytes", "25x3-bytes", "19x4-bytes", "128-ascii"],
)
def test_over_72_bytes_is_refused_naming_the_limit(value: str) -> None:
    assert password_byte_problem(value) == PASSWORD_TOO_LONG_MESSAGE
    with pytest.raises(ValueError, match="72 bytes"):
        check_password_bytes(value)


def test_lone_surrogate_is_refused() -> None:
    assert password_byte_problem("abcdefgh\ud800") == PASSWORD_NOT_ENCODABLE_MESSAGE
    with pytest.raises(ValueError, match="Unicode"):
        check_password_bytes("abcdefgh\ud800")


def test_none_passes() -> None:
    assert check_password_bytes(None) is None


def test_message_never_repeats_the_password() -> None:
    secret = "S3cret!" + "z" * 80
    with pytest.raises(ValueError) as info:
        check_password_bytes(secret)
    assert secret not in str(info.value)
    assert "z" * 10 not in str(info.value)


# ── every password schema applies it ────────────────────────────────────────
# A lone surrogate is already refused by pydantic's own ``str`` check
# (``string_unicode``); the policy's encoding branch serves the settings path,
# where the password arrives as a ``SecretStr``.

_SCHEMAS: list[tuple[str, Callable[[str], Any]]] = [
    (
        "UserCreate.password",
        lambda pw: UserCreate(email="u@example.com", password=pw),
    ),
    (
        "UserAdminCreate.password",
        lambda pw: UserAdminCreate(email="u@example.com", password=pw),
    ),
    (
        "UserRegister.password",
        lambda pw: UserRegister(email="u@example.com", password=pw),
    ),
    ("UserUpdate.password", lambda pw: UserUpdate(password=pw)),
    ("UserUpdateMe.current_password", lambda pw: UserUpdateMe(current_password=pw)),
    (
        "UpdatePassword.current_password",
        lambda pw: UpdatePassword(current_password=pw, new_password=_OK),
    ),
    (
        "UpdatePassword.new_password",
        lambda pw: UpdatePassword(current_password=_OK, new_password=pw),
    ),
    ("NewPassword.new_password", lambda pw: NewPassword(token="t", new_password=pw)),
    (
        "PrivateUserCreate.password",
        lambda pw: PrivateUserCreate(email="u@example.com", password=pw, full_name="U"),
    ),
]


@pytest.mark.parametrize(
    "build", [b for _, b in _SCHEMAS], ids=[n for n, _ in _SCHEMAS]
)
@pytest.mark.parametrize(
    "password,expected",
    [("a" * 73, "72 bytes"), ("é" * 37, "72 bytes"), ("abcdefgh\ud800", "(?i)unicode")],
    ids=["73-ascii", "37x2-bytes", "lone-surrogate"],
)
def test_schema_refuses(
    build: Callable[[str], BaseModel], password: str, expected: str
) -> None:
    with pytest.raises(ValidationError, match=expected):
        build(password)


@pytest.mark.parametrize(
    "build", [b for _, b in _SCHEMAS], ids=[n for n, _ in _SCHEMAS]
)
@pytest.mark.parametrize(
    "password", ["a" * 72, "é" * 36], ids=["72-ascii", "36x2-bytes"]
)
def test_schema_accepts_72_bytes(
    build: Callable[[str], BaseModel], password: str
) -> None:
    build(password)


def test_optional_password_fields_still_accept_none() -> None:
    assert UserUpdate().password is None
    assert UserUpdateMe().current_password is None


# ── sign-in is unchanged ─────────────────────────────────────────────────────


def test_sign_in_with_over_72_bytes_fails_as_a_wrong_password(
    db_session, sample_user
) -> None:
    """Login takes no schema bound: an over-long password is just wrong."""
    from auth_user_service.services.auth import AuthController

    assert (
        AuthController.authenticate(
            session=db_session, email=sample_user.email, password="a" * 73
        )
        is None
    )
    assert (
        AuthController.authenticate(
            session=db_session, email="nobody@example.com", password="a" * 73
        )
        is None
    )
