"""The client-facing 422 body: never the refused value, always encodable."""

import json

import pytest

from auth_user_service.core.validation_errors import public_validation_errors

_PASSWORD = "S3cret!" + "z" * 80


def _error(**extra: object) -> dict:
    base: dict = {
        "type": "value_error",
        "loc": ("body", "new_password"),
        "msg": "Value error, Password must be at most 72 bytes when UTF-8 encoded",
        "input": _PASSWORD,
        "ctx": {"error": ValueError("Password must be at most 72 bytes")},
        "url": "https://errors.pydantic.dev/2.14/v/value_error",
    }
    base.update(extra)
    return base


def test_input_and_url_are_dropped_type_loc_msg_ctx_kept() -> None:
    [out] = public_validation_errors([_error()])

    assert set(out) == {"type", "loc", "msg", "ctx"}
    assert out["loc"] == ["body", "new_password"]
    assert out["ctx"] == {"error": "Password must be at most 72 bytes"}
    assert _PASSWORD not in json.dumps(out)


def test_an_error_without_ctx_has_none() -> None:
    error = _error()
    del error["ctx"]
    [out] = public_validation_errors([error])
    assert "ctx" not in out


def test_ctx_scalars_are_kept_as_they_are() -> None:
    ctx = {"max_length": 128, "ge": 0.5, "strict": True, "default": None}
    [out] = public_validation_errors([_error(ctx=ctx)])
    assert out["ctx"] == ctx


def test_ctx_lists_and_bytes_are_json_safe() -> None:
    [out] = public_validation_errors(
        [_error(ctx={"expected": ("a", "b"), "raw": b"\xff"})]
    )
    assert out["ctx"]["expected"] == ["a", "b"]
    assert isinstance(out["ctx"]["raw"], str)
    json.dumps(out)


@pytest.mark.parametrize("where", ["msg", "loc", "ctx-key", "ctx-value"])
def test_a_lone_surrogate_anywhere_becomes_u_fffd(where: str) -> None:
    bad = "ab\ud800cd"
    error = {
        "msg": _error(msg=bad),
        "loc": _error(loc=("body", bad)),
        "ctx-key": _error(ctx={bad: 1}),
        "ctx-value": _error(ctx={"error": bad}),
    }[where]

    [out] = public_validation_errors([error])

    text = json.dumps(out, ensure_ascii=False)
    text.encode("utf-8")  # the default 422 body raised UnicodeEncodeError here
    assert "ab�cd" in text


def test_a_split_surrogate_pair_is_joined_not_replaced() -> None:
    [out] = public_validation_errors([_error(msg="😀")])
    assert out["msg"] == "\U0001f600"
