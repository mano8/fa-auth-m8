"""The ``422`` body for a refused request, on every route.

FastAPI's default ``422`` repeats each refused value in ``input``. On this
service the refused value can be a password, a token or a secret, and the
response is browser-visible. It also breaks on a lone surrogate (``"\\ud800"``):
the stdlib JSON parser accepts the escape, pydantic refuses the string, and
the default body repeats it in ``input``, which cannot be UTF-8 encoded, so
the client gets a ``500`` instead of the ``422``.

The body built here keeps what a client acts on, ``type``, ``loc``, ``msg``
and ``ctx``, and never the refused value. Every string in it is made
encodable: a lone surrogate becomes U+FFFD.
"""

from collections.abc import Mapping, Sequence
from typing import Any

_KEPT_KEYS = ("type", "loc", "msg", "ctx")


def _encodable_text(value: str) -> str:
    """*value* with every lone surrogate replaced by U+FFFD.

    A surrogate pair split over two code points is joined into its
    character; a lone one has no UTF-8 form and is replaced.
    """
    return value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _json_safe(value: Any) -> Any:
    """A JSON-encodable copy of *value*, every string made encodable."""
    if isinstance(value, str):
        return _encodable_text(value)
    if isinstance(value, Mapping):
        return {
            _encodable_text(str(key)): _json_safe(item) for key, item in value.items()
        }
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [_json_safe(item) for item in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    # An exception in ``ctx`` (a validator's ValueError), or any other object:
    # its text is the validator's own message, never the refused value.
    return _encodable_text(str(value))


def public_validation_errors(errors: Sequence[Mapping[str, Any]]) -> list[dict]:
    """The client-facing form of pydantic/FastAPI validation errors.

    Each error keeps ``type``, ``loc``, ``msg`` and, when present, ``ctx``.
    ``input`` (the refused value) and ``url`` (pydantic's docs link) are
    dropped.
    """
    return [
        {key: _json_safe(error[key]) for key in _KEPT_KEYS if key in error}
        for error in errors
    ]
