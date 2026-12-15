"""The password byte bound shared by every password input (R20).

``bcrypt`` 5.x, which this service locks, refuses input over 72 bytes:
``hashpw`` and ``checkpw`` raise ``ValueError``. The schemas bound a password
in characters (8 to 128), and one UTF-8 character takes up to 4 bytes, so a
long or multibyte password passed validation and then failed in the hash with
an unhandled ``500``. This check runs in each request schema, so such a
password answers ``422`` before the handler runs: nothing is locked, read,
hashed or written.

The password is never truncated or pre-hashed here. Either would change what
the stored hash means, which needs its own migration decision.
"""

from typing import Optional

PASSWORD_MAX_BYTES = 72
"""The most UTF-8 bytes ``bcrypt`` accepts as a password."""

PASSWORD_TOO_LONG_MESSAGE = (
    f"Password must be at most {PASSWORD_MAX_BYTES} bytes when UTF-8 encoded"
)
PASSWORD_NOT_ENCODABLE_MESSAGE = "Password must be valid Unicode text"


def password_byte_problem(value: str) -> Optional[str]:
    """Return why *value* cannot be hashed by ``bcrypt``, or ``None``.

    The message names the limit and never repeats the password.
    """
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        # A lone surrogate has no UTF-8 form; the hash would raise on it too.
        return PASSWORD_NOT_ENCODABLE_MESSAGE
    if size > PASSWORD_MAX_BYTES:
        return PASSWORD_TOO_LONG_MESSAGE
    return None


def check_password_bytes(value: Optional[str]) -> Optional[str]:
    """Pydantic field validator body: refuse a password ``bcrypt`` cannot take.

    ``None`` passes, so optional password fields keep their meaning.
    """
    if value is None:
        return value
    problem = password_byte_problem(value)
    if problem is not None:
        raise ValueError(problem)
    return value
