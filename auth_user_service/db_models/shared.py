"""
Shared models and enums for the application.
"""

from typing import Optional

from pydantic import field_validator
from sqlmodel import Field, SQLModel

from auth_user_service.core.password_policy import check_password_bytes


# ---------------------------------------------------------------
# ---------------------------------------------------------------
# ------- Token
# ---------------------------------------------------------------
# ---------------------------------------------------------------
class NewPassword(SQLModel):
    """
    Model for resetting a user's password.

    Attributes:
        token (str): Reset token sent to user.
        new_password (str): New password to set.
    """

    token: str = Field(
        description="Password reset token",
    )
    new_password: str = Field(
        min_length=8,
        max_length=128,
        description="New password string; at most 72 UTF-8 bytes",
    )

    @field_validator("new_password")
    @classmethod
    def _password_fits_bcrypt(cls, v: Optional[str]) -> Optional[str]:
        """Refuse a password over 72 UTF-8 bytes with ``422`` (R20)."""
        return check_password_bytes(v)
