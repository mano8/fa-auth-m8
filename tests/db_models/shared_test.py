"""Tests for db_models.shared models."""

import pytest
from auth_user_service.db_models.shared import NewPassword


class TestNewPassword:
    def test_valid_new_password(self):
        np = NewPassword(token="reset_token_abc", new_password="newpass123")
        assert np.token == "reset_token_abc"
        assert np.new_password == "newpass123"

    def test_password_min_length_enforced(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            NewPassword(token="tok", new_password="short")

    def test_password_max_length_enforced(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            NewPassword(token="tok", new_password="x" * 129)

    def test_long_valid_password(self):
        # The longest password bcrypt can hash: 72 UTF-8 bytes (R20).
        np = NewPassword(token="tok", new_password="a" * 72)
        assert len(np.new_password) == 72

    def test_128_characters_over_72_bytes_refused(self):
        """Within the 128-character bound, but bcrypt refuses it (R20)."""
        from pydantic import ValidationError

        with pytest.raises(ValidationError, match="72 bytes"):
            NewPassword(token="tok", new_password="a" * 128)
