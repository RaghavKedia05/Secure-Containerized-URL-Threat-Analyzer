import pytest
from pydantic import ValidationError

from app.core.config import Settings


@pytest.mark.parametrize("secret", [None, "too-short", "replace-with-at-least-32-random-characters"])
def test_app_refuses_missing_or_weak_signing_secret(monkeypatch, secret):
    monkeypatch.delenv("JWT_SECRET")
    values = {} if secret is None else {"jwt_secret": secret}
    with pytest.raises(ValidationError) as error:
        Settings(_env_file=None, **values)
    assert secret is None or secret not in str(error.value)
