"""``seed-ci-secrets.sh`` writes values the issuer's settings classes accept.

``example-smoke.yaml`` boots every maintained example unattended on the values
this script writes over the templates' placeholders. auth-sdk-m8 >= 3.5 refuses
a secret key outside ``secret.transport`` (a ``!`` included), a password
outside ``secret.password``, and any value that still contains ``changethis``,
compound identifiers such as ``DB_USER=changethis_auth_user`` included
(SV-D1). These tests run the real script over each example's templates, the
way ``init.sh`` copies them, and hold its output to those rules.
"""

from __future__ import annotations

import re
import shutil
import string
import subprocess
from pathlib import Path

import pytest

from tests.security.test_kid_derivation import _working_bash
from tests.test_ci_policy import MAINTAINED_EXAMPLES

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE = REPO_ROOT / "examples" / "docker_compose"
SEED = COMPOSE / "shared" / "scripts" / "seed-ci-secrets.sh"

#: The files the script rewrites; init.sh copies each from ``<name>.example``.
SEEDED_FILES = (".env", "auth.env", "api.env", "grafana.env")

#: auth-sdk-m8's ``secret.transport`` and ``secret.password`` classes (SV-D2).
_TRANSPORT = re.compile(r"[A-Za-z0-9._~-]{32,4096}")
_PASSWORD_FORBIDDEN = re.compile(r"[\s$#'\"`\\\x00-\x1f\x7f]")
#: The database-role form auth-sdk-m8 checks ``DB_USER`` against.
_ROLE = re.compile(r"[A-Za-z0-9_-]{1,63}")


def _kinds(value: str, symbols: str) -> bool:
    return (
        any(c.islower() for c in value)
        and any(c.isupper() for c in value)
        and any(c.isdigit() for c in value)
        and any(c in symbols for c in value)
    )


def _is_transport(value: str) -> bool:
    return bool(_TRANSPORT.fullmatch(value)) and _kinds(value, "._~-")


def _is_password(value: str) -> bool:
    return (
        8 <= len(value) <= 1024
        and not _PASSWORD_FORBIDDEN.search(value)
        and _kinds(value, string.punctuation)
    )


def _values(text: str) -> dict[str, str]:
    """Map each ``KEY=value`` line to its value, without a trailing comment."""
    pairs = {}
    for line in text.splitlines():
        if not line or line.lstrip().startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        pairs[key.strip()] = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    return pairs


def _bootstrap(example: str, stack: Path) -> None:
    """Copy the templates as init.sh does (``*.env.example`` -> ``*.env``)."""
    for name in SEEDED_FILES:
        template = COMPOSE / example / f"{name}.example"
        if template.is_file():
            shutil.copyfile(template, stack / name)


def _seed(stack: Path) -> subprocess.CompletedProcess[str]:
    bash = _working_bash()
    if bash is None or shutil.which("openssl") is None:
        pytest.skip("bash and openssl are required to execute seed-ci-secrets.sh")
    return subprocess.run(  # nosec B603 B607 - fixed repo script, no user input
        [bash, str(SEED)],
        cwd=str(stack),
        check=False,
        text=True,
        capture_output=True,
    )


@pytest.mark.security
@pytest.mark.parametrize("example", sorted(MAINTAINED_EXAMPLES))
def test_seeded_values_meet_the_settings_classes(example: str, tmp_path: Path) -> None:
    _bootstrap(example, tmp_path)
    templates = {
        name: _values((tmp_path / name).read_text(encoding="utf-8"))
        for name in SEEDED_FILES
        if (tmp_path / name).is_file()
    }

    result = _seed(tmp_path)

    assert result.returncode == 0, result.stdout + result.stderr
    for name, before in templates.items():
        text = (tmp_path / name).read_text(encoding="utf-8")
        after = _values(text)
        assert "changethis" not in "".join(after.values()).lower(), name
        for key, placeholder in before.items():
            value = after[key]
            if placeholder == "changethis":
                assert _is_transport(value) and _is_password(value), (
                    f"{example}/{name}: the value seeded for {key} fails "
                    "secret.transport or secret.password"
                )
            elif placeholder.startswith("changethis_"):
                assert _ROLE.fullmatch(value), f"{example}/{name}: {key}"


@pytest.mark.security
@pytest.mark.parametrize("example", sorted(MAINTAINED_EXAMPLES))
def test_both_ends_of_a_database_credential_match(example: str, tmp_path: Path) -> None:
    """``.env`` provisions the role the service's own env file logs in as.

    vault_dev_m8's issuer takes ``DB_PASSWORD`` from Vault instead (vault_init
    writes ``AUTH_DB_PASSWORD`` there), so a file without the key is skipped.
    """
    _bootstrap(example, tmp_path)

    result = _seed(tmp_path)

    assert result.returncode == 0, result.stdout + result.stderr
    root = _values((tmp_path / ".env").read_text(encoding="utf-8"))
    for prefix, name in (("AUTH", "auth.env"), ("API", "api.env")):
        service = _values((tmp_path / name).read_text(encoding="utf-8"))
        if f"{prefix}_DB_USER" in root:
            assert root[f"{prefix}_DB_USER"] == service["DB_USER"], (example, name)
            if "DB_PASSWORD" in service:
                assert root[f"{prefix}_DB_PASSWORD"] == service["DB_PASSWORD"], (
                    example,
                    name,
                )


@pytest.mark.security
def test_a_placeholder_form_it_does_not_know_fails_by_key(tmp_path: Path) -> None:
    """A leftover placeholder stops the script, naming the key, never the value."""
    (tmp_path / "auth.env").write_text(
        "# a comment may mention changethis\n"
        "SESSION_SECRET=changethis\n"
        "DB_HOST=db-changethis-host\n",
        encoding="utf-8",
    )

    result = _seed(tmp_path)

    assert result.returncode == 1
    assert "auth.env:3: DB_HOST" in result.stderr
    assert "db-changethis-host" not in result.stderr
    assert "SESSION_SECRET" not in result.stderr


@pytest.mark.security
@pytest.mark.parametrize(
    "line",
    [
        # The continuation of a multi-line JSON value: no KEY= at all.
        '  "svc": {"secret": "changethis", "note": "Sentinel-9f3Kq"}',
        # Text before the first '=' that is not a key name.
        '  "url": "https://h.example/?a=Sentinel-9f3Kq", "secret": "changethis"',
    ],
)
def test_a_leftover_line_without_a_key_is_named_by_number_only(
    line: str, tmp_path: Path
) -> None:
    """A line that does not start with KEY= is never echoed, not even in part."""
    (tmp_path / "auth.env").write_text(
        f"SESSION_SECRET=changethis\n{line}\n", encoding="utf-8"
    )

    result = _seed(tmp_path)

    assert result.returncode == 1
    assert "auth.env:2: a line without KEY= still holds" in result.stderr
    assert "Sentinel-9f3Kq" not in result.stderr
    assert "svc" not in result.stderr and "url" not in result.stderr
