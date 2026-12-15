from __future__ import annotations

import subprocess
import sys

from foxlogin import _web


def test_bearer_and_cookie_parsing() -> None:
    assert _web.bearer_of("Bearer abc.def-_~") == "abc.def-_~"
    assert _web.bearer_of("bearer  x ") == "x"
    assert _web.bearer_of("Basic abc") is None
    assert _web.cookie_of('a=1; foxlogin_token="t%2Ek"', "foxlogin_token") == "t.k"
    assert _web.token_of(None, "foxlogin_token=c", None) == "c"
    assert _web.token_of("Bearer h", "foxlogin_token=c", None) == "h"
    assert _web.token_of(None, "foxlogin_token=c", False) is None
    assert _web.token_of(None, "mine=c", "mine") == "c"


def test_has_role_reads_string_and_list_labels() -> None:
    assert _web.has_role({"labels": {"role": "admin"}}, ["admin"])
    assert _web.has_role({"labels": {"role": ["viewer", "admin"]}}, "admin")
    assert not _web.has_role({"labels": {"role": "viewer"}}, ["admin"])
    assert not _web.has_role({"labels": {}}, ["admin"])
    assert _web.has_role({"labels": {"team": "ops"}}, ["ops"], label="team")


def test_importing_foxlogin_imports_no_web_framework() -> None:
    code = (
        "import sys, foxlogin, foxlogin.server, foxlogin.frontend, foxlogin._web;"
        "foxlogin.verify_token;"
        "bad = [m for m in ('django', 'flask', 'fastapi', 'starlette', 'rest_framework') if m in sys.modules];"
        "print(bad); sys.exit(1 if bad else 0)"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
