"""on_internal_error: what happens to a request the guard ITSELF fails on (conformance/internal-error-cases.json)."""
import io
import json
import os

import pytest

from xdefend import create_guard
from xdefend.rules import Rule

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "conformance", "internal-error-cases.json")
pytestmark = pytest.mark.skipif(not os.path.exists(PATH), reason="conformance/ is in the repo, not the package")
C = json.load(open(PATH, encoding="utf-8")) if os.path.exists(PATH) else {"cases": [], "unknown": []}


def boom(*_a, **_k):
    raise RuntimeError("secret detail")


class Decoys:
    inspect = report = staticmethod(boom)


def failing(fault, **o):
    return create_guard(hints=False, **({"rules": [Rule("test.throws", "x", "x", boom)]} if fault == "rule" else {"decoys": Decoys()}), **o)


@pytest.mark.parametrize("fault", ["rule", "decoys"])
@pytest.mark.parametrize("case", C["cases"], ids=lambda c: c["id"])
def test_case(fault, case):
    errors = []
    o = {} if case["option"] is None else {"on_internal_error": case["option"]}
    d = failing(fault, mode=case["mode"], on_error=errors.append, **o).decide(dict(C["request"]))
    w = case["expect"]
    if "allow" in w:
        w = w[C["defaults"]["python"][fault]]
    assert d["respond"] == w["respond"]
    if "rule" in w:
        assert d["rule"] == w["rule"]
    assert len(errors) == 1


def test_unknown_value_stops_at_start():
    for v in C["unknown"] + [True, 1]:
        with pytest.raises(ValueError, match='on_internal_error must be "allow" or "refuse"'):
            create_guard(on_internal_error=v)


@pytest.mark.parametrize("option,status", [(None, 200), ("allow", 200), ("refuse", 403)])
@pytest.mark.parametrize("where", ["rule", "ip", "body"])
def test_wsgi(option, status, where):
    # the guard's own rule, the adapter before decide (a broken environ), and the body reader
    g = failing("rule", mode="block", on_internal_error=option) if where == "rule" else create_guard(mode="block", hints=False, on_internal_error=option)
    env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/hello", "REMOTE_ADDR": "203.0.113.7", "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": "2", "wsgi.input": io.BytesIO(b"{}")}
    if where == "ip":
        g.ip_from = boom
    if where == "body":
        env["wsgi.input"] = type("Broken", (), {"read": staticmethod(boom)})()
    seen = []
    out = g.wsgi(lambda e, s: (s("200 OK", []), [b"app"])[1])(env, lambda s, h, x=None: seen.append(s))
    assert (int(seen[0][:3]), b"".join(out)) == (status, b"app" if status == 200 else b"Forbidden")
