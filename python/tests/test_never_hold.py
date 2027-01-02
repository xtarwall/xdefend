"""never_hold: addresses and ranges that are never given the 429 hold (conformance/never-hold-cases.json)."""
import io
import json
import os

import pytest

from xdefend import create_guard

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "conformance", "never-hold-cases.json")
pytestmark = pytest.mark.skipif(not os.path.exists(PATH), reason="conformance/ is in the repo, not the package")
C = json.load(open(PATH, encoding="utf-8")) if os.path.exists(PATH) else {"sequences": [], "reports": [], "refused": [], "rateLimit": {}}


@pytest.mark.parametrize("seq", C["sequences"], ids=lambda s: s["id"])
def test_sequence(seq):
    t = {"now": 0}
    kw = dict(mode="block", hints=False, rate_limit=C["rateLimit"], never_hold=seq["neverHold"], now=lambda: t["now"])
    if seq.get("maxSources"):
        kw["max_sources"] = seq["maxSources"]
    g = create_guard(**kw)
    for i, st in enumerate(seq["steps"]):
        t["now"] = st["at"]
        d = g.decide(dict(st["request"]))
        assert d["respond"] == st["expect"]["respond"], "%s step %d respond" % (seq["id"], i)
        assert d["rule"] == st["expect"]["rule"], "%s step %d rule" % (seq["id"], i)
        want = st["expect"].get("sources")
        if want:
            src = g.sources()
            assert src["counting"] == want["counting"], "%s step %d counting" % (seq["id"], i)
            assert src["held"] == want["held"], "%s step %d held" % (seq["id"], i)
        if "isHeld" in st["expect"]:
            assert g.is_held(st["request"]["ip"]) is st["expect"]["isHeld"], "%s step %d isHeld" % (seq["id"], i)


@pytest.mark.parametrize("rep", C["reports"], ids=lambda r: r["id"])
def test_report(rep):
    events = []
    g = create_guard(mode="block", hints=False, rate_limit=C["rateLimit"], never_hold=rep["neverHold"], on_event=events.append)
    d = g.decide(dict(rep["request"]))
    assert d["respond"] and d["respond"]["status"] == 403
    ev = next((e for e in events if e["type"] == "rule_match"), None)
    assert ev, "the match is still reported"
    assert ev["ruleId"] == rep["expect"]["ruleId"]
    assert bool(ev.get("neverHold")) is rep["expect"]["neverHold"]


def test_wrong_entry_stops_at_start():
    for c in C["refused"]:
        with pytest.raises(ValueError, match="never_hold"):
            create_guard(never_hold=c["neverHold"])
    create_guard(never_hold=[])
    create_guard()


def test_at_most_256_entries():
    many = ["192.0.2.%d" % (i % 256) for i in range(256)]
    create_guard(never_hold=many)
    with pytest.raises(ValueError, match="at most 256"):
        create_guard(never_hold=many + ["192.0.3.1"])


def test_address_is_the_one_the_hold_already_uses_with_proxy_hops():
    def run(g, env):
        seen = []
        out = g.wsgi(lambda e, s: (s("200 OK", []), [b"app"])[1])(env, lambda s, h, x=None: seen.append(int(s[:3])))
        b"".join(out)
        return seen[0]

    def env(url, xff):
        return {"REQUEST_METHOD": "GET", "PATH_INFO": url, "REMOTE_ADDR": "10.0.0.1", "HTTP_X_FORWARDED_FOR": xff, "wsgi.input": io.BytesIO(b"")}

    g = create_guard(mode="block", hints=False, proxy_hops=1, rate_limit=C["rateLimit"], never_hold=["203.0.113.10"])
    listed = env("/.env", "198.51.100.1, 203.0.113.10")
    for _ in range(3):
        assert run(g, listed) == 403
    assert run(g, env("/", "198.51.100.1, 203.0.113.10")) == 200
    # a caller-written left-most entry is never the address: the right-most hop is 198.51.100.9, which is not listed
    other = create_guard(mode="block", hints=False, proxy_hops=1, rate_limit=C["rateLimit"], never_hold=["203.0.113.10"])
    spoof = "203.0.113.10, 198.51.100.9"
    assert run(other, env("/.env", spoof)) == 403
    assert run(other, env("/.env", spoof)) == 403
    assert run(other, env("/", spoof)) == 429


def test_both_never_hold_names_are_refused_at_start():
    with pytest.raises((ValueError, TypeError), match="never_hold") as e:
        create_guard(never_hold=["203.0.113.10"], neverHold=["203.0.113.10"])
    msg = str(e.value)
    assert "neverHold" in msg
    assert "both" in msg.lower() or "and" in msg
