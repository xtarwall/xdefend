"""Shared by xdefend_gcp.py and xdefend_azure.py (copy this file next to the one you use). Runs the xdefend package's
own WSGI middleware on the request's WSGI environ (the same body policy, rules and decoys as every Python adapter) and
reports whether it passed; never raises (fails open, as every XDefend guard does)."""
import json
import os
import re
import sys
import time

from xdefend import create_guard

# client-written forwarding headers, as WSGI keys: removed before your function runs (front/shared.js CLIENT_FORWARDING)
CLIENT_FORWARDING = ["forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-ssl",
                     "x-forwarded-scheme", "x-forwarded-server", "x-forwarded-prefix", "x-forwarded-uri", "x-original-forwarded-for", "x-real-ip",
                     "x-client-ip", "x-cluster-client-ip", "true-client-ip", "cf-connecting-ip", "cf-connecting-ipv6", "fastly-client-ip",
                     "x-azure-clientip", "x-azure-socketip", "x-original-host", "x-host", "x-original-url", "x-rewrite-url", "front-end-https",
                     "x-url-scheme"]


def env_key(name):
    return "HTTP_" + name.upper().replace("-", "_")


_RAW_PARAM = re.compile(r";|%(?:25)*3b", re.I)
_NONPRINT = re.compile(r"[^!-~]")


def log_path(event):
    """the path a log line may carry: the guard's reportPath when it supplies one (cut from the raw target), else the
    event path; either way query and fragment cut, each segment cut at its first raw or encoded ';', printable ASCII,
    at most 512 characters ('/a;token=S3CR3T/.env?api_key=K3Y' logs '/a/.env'; front/shared.js logPath)"""
    p = event.get("reportPath")
    if not isinstance(p, str):
        # the decoded path: an encoded '/' inside a parameter is already a '/', so everything from the first ';' is cut
        p = event.get("path")
        p = p.split(";", 1)[0] if isinstance(p, str) else "/"
    p = re.split(r"[?#]", p, 1)[0][:8192]
    p = "/".join(seg[:m.start()] if m else seg for seg, m in ((s, _RAW_PARAM.search(s)) for s in p.split("/")))
    return _NONPRINT.sub("", p)[:512] or "/"


def json_log(event):
    """one JSON line per security event on stdout (Cloud Logging / Azure Monitor pick it up), the same fields as the Node
    wrappers' line: time, observed or blocked, rule, method, the path without its query or ';params' (log_path), client
    IP. Never headers, never bodies, never the user-agent."""
    try:
        t = event.get("timestamp")
        t = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t / 1000)) + ".%03dZ" % (int(t) % 1000) if isinstance(t, (int, float)) else None
        rec = {"t": t, "xdefend": event.get("action"), "rule": event.get("ruleId") or event.get("type"),
               "method": event.get("method"), "path": log_path(event), "ip": event.get("ip")}
        sys.stdout.write(json.dumps(rec, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    except Exception:  # never into the request path
        pass


def build_guard(guard, mode, env, guard_options):
    """the guard: yours, or one from XDEFEND_MODE / XDEFEND_DISABLE (hints off: a function has no console). Each match
    is logged as one JSON line on stdout (json_log) unless log=False, XDEFEND_LOG=off or your own on_event is passed."""
    guard_options = dict(guard_options)
    log = guard_options.pop("log", None)
    for name in ("response_tripwire", "responseTripwire"):
        if guard_options.get(name) not in (None, False):
            raise ValueError("xdefend: the function wrappers refuse %s: they never see the response as it is sent "
                             "(run the proxy container for the tripwire)" % name)
    if guard is not None:
        return guard
    env = os.environ if env is None else env
    m = (mode or env.get("XDEFEND_MODE") or "observe").strip().lower()
    if m not in ("observe", "block"):
        sys.stderr.write('xdefend: XDEFEND_MODE must be observe or block (got "%s"): observing\n' % m)
        m = "observe"
    opts = {"disable": [s.strip() for s in (env.get("XDEFEND_DISABLE") or "").split(",") if s.strip()], "hints": False}
    on_err = (env.get("XDEFEND_ON_INTERNAL_ERROR") or "").strip().lower()
    if on_err:
        opts["on_internal_error"] = on_err  # an unknown value stops at start (create_guard raises)
    opts.update(guard_options)
    if "on_event" not in opts and "onEvent" not in opts and log is not False \
            and (env.get("XDEFEND_LOG") or "").strip().lower() != "off":
        opts["on_event"] = log if callable(log) else json_log
    return create_guard(mode=m, **opts)


def run(guard, environ):
    """(passed, status, headers, text): the guard's WSGI middleware on environ. The body it reads is put back
    (environ["wsgi.input"]), so the function still reads every byte."""
    seen = {}

    def inner(_environ, _start_response):
        seen["passed"] = True
        return []

    def start_response(status, headers, exc_info=None):
        seen["status"], seen["headers"] = status, headers

    try:
        out = guard.wsgi(inner)(environ, start_response)
        if seen.get("passed") or "status" not in seen:
            return True, None, None, None
        return False, int(seen["status"].split(" ", 1)[0]), list(seen["headers"]), b"".join(out).decode("utf-8")
    except Exception:  # fail open
        return True, None, None, None


def rewrite_forwarding(environ, ip, keep=("x-forwarded-proto",)):
    """every client forwarding header removed (the platform's X-Forwarded-Proto kept); X-Forwarded-For and X-Real-IP set
    to the IP the guard used, so the function agrees with it"""
    for n in CLIENT_FORWARDING:
        if n not in keep:
            environ.pop(env_key(n), None)
    if ip:
        environ["HTTP_X_FORWARDED_FOR"] = ip
        environ["HTTP_X_REAL_IP"] = ip
