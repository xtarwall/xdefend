//! never_hold: addresses and ranges that are never given the 429 hold (conformance/never-hold-cases.json).
mod common;
use std::sync::{Arc, Mutex};
use xdefend::__internals::json_parse;
use xdefend::{Event, Info, JsValue, Mode, Options, RateLimit, XDefend};

fn load() -> JsValue {
    let text = common::repo_file("conformance/never-hold-cases.json").expect("never-hold-cases.json");
    json_parse(&text).expect("never-hold-cases.json parses")
}

fn s<'a>(v: &'a JsValue, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

fn arr<'a>(v: &'a JsValue, k: &str) -> &'a [JsValue] {
    v.get(k).and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[])
}

fn strings(v: &JsValue) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn rl(f: &JsValue) -> RateLimit {
    let r = f.get("rateLimit").expect("rateLimit");
    RateLimit::On {
        matches: r.get("matches").and_then(|x| x.as_f64()),
        per_seconds: r.get("perSeconds").and_then(|x| x.as_f64()),
        hold_seconds: r.get("holdSeconds").and_then(|x| x.as_f64()),
    }
}

fn info(r: &JsValue) -> Info {
    let mut headers = Vec::new();
    if let Some(JsValue::Obj(h)) = r.get("headers") {
        for (k, v) in h {
            headers.push((k.clone(), v.as_str().unwrap_or("").to_string()));
        }
    }
    Info { method: s(r, "method").into(), url: s(r, "url").into(), headers, ip: s(r, "ip").into(), ..Default::default() }
}

fn same(got: &xdefend::Decision, want: &JsValue) -> bool {
    let wr = want.get("rule").and_then(|x| x.as_str()).map(String::from);
    if got.rule != wr {
        return false;
    }
    match (&got.respond, want.get("respond")) {
        (None, None) | (None, Some(JsValue::Null)) => true,
        (Some(g), Some(w @ JsValue::Obj(_))) => {
            if g.status as f64 != w.get("status").and_then(|x| x.as_f64()).unwrap_or(-1.0) || g.text != s(w, "text") {
                return false;
            }
            let wh: Vec<(String, String)> = match w.get("headers") {
                Some(JsValue::Obj(h)) => h.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect(),
                _ => Vec::new(),
            };
            let mut gh = g.headers.clone();
            let mut wh = wh;
            gh.sort();
            wh.sort();
            gh == wh
        }
        _ => false,
    }
}

#[test]
fn sequences() {
    let f = load();
    for sq in arr(&f, "sequences") {
        let now = Arc::new(Mutex::new(0.0f64));
        let clock = now.clone();
        let g = XDefend::new(Options {
            mode: Mode::Block,
            hints: false,
            rate_limit: rl(&f),
            never_hold: strings(sq.get("neverHold").unwrap()),
            max_sources: sq.get("maxSources").and_then(|x| x.as_f64()).unwrap_or(0.0) as usize,
            now: Some(Arc::new(move || *clock.lock().unwrap())),
            ..Default::default()
        });
        for (i, st) in arr(sq, "steps").iter().enumerate() {
            *now.lock().unwrap() = st.get("at").and_then(|x| x.as_f64()).unwrap_or(0.0);
            let req = st.get("request").expect("request");
            let d = g.decide(&info(req));
            let want = st.get("expect").expect("expect");
            assert!(same(&d, want), "{} step {i}: got {d:?} want {:?}", s(sq, "id"), want);
            if let Some(src_want) = want.get("sources") {
                let src = g.sources();
                assert_eq!(src.counting as f64, src_want.get("counting").and_then(|x| x.as_f64()).unwrap_or(-1.0), "{} step {i} counting", s(sq, "id"));
                assert_eq!(src.held as f64, src_want.get("held").and_then(|x| x.as_f64()).unwrap_or(-1.0), "{} step {i} held", s(sq, "id"));
            }
            if let Some(JsValue::Bool(want_held)) = want.get("isHeld") {
                assert_eq!(g.is_held(s(req, "ip")), *want_held, "{} step {i} isHeld", s(sq, "id"));
            }
        }
    }
}

#[test]
fn reports() {
    let f = load();
    for r in arr(&f, "reports") {
        let events = Arc::new(Mutex::new(Vec::<Event>::new()));
        let sink = events.clone();
        let g = XDefend::new(Options {
            mode: Mode::Block,
            hints: false,
            rate_limit: rl(&f),
            never_hold: strings(r.get("neverHold").unwrap()),
            on_event: Some(Arc::new(move |e: &Event| sink.lock().unwrap().push(e.clone()))),
            ..Default::default()
        });
        let d = g.decide(&info(r.get("request").expect("request")));
        assert_eq!(d.respond.as_ref().map(|x| x.status), Some(403), "{}", s(r, "id"));
        let evs = events.lock().unwrap();
        let ev = evs.iter().find(|e| e.kind == "rule_match").unwrap_or_else(|| panic!("{}: the match is still reported", s(r, "id")));
        let want = r.get("expect").expect("expect");
        assert_eq!(ev.rule_id.as_deref(), Some(s(want, "ruleId")), "{}", s(r, "id"));
        let mark = matches!(want.get("neverHold"), Some(JsValue::Bool(true)));
        assert_eq!(ev.never_hold, mark, "{}", s(r, "id"));
    }
}

#[test]
fn wrong_entry_stops_at_start() {
    let f = load();
    for c in arr(&f, "refused") {
        let raw = c.get("neverHold").expect("neverHold");
        let Some(list) = raw.as_array() else {
            continue; // a bare string is not a Vec<String>: the type already refuses it
        };
        let never_hold: Vec<String> = list.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect();
        let r = std::panic::catch_unwind(|| XDefend::new(Options { never_hold, hints: false, ..Default::default() }));
        let msg = match r {
            Err(e) => e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default(),
            Ok(_) => String::new(),
        };
        assert!(msg.contains("never_hold"), "{raw:?}: New said {msg:?}");
    }
    XDefend::new(Options { never_hold: Vec::new(), hints: false, ..Default::default() });
    XDefend::new(Options { hints: false, ..Default::default() });
}

#[test]
fn at_most_256_entries() {
    let many: Vec<String> = (0..256).map(|i| format!("192.0.2.{}", i % 256)).collect();
    XDefend::new(Options { never_hold: many.clone(), hints: false, ..Default::default() });
    let mut too = many;
    too.push("192.0.3.1".into());
    let r = std::panic::catch_unwind(|| XDefend::new(Options { never_hold: too, hints: false, ..Default::default() }));
    let msg = match r {
        Err(e) => e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default(),
        Ok(_) => String::new(),
    };
    assert!(msg.contains("at most 256"), "New said {msg:?}");
}

/// with proxy_hops the address is the one the hold already uses: X-Forwarded-For read that many entries from the RIGHT.
fn ip_from(proxy_hops: usize, peer: &str, xff: &str) -> String {
    if proxy_hops > 0 {
        let parts: Vec<&str> = xff.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
        if parts.len() >= proxy_hops {
            return parts[parts.len() - proxy_hops].to_string();
        }
    }
    peer.to_string()
}

fn status(g: &XDefend, url: &str, ip: &str) -> u16 {
    g.decide(&Info { method: "GET".into(), url: url.into(), ip: ip.into(), ..Default::default() }).respond.map(|r| r.status).unwrap_or(200)
}

#[test]
fn address_is_the_one_the_hold_already_uses_with_proxy_hops() {
    let f = load();
    let g = XDefend::new(Options {
        mode: Mode::Block,
        hints: false,
        proxy_hops: 1,
        rate_limit: rl(&f),
        never_hold: vec!["203.0.113.10".into()],
        ..Default::default()
    });
    for i in 0..3 {
        assert_eq!(status(&g, "/.env", &ip_from(1, "10.0.0.1", "198.51.100.1, 203.0.113.10")), 403, "listed match {i}");
    }
    assert_eq!(status(&g, "/", &ip_from(1, "10.0.0.1", "198.51.100.1, 203.0.113.10")), 200);
    let other = XDefend::new(Options {
        mode: Mode::Block,
        hints: false,
        proxy_hops: 1,
        rate_limit: rl(&f),
        never_hold: vec!["203.0.113.10".into()],
        ..Default::default()
    });
    let spoof = ip_from(1, "10.0.0.1", "203.0.113.10, 198.51.100.9");
    assert_eq!(status(&other, "/.env", &spoof), 403);
    assert_eq!(status(&other, "/.env", &spoof), 403);
    assert_eq!(status(&other, "/", &spoof), 429);
}
