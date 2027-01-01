//! on_internal_error: what happens to a request the guard ITSELF fails on. The rows of
//! conformance/internal-error-cases.json for a rule that throws (an unknown value does not compile here).
use std::sync::{Arc, Mutex};
use xdefend::{Decision, Info, Mode, OnInternalError, Options, Response, XDefend};

#[test]
fn internal_error_cases() {
    let refused = Decision { respond: Some(Response { status: 403, text: "Forbidden".into(), headers: vec![] }), rule: Some("body.uninspectable".into()), tarpit: false };
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conformance/internal-error-cases.json");
    if let Ok(text) = std::fs::read_to_string(path) {
        for id in ["allow-block", "allow-observe", "refuse-block", "refuse-observe", "default-block", "default-observe"] {
            assert!(text.contains(&format!("\"{id}\"")), "{id} is a shared case");
        }
        assert_eq!(text.matches("\"id\":").count(), 6, "a new shared case needs a row here");
    }
    for (option, mode, want) in [
        (Some(OnInternalError::Allow), Mode::Block, Decision::default()),
        (Some(OnInternalError::Allow), Mode::Observe, Decision::default()),
        (Some(OnInternalError::Refuse), Mode::Block, refused.clone()),
        (Some(OnInternalError::Refuse), Mode::Observe, Decision { respond: None, ..refused }),
        (None, Mode::Block, Decision::default()),
        (None, Mode::Observe, Decision::default()),
    ] {
        let told = Arc::new(Mutex::new(0));
        let t = told.clone();
        let mut o = Options { mode, hints: false, fault_injection: true, on_error: Some(Arc::new(move |_: &str| *t.lock().unwrap() += 1)), ..Default::default() };
        if let Some(x) = option {
            o.on_internal_error = x;
        }
        let d = XDefend::new(o).decide(&Info { method: "GET".into(), url: "/hello".into(), ip: "203.0.113.7".into(), ..Default::default() });
        assert_eq!(d, want, "{option:?} {mode:?}");
        assert_eq!(*told.lock().unwrap(), 1, "on_error is told");
    }
}
