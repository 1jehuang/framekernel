//! Structural guard for the Verus-checked egress gate.
//!
//! `tenant_route::admit` is proved (Verus) to select the external NIC only for
//! an `External` route with a held grant. That proof covers every send path
//! only if every path decides through `Stack::route`, the sole consumer of
//! `classify`, `admit` and `EgressPolicy::permits`. This test fails if a
//! second consumer appears.

fn src(rel: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap()
}

#[test]
fn egress_decision_has_one_production_gate() {
    let inet = src("src/inet.rs");
    let prod = inet.split("#[cfg(test)]\nmod tests").next().unwrap();
    assert_eq!(
        prod.matches(".permits(").count(),
        1,
        "permits outside route"
    );
    assert_eq!(prod.matches("admit(route, granted)").count(), 1);
    assert_eq!(prod.matches("tenant_route::").count(), 1);
    // The gate lives inside `fn route` and every connect/send calls it.
    let route = prod.find("fn route(").unwrap();
    let gate = prod.find(".permits(").unwrap();
    assert!(gate > route && gate < prod[route..].find("fn pump(").unwrap() + route);
    for f in ["pub fn connect(", "pub fn send("] {
        let start = prod.find(f).unwrap();
        let body = &prod[start..];
        let end = body[1..]
            .find("\n    pub fn ")
            .map_or(body.len(), |e| e + 1);
        assert!(body[..end].contains("self.route("), "{f} bypasses route");
    }
    // No other kernel module consults tenant routing directly.
    let mut stack = vec![std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs")
                && !p.ends_with("inet.rs")
                && !p.ends_with("tenant_route.rs")
                && !p.ends_with("lib.rs")
            {
                let t = std::fs::read_to_string(&p).unwrap();
                assert!(
                    !t.contains("tenant_route::"),
                    "{} uses tenant_route",
                    p.display()
                );
            }
        }
    }
}
