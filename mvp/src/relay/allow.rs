//! Which visitor requests may reach a shop: the public web chat only (API.md 3a). The table is a port of
//! publicRoute() in the Go link service (linkservice/internal/api/relay.go) so both sides refuse the same things.
//!
//! One deliberate difference: Go matches the percent-DECODED path; this matches the raw request path, so any '%' in a
//! file or image id is refused here (ids are plain tokens) and '%2e%2e'-style tricks never get through.

pub fn public_route(method: &str, path: &str) -> bool {
    match method {
        "GET" | "HEAD" => {
            if matches!(path, "/" | "/chat" | "/products" | "/style.css" | "/manifest.webmanifest" | "/sw.js" | "/icon-192.png" | "/icon-512.png"
                | "/api/me" | "/api/messages" | "/api/push/key") {
                return true;
            }
            if let Some(f) = path.strip_prefix("/img/") {
                return !f.is_empty() && !f.contains(['/', '%']) && !f.contains("..");
            }
            if let Some(id) = path.strip_prefix("/api/image/") {
                return !id.is_empty() && !id.contains(['/', '.', '%']);
            }
            false
        }
        "POST" => matches!(path, "/api/signin" | "/api/signout" | "/api/send" | "/api/push/subscribe" | "/api/push/unsubscribe"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::public_route as ok;

    #[test]
    fn allowlist_matches_the_go_table() {
        for p in ["/", "/chat", "/products", "/style.css", "/manifest.webmanifest", "/sw.js", "/icon-192.png", "/icon-512.png", "/api/me", "/api/messages", "/api/push/key", "/img/a.png", "/api/image/abc123"] {
            assert!(ok("GET", p), "GET {p}");
            assert!(ok("HEAD", p), "HEAD {p}");
            assert!(!ok("POST", p) || p == "/api/send", "POST {p}");
        }
        for p in ["/api/signin", "/api/signout", "/api/send", "/api/push/subscribe", "/api/push/unsubscribe"] {
            assert!(ok("POST", p), "POST {p}");
            assert!(!ok("GET", p), "GET {p}");
        }
    }

    #[test]
    fn everything_else_is_refused() {
        for (m, p) in [("GET", "/admin"), ("GET", "/api/queue"), ("GET", "/api/send"), ("POST", "/"), ("PUT", "/"), ("DELETE", "/chat"), ("OPTIONS", "/"),
            ("GET", "/img/"), ("GET", "/img/a/b"), ("GET", "/img/..%2fx"), ("GET", "/img/a%2e"), ("GET", "/img/../etc"), ("GET", "/api/image/"), ("GET", "/api/image/a.b"),
            ("GET", "/api/image/a/b"), ("GET", "/chat/"), ("GET", "/Chat"), ("GET", "//"), ("GET", ""), ("GET", "/api/me/x"), ("POST", "/api/send/")] {
            assert!(!ok(m, p), "{m} {p}");
        }
    }
}
