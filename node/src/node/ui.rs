//! The owner's web page for approvals, served on the private listener.
//!
//! Static files compiled into the binary. The page talks to the admin API with a bearer
//! token, so it needs no cookies (no CSRF surface) and renders all data as text.

use axum::Router;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName};
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;

const INDEX: &str = include_str!("../../ui/index.html");
const APP_JS: &str = include_str!("../../ui/app.js");
const APP_CSS: &str = include_str!("../../ui/app.css");
const MANIFEST: &str = include_str!("../../ui/manifest.webmanifest");
const ICON_SVG: &str = include_str!("../../ui/icon.svg");
const FAVICON_SVG: &str = include_str!("../../ui/favicon.svg");
const FAVICON_ICO: &[u8] = include_bytes!("../../ui/favicon.ico");
const ICON_192: &[u8] = include_bytes!("../../ui/icon-192.png");
const ICON_512: &[u8] = include_bytes!("../../ui/icon-512.png");
const ICON_MASKABLE: &[u8] = include_bytes!("../../ui/icon-maskable-512.png");
const APPLE_TOUCH: &[u8] = include_bytes!("../../ui/apple-touch-icon.png");

/// Only our own files, nothing inline, no framing, no referrer.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   img-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn asset(content_type: &'static str, body: &'static str) -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, "no-cache"),
            (HeaderName::from_static("content-security-policy"), CSP),
            (HeaderName::from_static("x-content-type-options"), "nosniff"),
            (HeaderName::from_static("referrer-policy"), "no-referrer"),
        ],
        body,
    )
}

/// A binary image: cached for a day (the file name changes if the picture ever does), with the same security headers as the page.
fn image(content_type: &'static str, body: &'static [u8]) -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, "public, max-age=86400"),
            (HeaderName::from_static("content-security-policy"), CSP),
            (HeaderName::from_static("x-content-type-options"), "nosniff"),
            (HeaderName::from_static("referrer-policy"), "no-referrer"),
        ],
        body,
    )
}

pub fn router() -> Router {
    Router::new()
        // The bare address opens the page. Temporary, so browsers don't remember it for ever.
        .route("/", get(|| async { Redirect::temporary("/ui") }))
        .route("/ui/", get(|| async { Redirect::temporary("/ui") }))
        .route("/ui", get(|| async { asset("text/html; charset=utf-8", INDEX) }))
        .route(
            "/ui/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }),
        )
        .route(
            "/ui/app.css",
            get(|| async { asset("text/css; charset=utf-8", APP_CSS) }),
        )
        .route(
            "/ui/manifest.webmanifest",
            get(|| async { asset("application/manifest+json", MANIFEST) }),
        )
        .route("/ui/icon.svg", get(|| async { asset("image/svg+xml", ICON_SVG) }))
        .route("/ui/favicon.svg", get(|| async { asset("image/svg+xml", FAVICON_SVG) }))
        .route("/ui/favicon.ico", get(|| async { image("image/x-icon", FAVICON_ICO) }))
        // Browsers ask for /favicon.ico at the root whatever the page says.
        .route("/favicon.ico", get(|| async { image("image/x-icon", FAVICON_ICO) }))
        .route("/ui/icon-192.png", get(|| async { image("image/png", ICON_192) }))
        .route("/ui/icon-512.png", get(|| async { image("image/png", ICON_512) }))
        .route(
            "/ui/icon-maskable-512.png",
            get(|| async { image("image/png", ICON_MASKABLE) }),
        )
        .route(
            "/ui/apple-touch-icon.png",
            get(|| async { image("image/png", APPLE_TOUCH) }),
        )
}
