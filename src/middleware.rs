//! The `AddCspHeaders` middleware.

use std::fmt;
use std::sync::Arc;

use laravel::http::{Middleware, Next, Request, Response};

use crate::config::{self, CspConfig};
use crate::policy::Policy;
use crate::preset::Preset;

const HEADER: &str = "content-security-policy";
const REPORT_ONLY_HEADER: &str = "content-security-policy-report-only";

/// Adds the `Content-Security-Policy` and `Content-Security-Policy-Report-Only` headers: PHP's
/// `AddCspHeaders`. Register it globally, or on routes:
///
/// ```ignore
/// use laravel_csp::AddCspHeaders;
///
/// .with_middleware(|middleware, _| {
///     middleware.append(AddCspHeaders::new());
/// })
///
/// route.get("/pulse", pulse::show).middleware(AddCspHeaders::using(MyPreset));
/// ```
///
/// [`using`](Self::using) sends only that preset's policy, PHP's `AddCspHeaders::class.':'.Preset::class`.
/// A response that already has a CSP header keeps it, so a route's policy wins over the global
/// one.
#[derive(Clone, Default)]
pub struct AddCspHeaders {
    preset: Option<Arc<dyn Preset>>,
}

impl AddCspHeaders {
    /// The middleware with the configured presets and directives.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The middleware with only `preset`, for a route.
    #[must_use]
    pub fn using(preset: impl Preset) -> Self {
        Self {
            preset: Some(Arc::new(preset)),
        }
    }
}

impl fmt::Debug for AddCspHeaders {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AddCspHeaders")
            .field("custom_preset", &self.preset.is_some())
            .finish()
    }
}

impl Middleware for AddCspHeaders {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config::current();

        // PHP binds a nonce for every request; templates render inside `next`, so set it now.
        if config.nonce_enabled {
            let _ = crate::nonce::csp_nonce();
        }

        let response = next.run(request).await;

        if !config.enabled {
            return Ok(response);
        }

        let debug = laravel::config().app.debug;

        // Skip while Laravel renders an exception.
        if debug && response.status().is_server_error() {
            return Ok(response);
        }

        // Skip while Vite is hot reloading.
        if debug && !config.enabled_while_hot_reloading && laravel::config().app.public_path("hot").is_file() {
            return Ok(response);
        }

        // A CSP middleware registered later in the stack wins.
        if response.headers().contains_key(HEADER) || response.headers().contains_key(REPORT_ONLY_HEADER) {
            return Ok(response);
        }

        if let Some(preset) = &self.preset {
            let policy = Policy::create(std::slice::from_ref(preset), &[], None, None);
            return Ok(response.with_header(HEADER, policy.contents()));
        }

        Ok(add_configured_headers(response, &config))
    }
}

fn add_configured_headers(mut response: Response, config: &CspConfig) -> Response {
    let or = |value: &str, fallback: &str| {
        if value.is_empty() {
            fallback.to_owned()
        } else {
            value.to_owned()
        }
    };

    let policy = Policy::create(
        &config.presets,
        &config.directives,
        Some(&config.report_uri),
        Some(&config.report_to),
    );
    if !policy.is_empty() {
        response = response.with_header(HEADER, policy.contents());
    }

    let report_only = Policy::create(
        &config.report_only_presets,
        &config.report_only_directives,
        Some(&or(&config.report_only_uri, &config.report_uri)),
        Some(&or(&config.report_only_to, &config.report_to)),
    );
    if !report_only.is_empty() {
        response = response.with_header(REPORT_ONLY_HEADER, report_only.contents());
    }

    let endpoints = config
        .reporting_endpoints
        .iter()
        .map(|(name, url)| format!("{name}=\"{url}\""))
        .collect::<Vec<_>>()
        .join(", ");
    if !endpoints.is_empty() {
        response = response.with_header("reporting-endpoints", endpoints);
    }

    response
}
