//! Nonces: PHP's `NonceGenerator`, `RandomString` and `app('csp-nonce')`.

use crate::config;

/// Generates the nonce for a request: PHP's `NonceGenerator` interface. The nonce should be a
/// base64 value of at least 16 bytes of secure random data, safe in HTML attributes and headers.
pub trait NonceGenerator: Send + Sync + 'static {
    /// A new nonce.
    fn generate(&self) -> String;
}

/// The default generator: 32 random letters and digits, PHP's `RandomString`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RandomString;

impl NonceGenerator for RandomString {
    fn generate(&self) -> String {
        laravel::str::random(32)
    }
}

/// The current request's nonce, generating it the first time: PHP's `app('csp-nonce')`. The
/// same nonce is in the policy's `'nonce-...'` values and in templates' `csp_nonce()`, so
/// `<script nonce="{{ csp_nonce() }}">` runs.
///
/// # Panics
///
/// Panics outside of the application.
#[track_caller]
#[must_use]
pub fn csp_nonce() -> String {
    if let Some(nonce) = laravel::view::csp_nonce() {
        return nonce;
    }

    let nonce = config::current().nonce_generator.0.generate();
    laravel::view::use_csp_nonce(nonce.clone());
    nonce
}
