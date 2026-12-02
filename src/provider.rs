//! The service provider: `CspServiceProvider`.

use laravel::config::{Config, Env};
use laravel::foundation::ServiceProvider;

/// Registers the [`CspConfig`](crate::CspConfig) section, read from the `CSP_*` environment
/// variables:
///
/// ```ignore
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(laravel_csp::CspServiceProvider);
///     })
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct CspServiceProvider;

impl ServiceProvider for CspServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }
}
