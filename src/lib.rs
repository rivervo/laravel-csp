//! Content Security Policy headers with per-request nonces: a port of
//! [spatie/laravel-csp](https://github.com/spatie/laravel-csp). See the
//! [README](https://github.com/rivervo/laravel-csp) for the guide.

mod config;
mod directive;
mod keyword;
mod middleware;
mod nonce;
mod policy;
mod preset;
mod provider;
mod value;

/// The presets: [`Basic`](presets::Basic) is the default.
pub mod presets {
    pub use crate::preset::Basic;
}

pub use crate::config::{CspConfig, Generator};
pub use crate::directive::{Directive, IntoDirectives};
pub use crate::keyword::{Keyword, Scheme};
pub use crate::middleware::AddCspHeaders;
pub use crate::nonce::{NonceGenerator, RandomString, csp_nonce};
pub use crate::policy::Policy;
pub use crate::preset::Preset;
pub use crate::provider::CspServiceProvider;
pub use crate::value::{IntoSource, IntoValues, Source, Value, Values};
