//! The package's settings: `config/csp.php`.

use std::fmt;
use std::sync::Arc;

use laravel::config::Section;

use crate::directive::Directive;
use crate::nonce::{NonceGenerator, RandomString};
use crate::preset::{Basic, Preset};
use crate::value::{IntoValues, Values};

/// The class that generates nonces, the `nonce_generator` setting. The default is
/// [`RandomString`].
#[derive(Clone)]
pub struct Generator(pub(crate) Arc<dyn NonceGenerator>);

impl Default for Generator {
    fn default() -> Self {
        Self(Arc::new(RandomString))
    }
}

impl fmt::Debug for Generator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Generator")
    }
}

/// The package's settings: `config/csp.php`, with the same environment variables and defaults.
#[derive(Clone, Section)]
pub struct CspConfig {
    /// The presets of the enforced policy: `presets`. The default is [`Basic`].
    #[section(default = vec![Arc::new(Basic) as Arc<dyn Preset>])]
    pub presets: Vec<Arc<dyn Preset>>,

    /// Extra directives of the enforced policy: `directives`.
    pub directives: Vec<(Directive, Values)>,

    /// The presets of the report-only policy: `report_only_presets`.
    pub report_only_presets: Vec<Arc<dyn Preset>>,

    /// Extra directives of the report-only policy: `report_only_directives`.
    pub report_only_directives: Vec<(Directive, Values)>,

    /// Where violations are reported, the `report-uri` directive: `report_uri`, `CSP_REPORT_URI`.
    #[env("CSP_REPORT_URI", default = "")]
    pub report_uri: String,

    /// A separate `report-uri` for the report-only policy, falling back to `report_uri` when
    /// empty: `report_only_uri`, `CSP_REPORT_ONLY_URI`.
    #[env("CSP_REPORT_ONLY_URI", default = "")]
    pub report_only_uri: String,

    /// The reporting endpoint's name, the `report-to` directive: `report_to`, `CSP_REPORT_TO`.
    #[env("CSP_REPORT_TO", default = "")]
    pub report_to: String,

    /// A separate `report-to` for the report-only policy, falling back to `report_to` when
    /// empty: `report_only_to`, `CSP_REPORT_ONLY_TO`.
    #[env("CSP_REPORT_ONLY_TO", default = "")]
    pub report_only_to: String,

    /// Endpoints for the `Reporting-Endpoints` header, as `(name, url)` in order:
    /// `reporting_endpoints`.
    pub reporting_endpoints: Vec<(String, String)>,

    /// Headers are only added when this is on: `enabled`, `CSP_ENABLED`.
    #[env("CSP_ENABLED", default = true)]
    pub enabled: bool,

    /// Adds headers in debug mode while Vite's dev server runs too: `enabled_while_hot_reloading`,
    /// `CSP_ENABLED_WHILE_HOT_RELOADING`.
    #[env("CSP_ENABLED_WHILE_HOT_RELOADING", default = false)]
    pub enabled_while_hot_reloading: bool,

    /// Generates the nonces: `nonce_generator`.
    pub nonce_generator: Generator,

    /// Generates a nonce per request and adds it to the policy: `nonce_enabled`,
    /// `CSP_NONCE_ENABLED`.
    #[env("CSP_NONCE_ENABLED", default = true)]
    pub nonce_enabled: bool,
}

impl CspConfig {
    /// Adds a preset to the enforced policy.
    pub fn preset(&mut self, preset: impl Preset) -> &mut Self {
        self.presets.push(Arc::new(preset));
        self
    }

    /// Adds a preset to the report-only policy.
    pub fn report_only_preset(&mut self, preset: impl Preset) -> &mut Self {
        self.report_only_presets.push(Arc::new(preset));
        self
    }

    /// Adds a directive to the enforced policy, such as
    /// `.directive(Directive::Script, [Keyword::UnsafeEval, Keyword::UnsafeInline])`.
    pub fn directive(&mut self, directive: Directive, values: impl IntoValues) -> &mut Self {
        self.directives.push((directive, values.into_values()));
        self
    }

    /// Adds a directive to the report-only policy.
    pub fn report_only_directive(&mut self, directive: Directive, values: impl IntoValues) -> &mut Self {
        self.report_only_directives.push((directive, values.into_values()));
        self
    }

    /// Adds an endpoint to the `Reporting-Endpoints` header.
    pub fn reporting_endpoint(&mut self, name: impl Into<String>, url: impl Into<String>) -> &mut Self {
        self.reporting_endpoints.push((name.into(), url.into()));
        self
    }

    /// Sets the class that generates nonces.
    pub fn nonce_generator(&mut self, generator: impl NonceGenerator) -> &mut Self {
        self.nonce_generator = Generator(Arc::new(generator));
        self
    }
}

impl fmt::Debug for CspConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CspConfig")
            .field("presets", &self.presets.len())
            .field("directives", &self.directives)
            .field("report_only_presets", &self.report_only_presets.len())
            .field("report_only_directives", &self.report_only_directives)
            .field("report_uri", &self.report_uri)
            .field("report_only_uri", &self.report_only_uri)
            .field("report_to", &self.report_to)
            .field("report_only_to", &self.report_only_to)
            .field("reporting_endpoints", &self.reporting_endpoints)
            .field("enabled", &self.enabled)
            .field("enabled_while_hot_reloading", &self.enabled_while_hot_reloading)
            .field("nonce_enabled", &self.nonce_enabled)
            .finish_non_exhaustive()
    }
}

/// The application's settings, or the defaults outside an application.
pub(crate) fn current() -> CspConfig {
    if laravel::context::Context::current().is_none() {
        return CspConfig::default();
    }

    laravel::config().get::<CspConfig>().cloned().unwrap_or_default()
}
