//! Presets: PHP's `Preset` interface and the `Basic` preset.

use crate::directive::Directive;
use crate::keyword::Keyword;
use crate::policy::Policy;

/// A set of directives to add to a policy: PHP's `Preset` interface.
///
/// ```
/// use laravel_csp::{Directive, Keyword, Policy, Preset};
///
/// struct MyPreset;
///
/// impl Preset for MyPreset {
///     fn configure(&self, policy: &mut Policy) {
///         policy.add(Directive::Script, (Keyword::Self_, "https://cdn.example.com"));
///     }
/// }
/// ```
pub trait Preset: Send + Sync + 'static {
    /// Adds the preset's directives to the policy.
    fn configure(&self, policy: &mut Policy);
}

/// The default preset: everything from the application's own origin, no plugins, and the
/// request's nonce for scripts and styles. PHP's `Spatie\Csp\Presets\Basic`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Basic;

impl Preset for Basic {
    fn configure(&self, policy: &mut Policy) {
        policy
            .add(Directive::Base, Keyword::Self_)
            .add(Directive::Connect, Keyword::Self_)
            .add(Directive::Default, Keyword::Self_)
            .add(Directive::Font, Keyword::Self_)
            .add(Directive::FormAction, Keyword::Self_)
            .add(Directive::Frame, Keyword::Self_)
            .add(Directive::Img, Keyword::Self_)
            .add(Directive::Media, Keyword::Self_)
            .add(Directive::Object, Keyword::None)
            .add(Directive::Script, Keyword::Self_)
            .add(Directive::Style, Keyword::Self_)
            .add_nonce(Directive::Script)
            .add_nonce(Directive::Style);
    }
}
