//! The policy's directives: PHP's `Directive` enum.

use std::fmt;

/// A Content Security Policy directive, such as `script-src`: PHP's `Directive` enum, with the
/// same cases in Rust naming (`Directive::SCRIPT` is `Directive::Script`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Directive {
    /// `base-uri`
    Base,
    /// `block-all-mixed-content`
    BlockAllMixedContent,
    /// `child-src`
    Child,
    /// `connect-src`
    Connect,
    /// `default-src`
    Default,
    /// `font-src`
    Font,
    /// `form-action`
    FormAction,
    /// `frame-src`
    Frame,
    /// `frame-ancestors`
    FrameAncestors,
    /// `img-src`
    Img,
    /// `manifest-src`
    Manifest,
    /// `media-src`
    Media,
    /// `object-src`
    Object,
    /// `plugin-types`
    Plugin,
    /// `prefetch-src`
    Prefetch,
    /// `report-uri`
    Report,
    /// `report-to`
    ReportTo,
    /// `require-trusted-types-for`
    RequireTrustedTypesFor,
    /// `sandbox`
    Sandbox,
    /// `script-src`
    Script,
    /// `script-src-attr`
    ScriptAttr,
    /// `script-src-elem`
    ScriptElem,
    /// `style-src`
    Style,
    /// `style-src-attr`
    StyleAttr,
    /// `style-src-elem`
    StyleElem,
    /// `trusted-types`
    TrustedTypes,
    /// `upgrade-insecure-requests`
    UpgradeInsecureRequests,
    /// `webrtc-src`
    WebRtc,
    /// `worker-src`
    Worker,
}

impl Directive {
    /// The directive's name in the header, such as `script-src`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base-uri",
            Self::BlockAllMixedContent => "block-all-mixed-content",
            Self::Child => "child-src",
            Self::Connect => "connect-src",
            Self::Default => "default-src",
            Self::Font => "font-src",
            Self::FormAction => "form-action",
            Self::Frame => "frame-src",
            Self::FrameAncestors => "frame-ancestors",
            Self::Img => "img-src",
            Self::Manifest => "manifest-src",
            Self::Media => "media-src",
            Self::Object => "object-src",
            Self::Plugin => "plugin-types",
            Self::Prefetch => "prefetch-src",
            Self::Report => "report-uri",
            Self::ReportTo => "report-to",
            Self::RequireTrustedTypesFor => "require-trusted-types-for",
            Self::Sandbox => "sandbox",
            Self::Script => "script-src",
            Self::ScriptAttr => "script-src-attr",
            Self::ScriptElem => "script-src-elem",
            Self::Style => "style-src",
            Self::StyleAttr => "style-src-attr",
            Self::StyleElem => "style-src-elem",
            Self::TrustedTypes => "trusted-types",
            Self::UpgradeInsecureRequests => "upgrade-insecure-requests",
            Self::WebRtc => "webrtc-src",
            Self::Worker => "worker-src",
        }
    }
}

impl fmt::Display for Directive {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One directive or several, the first argument of [`Policy::add`](crate::Policy::add): PHP's
/// `Directive|array`.
pub trait IntoDirectives {
    /// The directives, in order.
    fn into_directives(self) -> Vec<Directive>;
}

impl IntoDirectives for Directive {
    fn into_directives(self) -> Vec<Directive> {
        vec![self]
    }
}

impl IntoDirectives for Vec<Directive> {
    fn into_directives(self) -> Vec<Directive> {
        self
    }
}

impl IntoDirectives for &[Directive] {
    fn into_directives(self) -> Vec<Directive> {
        self.to_vec()
    }
}

impl<const N: usize> IntoDirectives for [Directive; N] {
    fn into_directives(self) -> Vec<Directive> {
        self.to_vec()
    }
}
