//! Keywords and schemes: PHP's `Keyword` enum and `Scheme` constants.

use std::fmt;

/// A CSP keyword, quoted in the header (`Keyword::Self_` is `'self'`): PHP's `Keyword`
/// enum, in Rust naming. `self` is a Rust keyword, so `Keyword::SELF` is `Keyword::Self_`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Keyword {
    /// `'allow-duplicates'`
    AllowDuplicates,
    /// `'none'`: it replaces every other value of the directive.
    None,
    /// `'report-sample'`
    ReportSample,
    /// `'script'`
    Script,
    /// `'self'`
    #[allow(non_camel_case_types)]
    Self_,
    /// `'strict-dynamic'`
    StrictDynamic,
    /// `'unsafe-eval'`
    UnsafeEval,
    /// `'unsafe-hashes'`
    UnsafeHashes,
    /// `'unsafe-inline'`
    UnsafeInline,
    /// `'wasm-unsafe-eval'`
    UnsafeWebAssemblyExecution,
}

impl Keyword {
    /// The keyword without quotes, such as `self`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowDuplicates => "allow-duplicates",
            Self::None => "none",
            Self::ReportSample => "report-sample",
            Self::Script => "script",
            Self::Self_ => "self",
            Self::StrictDynamic => "strict-dynamic",
            Self::UnsafeEval => "unsafe-eval",
            Self::UnsafeHashes => "unsafe-hashes",
            Self::UnsafeInline => "unsafe-inline",
            Self::UnsafeWebAssemblyExecution => "wasm-unsafe-eval",
        }
    }
}

impl fmt::Display for Keyword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// URL schemes for source lists: PHP's `Scheme` constants.
#[derive(Debug, Clone, Copy)]
pub struct Scheme;

impl Scheme {
    /// `blob:`
    pub const BLOB: &'static str = "blob:";
    /// `data:`
    pub const DATA: &'static str = "data:";
    /// `http:`
    pub const HTTP: &'static str = "http:";
    /// `https:`
    pub const HTTPS: &'static str = "https:";
    /// `ws:`
    pub const WS: &'static str = "ws:";
    /// `wss:`
    pub const WSS: &'static str = "wss:";
}
