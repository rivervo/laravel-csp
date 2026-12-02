//! The policy that becomes a header: PHP's `Policy`.

use std::sync::Arc;

use crate::config;
use crate::directive::{Directive, IntoDirectives};
use crate::keyword::Keyword;
use crate::preset::Preset;
use crate::value::{IntoValues, Source, Values};

/// A Content Security Policy: directives with their values, plus where violations are reported.
/// [Presets](Preset) fill it with [`add`](Self::add) and [`add_nonce`](Self::add_nonce), and
/// [`contents`](Self::contents) is the header's value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    directives: Vec<(Directive, Vec<String>)>,
    report_uri: Option<String>,
    report_to: Option<String>,
}

impl Policy {
    /// An empty policy that reports violations to `report_uri` (the `report-uri` directive) and
    /// to the `report_to` endpoint (the `report-to` directive). Empty strings report nowhere.
    #[must_use]
    pub fn new(report_uri: Option<&str>, report_to: Option<&str>) -> Self {
        Self {
            directives: Vec::new(),
            report_uri: report_uri.map(str::to_owned),
            report_to: report_to.map(str::to_owned),
        }
    }

    /// A policy from presets, then extra directives: PHP's `Policy::create`.
    ///
    /// # Panics
    ///
    /// Panics when a preset or directive passes [`Keyword::None`] with other values, like PHP's
    /// `InvalidValueSet`.
    #[must_use]
    pub fn create(
        presets: &[Arc<dyn Preset>],
        directives: &[(Directive, Values)],
        report_uri: Option<&str>,
        report_to: Option<&str>,
    ) -> Self {
        let mut policy = Self::new(report_uri, report_to);

        for preset in presets {
            preset.configure(&mut policy);
        }

        for (directive, values) in directives {
            policy.add(*directive, values.clone());
        }

        policy
    }

    /// Adds values to one directive or several. Values are [`Keyword`]s (quoted in the header),
    /// text (split on spaces, `sha256-`/`sha384-`/`sha512-` hashes quoted), [`Value::NoValue`]
    /// for a directive without values, or a list of these:
    ///
    /// ```
    /// use laravel_csp::{Directive, Keyword, Policy, Scheme, Value};
    ///
    /// let mut policy = Policy::default();
    /// policy
    ///     .add(Directive::Script, Keyword::Self_)
    ///     .add(Directive::Img, [Scheme::DATA, Scheme::HTTPS])
    ///     .add([Directive::Frame, Directive::FormAction], (Keyword::Self_, "https://example.com"))
    ///     .add(Directive::UpgradeInsecureRequests, Value::NoValue);
    ///
    /// assert_eq!(
    ///     policy.contents(),
    ///     "script-src 'self';img-src data: https:;frame-src 'self' https://example.com;\
    ///      form-action 'self' https://example.com;upgrade-insecure-requests",
    /// );
    /// ```
    ///
    /// [`Keyword::None`] replaces the directive's other values, and other values replace a
    /// `'none'`. A value already on the directive isn't added twice.
    ///
    /// [`Value::NoValue`]: crate::Value::NoValue
    ///
    /// # Panics
    ///
    /// Panics when [`Keyword::None`] is passed with other values, like PHP's `InvalidValueSet`.
    #[track_caller]
    pub fn add(&mut self, directives: impl IntoDirectives, values: impl IntoValues) -> &mut Self {
        let values = values.into_values();

        if let Values::List(list) = &values {
            assert!(
                !(list.contains(&Some(Source::Keyword(Keyword::None))) && list.len() > 1),
                "The keyword none can only be used on its own"
            );
        }

        for directive in directives.into_directives() {
            let list = match &values {
                Values::NoValue => {
                    self.entry(directive).push(String::new());
                    continue;
                }
                Values::List(list) => list,
            };

            // PHP filters out falsy values ("", "0") before and after splitting text on spaces.
            let sources: Vec<Source> = list
                .iter()
                .flatten()
                .flat_map(|source| match source {
                    Source::Keyword(_) => vec![source.clone()],
                    Source::Text(text) => text.split(' ').map(|part| Source::Text(part.to_owned())).collect(),
                })
                .filter(|source| !matches!(source, Source::Text(text) if text.is_empty() || text == "0"))
                .collect();

            let none = sanitize(directive, &Source::Keyword(Keyword::None));

            if sources.contains(&Source::Keyword(Keyword::None)) {
                *self.entry(directive) = vec![none];
                continue;
            }

            let entry = self.entry(directive);
            entry.retain(|value| *value != none);

            for source in &sources {
                let value = sanitize(directive, source);
                if !entry.contains(&value) {
                    entry.push(value);
                }
            }
        }

        self
    }

    /// Adds the request's nonce to a directive as `'nonce-...'`, unless nonces are turned off
    /// with `CSP_NONCE_ENABLED`: PHP's `addNonce`. The nonce is [`csp_nonce`](crate::csp_nonce),
    /// the one templates read with `csp_nonce()`.
    pub fn add_nonce(&mut self, directive: Directive) -> &mut Self {
        if !config::current().nonce_enabled {
            return self;
        }

        let nonce = crate::nonce::csp_nonce();
        if nonce.is_empty() {
            return self;
        }

        self.add(directive, format!("'nonce-{nonce}'"))
    }

    /// Sets where violations are reported: the `report-uri` directive.
    pub fn set_report_uri(&mut self, report_uri: impl Into<String>) -> &mut Self {
        self.report_uri = Some(report_uri.into());
        self
    }

    /// Sets the reporting endpoint violations are sent to: the `report-to` directive.
    pub fn set_report_to(&mut self, report_to: impl Into<String>) -> &mut Self {
        self.report_to = Some(report_to.into());
        self
    }

    /// Whether the policy has no directives. A report URI or endpoint alone doesn't count.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.directives.is_empty()
    }

    /// The header's value: directives separated by `;`, PHP's `getContents`.
    #[must_use]
    pub fn contents(&self) -> String {
        let mut directives = self.directives.clone();

        let mut set = |directive: Directive, value: &Option<String>| {
            let Some(value) = value.as_deref().filter(|value| !value.is_empty()) else {
                return;
            };
            match directives.iter_mut().find(|(existing, _)| *existing == directive) {
                Some((_, values)) => *values = vec![value.to_owned()],
                None => directives.push((directive, vec![value.to_owned()])),
            }
        };
        set(Directive::Report, &self.report_uri);
        set(Directive::ReportTo, &self.report_to);

        directives
            .iter()
            .map(|(directive, values)| {
                let values = values.join(" ");
                let values = values.trim();
                if values.is_empty() {
                    directive.to_string()
                } else {
                    format!("{directive} {values}")
                }
            })
            .collect::<Vec<_>>()
            .join(";")
    }

    fn entry(&mut self, directive: Directive) -> &mut Vec<String> {
        let index = match self.directives.iter().position(|(existing, _)| *existing == directive) {
            Some(index) => index,
            None => {
                self.directives.push((directive, Vec::new()));
                self.directives.len() - 1
            }
        };
        &mut self.directives[index].1
    }
}

fn sanitize(directive: Directive, source: &Source) -> String {
    match source {
        Source::Keyword(keyword) => format!("'{keyword}'"),
        Source::Text(text) if directive == Directive::TrustedTypes => text.clone(),
        Source::Text(text)
            if ["sha256-", "sha384-", "sha512-"]
                .iter()
                .any(|hash| text.starts_with(hash)) =>
        {
            format!("'{text}'")
        }
        Source::Text(text) => text.clone(),
    }
}
