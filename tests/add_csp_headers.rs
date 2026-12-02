//! A port of the PHP package's `AddCspHeadersTest`, `NonceTest`, `Blade/NonceTest` and the
//! `Basic` preset snapshot, where they map. Tests of other presets and of exceptions that Rust's
//! types rule out (an invalid preset class or directive) aren't ported.

use std::path::PathBuf;

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use laravel_csp::presets::Basic;
use laravel_csp::{AddCspHeaders, CspConfig, CspServiceProvider, Directive, Keyword, Policy, Preset, Scheme, Value};

const CSP: &str = "content-security-policy";
const REPORT_ONLY: &str = "content-security-policy-report-only";

async fn ok() -> &'static str {
    "ok"
}

async fn server_error() -> laravel::Result<&'static str> {
    laravel::abort!(500);
}

async fn page() -> laravel::view::View {
    laravel::view::view("fixtures::view", ())
}

struct CustomPolicy;

impl Preset for CustomPolicy {
    fn configure(&self, policy: &mut Policy) {
        policy.add(Directive::Base, "custom-policy");
    }
}

fn builder(base: impl Into<PathBuf>, config: impl Fn(&mut CspConfig) + Send + Sync + 'static) -> ApplicationBuilder {
    Application::configure()
        .for_testing(base.into())
        .with_providers(|providers| {
            providers.add(CspServiceProvider);
        })
        .with_config(move |settings, _| config(settings.section_mut::<CspConfig>()))
        .with_services(|app| {
            app.views().namespace("fixtures", laravel::embed!("tests/fixtures"));
        })
        .with_middleware(|middleware, _| {
            middleware.append(AddCspHeaders::new());
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/test-route", ok);
                route
                    .get("/other-route", ok)
                    .middleware(AddCspHeaders::using(CustomPolicy));
                route.get("/basic-route", ok).middleware(AddCspHeaders::using(Basic));
                route
                    .get("/error-route", server_error)
                    .middleware(AddCspHeaders::using(Basic));
                route.get("/view", page);
            });
        })
}

fn configure(config: impl Fn(&mut CspConfig) + Send + Sync + 'static) -> ApplicationBuilder {
    builder(env!("CARGO_MANIFEST_DIR"), config)
}

async fn header(app: &Application, url: &str, name: &str) -> Option<String> {
    let response = app.get(url).await;
    response.assert_successful();
    response.header(name).map(str::to_owned)
}

async fn csp(app: &Application) -> String {
    header(app, "/api/test-route", CSP).await.expect("a CSP header")
}

fn only(preset: impl Preset) -> impl Fn(&mut CspConfig) + Send + Sync + 'static {
    let preset = std::sync::Arc::new(preset);
    move |config| {
        config.nonce_enabled = false;
        config.presets = vec![preset.clone()];
    }
}

// The presets below are the PHP tests' anonymous `Preset` classes.

macro_rules! preset {
    ($name:ident, |$policy:ident| $body:expr) => {
        struct $name;
        impl Preset for $name {
            fn configure(&self, $policy: &mut Policy) {
                $body;
            }
        }
    };
}

fn defaults() -> Application {
    configure(|_| {}).create()
}

#[laravel::test(app = defaults)]
async fn will_set_csp_headers_with_default_configuration(app: Application) {
    assert!(csp(&app).await.contains("default-src 'self';"));
    assert_eq!(header(&app, "/api/test-route", REPORT_ONLY).await, None);
}

fn additional_directives() -> Application {
    configure(|config| {
        config.nonce_enabled = false;
        config.directive(Directive::Script, [Keyword::UnsafeEval]);
    })
    .create()
}

#[laravel::test(app = additional_directives)]
async fn will_add_additional_directives(app: Application) {
    assert!(csp(&app).await.contains("script-src 'self' 'unsafe-eval';"));
    assert_eq!(header(&app, "/api/test-route", REPORT_ONLY).await, None);
}

fn report_only() -> Application {
    configure(|config| {
        config.presets.clear();
        config.report_only_preset(Basic);
    })
    .create()
}

#[laravel::test(app = report_only)]
async fn can_set_report_only_csp_headers(app: Application) {
    let header_value = header(&app, "/api/test-route", REPORT_ONLY).await.expect("a header");
    assert!(header_value.contains("default-src 'self';"));
    assert_eq!(header(&app, "/api/test-route", CSP).await, None);
}

fn report_only_directives() -> Application {
    configure(|config| {
        config.report_only_directive(Directive::Script, [Keyword::UnsafeEval]);
    })
    .create()
}

#[laravel::test(app = report_only_directives)]
async fn will_add_additional_report_only_directives(app: Application) {
    let header_value = header(&app, "/api/test-route", REPORT_ONLY).await.expect("a header");
    assert!(header_value.contains("script-src 'unsafe-eval'"));
}

#[test]
fn can_configure_trusted_types() {
    let cases: Vec<(laravel_csp::Values, &str)> = vec![
        (
            laravel_csp::IntoValues::into_values(["default", "my-policy"]),
            "trusted-types default my-policy",
        ),
        (
            laravel_csp::IntoValues::into_values(("default", Keyword::AllowDuplicates)),
            "trusted-types default 'allow-duplicates'",
        ),
        (
            laravel_csp::IntoValues::into_values(["sha256-policy", "sha384-policy", "sha512-policy"]),
            "trusted-types sha256-policy sha384-policy sha512-policy",
        ),
        (
            laravel_csp::IntoValues::into_values(["self", "none"]),
            "trusted-types self none",
        ),
        (laravel_csp::IntoValues::into_values("*"), "trusted-types *"),
        (
            laravel_csp::IntoValues::into_values(Keyword::None),
            "trusted-types 'none'",
        ),
        (laravel_csp::IntoValues::into_values(Value::NoValue), "trusted-types"),
    ];

    for (values, expected) in cases {
        let policy = Policy::create(&[], &[(Directive::TrustedTypes, values)], None, None);
        assert_eq!(policy.contents(), expected);
    }
}

fn trusted_types_in_both() -> Application {
    configure(|config| {
        config.presets.clear();
        config.directive(Directive::TrustedTypes, ["default", "my-policy"]);
        config.report_only_directive(Directive::TrustedTypes, ["default", "my-policy"]);
    })
    .create()
}

#[laravel::test(app = trusted_types_in_both)]
async fn can_configure_trusted_types_in_enforcing_and_report_only_policies(app: Application) {
    let expected = Some("trusted-types default my-policy".to_owned());
    assert_eq!(header(&app, "/api/test-route", CSP).await, expected);
    assert_eq!(header(&app, "/api/test-route", REPORT_ONLY).await, expected);
}

fn trusted_types_together() -> Application {
    configure(|config| {
        config.presets.clear();
        config.directive(Directive::TrustedTypes, "my-policy");
        config.directive(Directive::RequireTrustedTypesFor, Keyword::Script);
    })
    .create()
}

#[laravel::test(app = trusted_types_together)]
async fn can_restrict_trusted_type_policy_names_and_require_trusted_types_together(app: Application) {
    assert_eq!(
        csp(&app).await,
        "trusted-types my-policy;require-trusted-types-for 'script'"
    );
}

fn disabled() -> Application {
    configure(|config| config.enabled = false).create()
}

#[laravel::test(app = disabled)]
async fn wont_set_any_headers_if_not_enabled_in_the_config(app: Application) {
    assert_eq!(header(&app, "/api/test-route", CSP).await, None);
}

fn report_uri() -> Application {
    configure(|config| config.report_uri = "https://report-uri.com".into()).create()
}

#[laravel::test(app = report_uri)]
async fn a_report_uri_can_be_set_in_the_config(app: Application) {
    assert!(csp(&app).await.contains("report-uri https://report-uri.com"));
}

#[test]
#[should_panic(expected = "The keyword none can only be used on its own")]
fn will_panic_when_passing_none_with_other_values() {
    Policy::default().add(Directive::Connect, (Keyword::None, "connect"));
}

preset!(MultipleValues, |policy| policy
    .add(Directive::Frame, "src-1")
    .add(Directive::Frame, "src-2")
    .add(Directive::FormAction, "action-1")
    .add(Directive::FormAction, "action-2"));

fn multiple_values() -> Application {
    configure(only(MultipleValues)).create()
}

#[laravel::test(app = multiple_values)]
async fn can_use_multiple_values_for_the_same_directive(app: Application) {
    assert_eq!(csp(&app).await, "frame-src src-1 src-2;form-action action-1 action-2");
}

preset!(First, |policy| policy
    .add(Directive::Frame, "src-1")
    .add(Directive::FormAction, "action-1"));
preset!(Second, |policy| policy
    .add(Directive::Frame, "src-2")
    .add(Directive::FormAction, "action-2"));

fn multiple_presets() -> Application {
    configure(|config| {
        config.presets.clear();
        config.preset(First).preset(Second);
    })
    .create()
}

#[laravel::test(app = multiple_presets)]
async fn can_use_multiple_presets(app: Application) {
    assert_eq!(csp(&app).await, "frame-src src-1 src-2;form-action action-1 action-2");
}

preset!(NoneOverrides, |policy| policy
    .add(Directive::Connect, "connect-1")
    .add(Directive::Frame, "src-1")
    .add(Directive::Connect, Keyword::None));

fn none_overrides() -> Application {
    configure(only(NoneOverrides)).create()
}

#[laravel::test(app = none_overrides)]
async fn none_overrides_other_values_for_the_same_directive(app: Application) {
    assert_eq!(csp(&app).await, "connect-src 'none';frame-src src-1");
}

preset!(ValuesOverrideNone, |policy| policy
    .add(Directive::Connect, Keyword::None)
    .add(Directive::Frame, "src-1")
    .add(Directive::Connect, Keyword::Self_));

fn values_override_none() -> Application {
    configure(only(ValuesOverrideNone)).create()
}

#[laravel::test(app = values_override_none)]
async fn values_override_none_value_for_the_same_directive(app: Application) {
    assert_eq!(csp(&app).await, "connect-src 'self';frame-src src-1");
}

preset!(InOneGo, |policy| policy.add(Directive::Frame, ["src-1", "src-2"]));

fn in_one_go() -> Application {
    configure(only(InOneGo)).create()
}

#[laravel::test(app = in_one_go)]
async fn can_add_multiple_values_for_the_same_directive_in_one_go(app: Application) {
    assert_eq!(csp(&app).await, "frame-src src-1 src-2");
}

preset!(Quoted, |policy| policy.add(Directive::Script, [Keyword::Self_]));

fn quoted() -> Application {
    configure(only(Quoted)).create()
}

#[laravel::test(app = quoted)]
async fn will_automatically_quote_special_directive_values(app: Application) {
    assert_eq!(csp(&app).await, "script-src 'self'");
}

preset!(Hashes, |policy| policy
    .add(Directive::Script, ["sha256-hash1", "sha384-hash2", "sha512-hash3"]));

fn hashes() -> Application {
    configure(only(Hashes)).create()
}

#[laravel::test(app = hashes)]
async fn will_automatically_quote_hashed_values(app: Application) {
    assert_eq!(
        csp(&app).await,
        "script-src 'sha256-hash1' 'sha384-hash2' 'sha512-hash3'"
    );
}

preset!(Twice, |policy| policy
    .add(Directive::Script, [Keyword::Self_, Keyword::Self_]));

fn twice() -> Application {
    configure(only(Twice)).create()
}

#[laravel::test(app = twice)]
async fn will_not_output_the_same_directive_values_twice(app: Application) {
    assert_eq!(csp(&app).await, "script-src 'self'");
}

#[laravel::test(app = defaults)]
async fn route_middleware_will_overwrite_global_middleware_for_that_route(app: Application) {
    assert_eq!(
        header(&app, "/api/other-route", CSP).await.as_deref(),
        Some("base-uri custom-policy")
    );
}

fn debug() -> Application {
    configure(|_| {}).with_envs([("APP_DEBUG", "true")]).create()
}

#[laravel::test(app = debug)]
async fn route_middleware_is_skipped_when_laravel_renders_exceptions(app: Application) {
    let response = app.get("/api/error-route").await;
    response.assert_server_error();
    response.assert_header_missing(CSP);
}

fn hot_base() -> PathBuf {
    let base = std::env::temp_dir().join(format!("laravel-csp-hot-{}", std::process::id()));
    std::fs::create_dir_all(base.join("public")).expect("a public directory");
    std::fs::write(base.join("public/hot"), "http://localhost:5173").expect("a hot file");
    base
}

fn hot() -> Application {
    builder(hot_base(), |config| config.enabled_while_hot_reloading = false)
        .with_envs([("APP_DEBUG", "true")])
        .create()
}

#[laravel::test(app = hot)]
async fn route_middleware_is_skipped_when_vite_is_hot_reloading(app: Application) {
    app.get("/api/basic-route").await.assert_ok().assert_header_missing(CSP);
}

fn hot_enabled() -> Application {
    builder(hot_base(), |config| config.enabled_while_hot_reloading = true)
        .with_envs([("APP_DEBUG", "true")])
        .create()
}

#[laravel::test(app = hot_enabled)]
async fn headers_are_added_while_hot_reloading_when_enabled(app: Application) {
    app.get("/api/basic-route").await.assert_ok().assert_header_present(CSP);
}

preset!(Schemes, |policy| policy
    .add(Directive::Img, [Scheme::DATA, Scheme::HTTPS, Scheme::WS, Scheme::WSS]));

fn schemes() -> Application {
    configure(only(Schemes)).create()
}

#[laravel::test(app = schemes)]
async fn will_handle_scheme_values(app: Application) {
    assert_eq!(csp(&app).await, "img-src data: https: ws: wss:");
}

preset!(Nulls, |policy| policy
    .add(Directive::Img, [Some(Scheme::DATA), None, Some(Scheme::HTTPS), None]));

fn nulls() -> Application {
    configure(only(Nulls)).create()
}

#[laravel::test(app = nulls)]
async fn removes_null_values(app: Application) {
    assert_eq!(csp(&app).await, "img-src data: https:");
}

preset!(Empty, |policy| policy
    .add(Directive::UpgradeInsecureRequests, Value::NoValue)
    .add(Directive::BlockAllMixedContent, Value::NoValue));

fn empty() -> Application {
    configure(only(Empty)).create()
}

#[laravel::test(app = empty)]
async fn can_use_an_empty_value_for_a_directive(app: Application) {
    assert_eq!(csp(&app).await, "upgrade-insecure-requests;block-all-mixed-content");
}

fn report_uri_report_only() -> Application {
    configure(|config| {
        config.report_only_preset(Basic);
        config.report_uri = "https://report-uri-report-only.com".into();
    })
    .create()
}

#[laravel::test(app = report_uri_report_only)]
async fn can_apply_report_uri_to_the_report_only_csp_policy_when_configured(app: Application) {
    let value = header(&app, "/api/test-route", REPORT_ONLY).await.expect("a header");
    assert!(value.contains("report-uri https://report-uri-report-only.com"));
}

fn report_to() -> Application {
    configure(|config| config.report_to = "csp-endpoint".into()).create()
}

#[laravel::test(app = report_to)]
async fn a_report_to_endpoint_name_can_be_set_in_the_config(app: Application) {
    assert!(csp(&app).await.contains("report-to csp-endpoint"));
}

fn both_reports() -> Application {
    configure(|config| {
        config.report_uri = "https://example.com/csp-reports".into();
        config.report_to = "csp-endpoint".into();
    })
    .create()
}

#[laravel::test(app = both_reports)]
async fn emits_both_report_uri_and_report_to_when_both_are_configured(app: Application) {
    let value = csp(&app).await;
    assert!(value.contains("report-uri https://example.com/csp-reports"));
    assert!(value.contains("report-to csp-endpoint"));
}

fn endpoints() -> Application {
    configure(|config| {
        config
            .reporting_endpoint("csp-endpoint", "https://example.com/csp-reports")
            .reporting_endpoint("fallback", "https://example.com/fallback");
    })
    .create()
}

#[laravel::test(app = endpoints)]
async fn adds_the_reporting_endpoints_header_when_reporting_endpoints_is_configured(app: Application) {
    assert_eq!(
        header(&app, "/api/test-route", "reporting-endpoints").await.as_deref(),
        Some(r#"csp-endpoint="https://example.com/csp-reports", fallback="https://example.com/fallback""#)
    );
}

#[laravel::test(app = defaults)]
async fn does_not_add_the_reporting_endpoints_header_when_reporting_endpoints_is_empty(app: Application) {
    assert_eq!(header(&app, "/api/test-route", "reporting-endpoints").await, None);
}

fn report_to_report_only() -> Application {
    configure(|config| {
        config.report_only_preset(Basic);
        config.report_to = "report-only-endpoint".into();
    })
    .create()
}

#[laravel::test(app = report_to_report_only)]
async fn can_apply_report_to_to_the_report_only_csp_policy_when_configured(app: Application) {
    let value = header(&app, "/api/test-route", REPORT_ONLY).await.expect("a header");
    assert!(value.contains("report-to report-only-endpoint"));
}

fn separate_report_only_uri() -> Application {
    configure(|config| {
        config.report_only_preset(Basic);
        config.report_uri = "https://example.com/enforce".into();
        config.report_only_uri = "https://example.com/reportOnly".into();
    })
    .create()
}

#[laravel::test(app = separate_report_only_uri)]
async fn can_set_a_separate_report_only_uri_for_the_report_only_policy(app: Application) {
    assert!(csp(&app).await.contains("report-uri https://example.com/enforce"));
    let value = header(&app, "/api/test-route", REPORT_ONLY).await.expect("a header");
    assert!(value.contains("report-uri https://example.com/reportOnly"));
}

fn shared_report_uri() -> Application {
    configure(|config| {
        config.report_only_preset(Basic);
        config.report_uri = "https://example.com/shared".into();
    })
    .create()
}

#[laravel::test(app = shared_report_uri)]
async fn falls_back_to_report_uri_when_report_only_uri_is_empty(app: Application) {
    let value = header(&app, "/api/test-route", REPORT_ONLY).await.expect("a header");
    assert!(value.contains("report-uri https://example.com/shared"));
}

fn separate_report_only_to() -> Application {
    configure(|config| {
        config.report_only_preset(Basic);
        config.report_to = "enforce-endpoint".into();
        config.report_only_to = "report-only-endpoint".into();
    })
    .create()
}

#[laravel::test(app = separate_report_only_to)]
async fn can_set_a_separate_report_only_to_for_the_report_only_policy(app: Application) {
    assert!(csp(&app).await.contains("report-to enforce-endpoint"));
    let value = header(&app, "/api/test-route", REPORT_ONLY).await.expect("a header");
    assert!(value.contains("report-to report-only-endpoint"));
}

fn shared_report_to() -> Application {
    configure(|config| {
        config.report_only_preset(Basic);
        config.report_to = "shared-endpoint".into();
    })
    .create()
}

#[laravel::test(app = shared_report_to)]
async fn falls_back_to_report_to_when_report_only_to_is_empty(app: Application) {
    let value = header(&app, "/api/test-route", REPORT_ONLY).await.expect("a header");
    assert!(value.contains("report-to shared-endpoint"));
}

// PresetTest: the `Basic` snapshot.

fn without_nonces() -> Application {
    configure(|config| config.nonce_enabled = false).create()
}

#[laravel::test(app = without_nonces)]
async fn the_basic_preset_stringifies(_app: Application) {
    let policy = Policy::create(&[std::sync::Arc::new(Basic)], &[], None, None);
    assert_eq!(
        policy.contents().replace(';', "\n"),
        "base-uri 'self'\nconnect-src 'self'\ndefault-src 'self'\nfont-src 'self'\nform-action 'self'\n\
         frame-src 'self'\nimg-src 'self'\nmedia-src 'self'\nobject-src 'none'\nscript-src 'self'\nstyle-src 'self'"
    );
}

// NonceTest and Blade/NonceTest.

#[laravel::test(app = defaults)]
async fn will_generate_the_same_result(_app: Application) {
    let nonce = laravel_csp::csp_nonce();
    assert_eq!(nonce.len(), 32);
    for _ in 0..5 {
        assert_eq!(laravel_csp::csp_nonce(), nonce);
    }
}

#[laravel::test(app = defaults)]
async fn will_output_correct_nonce(app: Application) {
    let response = app.get("/api/view").await;
    response.assert_ok();

    let header_value = response.header(CSP).expect("a CSP header").to_owned();
    let nonce = header_value
        .split("'nonce-")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .expect("a nonce in the header");

    assert_eq!(response.text().trim(), format!(r#"<script nonce="{nonce}"></script>"#));
    assert!(header_value.contains(&format!("script-src 'self' 'nonce-{nonce}'")));
    assert!(header_value.contains(&format!("style-src 'self' 'nonce-{nonce}'")));
}

#[laravel::test(app = defaults)]
async fn each_request_gets_its_own_nonce(app: Application) {
    let first = csp(&app).await;
    let second = csp(&app).await;
    assert_ne!(first, second);
}

#[laravel::test(app = without_nonces)]
async fn no_nonce_is_added_when_nonces_are_disabled(app: Application) {
    assert!(!csp(&app).await.contains("nonce-"));
}
