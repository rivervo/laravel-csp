# Content Security Policy for Laravel Rust

`laravel-csp` is a port of [spatie/laravel-csp](https://github.com/spatie/laravel-csp) to [Laravel Rust](https://crates.io/crates/laravel-rust). It adds `Content-Security-Policy` headers to your responses, with a nonce per request for your inline scripts and styles.

> [!NOTE]
> This is a community port maintained by [Rivervo](https://github.com/rivervo). It is not an official Spatie package. It follows spatie/laravel-csp **3.32.0**: the same middleware, policies, presets, keywords, settings and environment variables, with Rust naming. All credit for the design goes to [Spatie](https://spatie.be) and the package's contributors.

- [Installation](#installation)
- [Adding the headers](#adding-the-headers)
- [Presets and directives](#presets-and-directives)
- [Nonces](#nonces)
- [Report-only policies and reporting](#report-only-policies-and-reporting)
- [Settings](#settings)
- [Testing](#testing)
- [Differences from PHP](#differences-from-php)
- [Not yet ported (planned for a later release)](#not-yet-ported-planned-for-a-later-release)
- [License](#license)

## Installation

```shell
cargo add laravel-csp
```

Register the service provider in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_csp::CspServiceProvider);
    })
```

## Adding the headers

Add the `AddCspHeaders` middleware to every response in `src/app.rs`:

```rust
use laravel_csp::AddCspHeaders;

.with_middleware(|middleware, _| {
    middleware.append(AddCspHeaders::new());
})
```

Or add it to some routes only. `AddCspHeaders::using(preset)` sends only that preset's policy on a route; since a response that already has a CSP header keeps it, a route's policy wins over the global one:

```rust
route.get("/", home::show).middleware(AddCspHeaders::new());
route.get("/widget", widget::show).middleware(AddCspHeaders::using(MyWidgetPreset));
```

By default the policy is the `Basic` preset:

```
base-uri 'self';connect-src 'self';default-src 'self';font-src 'self';form-action 'self';frame-src 'self';img-src 'self';media-src 'self';object-src 'none';script-src 'self' 'nonce-…';style-src 'self' 'nonce-…'
```

The headers are skipped when `CSP_ENABLED=false`, when debug mode renders a server error, and in debug mode while Vite's dev server runs (unless `CSP_ENABLED_WHILE_HOT_RELOADING=true`).

## Presets and directives

A preset adds directives to a policy:

```rust
use laravel_csp::{Directive, Keyword, Policy, Preset, Scheme, Value};

pub struct MyPreset;

impl Preset for MyPreset {
    fn configure(&self, policy: &mut Policy) {
        policy
            .add(Directive::Script, (Keyword::Self_, "https://cdn.example.com"))
            .add(Directive::Img, [Scheme::DATA, Scheme::HTTPS])
            .add([Directive::Frame, Directive::FormAction], Keyword::Self_)
            .add(Directive::UpgradeInsecureRequests, Value::NoValue)
            .add_nonce(Directive::Script);
    }
}
```

Values are `Keyword`s (quoted in the header: `'self'`), text (split on spaces; `sha256-`, `sha384-` and `sha512-` hashes are quoted), `Value::NoValue` for a directive without values, `Option`s (a `None` is skipped) and lists of these as arrays, `Vec`s, slices or tuples. `Keyword::None` replaces the directive's other values and may not be combined with others; any other value replaces a `'none'`. Values aren't added twice. `trusted-types` policy names are never quoted.

Use your presets, and extra directives, in the settings in `src/app.rs`:

```rust
use laravel_csp::{CspConfig, Directive, Keyword};
use laravel_csp::presets::Basic;

.with_config(|config, _| {
    config
        .section_mut::<CspConfig>()
        .preset(MyPreset)
        .directive(Directive::Script, [Keyword::UnsafeEval, Keyword::UnsafeInline]);
})
```

`config.presets` starts as `[Basic]`; clear it to start from nothing.

## Nonces

With nonces on (the default), `AddCspHeaders` generates a nonce for each request before your handler runs, and `Basic` allows it for scripts and styles. In templates, use Laravel Rust's `csp_nonce()` function; the `<script>` and `<link>` tags of `vite(...)` carry the nonce automatically:

```html
<script nonce="{{ csp_nonce() }}">
    // ...
</script>
```

In Rust, `laravel_csp::csp_nonce()` returns the same nonce, generating it if nothing has yet. To generate nonces your own way, implement `NonceGenerator` and set `config.nonce_generator(MyGenerator)`. `CSP_NONCE_ENABLED=false` turns nonces off.

## Report-only policies and reporting

Presets and directives in `report_only_presets` and `report_only_directives` go into a `Content-Security-Policy-Report-Only` header, so you can try a policy without breaking anything:

```rust
config
    .section_mut::<CspConfig>()
    .report_only_preset(MyStricterPreset)
    .report_only_directive(Directive::Script, Keyword::StrictDynamic);
```

`CSP_REPORT_URI` adds a `report-uri` to both policies, and `CSP_REPORT_TO` a `report-to` endpoint name. `CSP_REPORT_ONLY_URI` and `CSP_REPORT_ONLY_TO` override them for the report-only policy. Endpoints for the `Reporting-Endpoints` header are added with `.reporting_endpoint("csp-endpoint", "https://example.com/csp-reports")`.

## Settings

| Setting | Variable | Default |
| --- | --- | --- |
| `presets` | | `[Basic]` |
| `directives` | | none |
| `report_only_presets` | | none |
| `report_only_directives` | | none |
| `report_uri` | `CSP_REPORT_URI` | `""` |
| `report_only_uri` | `CSP_REPORT_ONLY_URI` | `""` (falls back to `report_uri`) |
| `report_to` | `CSP_REPORT_TO` | `""` |
| `report_only_to` | `CSP_REPORT_ONLY_TO` | `""` (falls back to `report_to`) |
| `reporting_endpoints` | | none |
| `enabled` | `CSP_ENABLED` | `true` |
| `enabled_while_hot_reloading` | `CSP_ENABLED_WHILE_HOT_RELOADING` | `false` |
| `nonce_generator` | | `RandomString` (32 random characters) |
| `nonce_enabled` | `CSP_NONCE_ENABLED` | `true` |

## Testing

```shell
cargo test
```

The tests port the PHP package's `AddCspHeadersTest`, `NonceTest`, `Blade/NonceTest` and the `Basic` preset snapshot.

## Differences from PHP

- Presets are values implementing `Preset` instead of class names: `config.preset(MyPreset)`, and `AddCspHeaders::using(MyPreset)` instead of `AddCspHeaders::class.':'.MyPreset::class`.
- Enum cases use Rust naming: `Directive::SCRIPT` is `Directive::Script`, `Keyword::UNSAFE_INLINE` is `Keyword::UnsafeInline`, and `Keyword::SELF` is `Keyword::Self_` (`Self` is reserved in Rust). `Value::NO_VALUE` is `Value::NoValue`. `Scheme::DATA` and the other schemes keep their names.
- `InvalidPreset` and `InvalidDirective` can't happen: the types rule them out. Passing `Keyword::None` with other values panics with PHP's `InvalidValueSet` message instead of throwing.
- In PHP, `add([...directives], Keyword::NONE)` and `add([...directives], Value::NO_VALUE)` stop after the first directive; here they apply to every directive in the list.
- The nonce is generated by `AddCspHeaders` (or the first `laravel_csp::csp_nonce()` call) instead of a container binding. Templates use Laravel Rust's `nonce="{{ csp_nonce() }}"` instead of Blade's `@cspNonce`; on a route without the middleware, the template function is empty until `laravel_csp::csp_nonce()` is called.
- "Vite is running hot" means `public/hot` exists, as in Laravel's `Vite::isRunningHot()`.

## Not yet ported (planned for a later release)

- The presets other than `Basic` (`Plain`, `GoogleAnalytics`, `GoogleFonts`, `Stripe`, `LaravelPulse` and the rest).
- The `@cspMetaTag` and `@cspMetaTagReportOnly` directives (`CspMetaTag`) for a policy in a `<meta>` tag.

## License

MIT. See [LICENSE.md](LICENSE.md).
