//! A directive's values: what PHP's `Policy::add` accepts as `Keyword|string|array|bool`.

use crate::keyword::Keyword;

/// PHP's `Value::NO_VALUE`: adds a directive without values, such as
/// `upgrade-insecure-requests`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    /// The directive is written without values.
    NoValue,
}

/// One value of a directive: a [`Keyword`], or text such as a host, a [`Scheme`](crate::Scheme)
/// or a hash. Text with spaces holds several values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A keyword, quoted in the header.
    Keyword(Keyword),
    /// A host, scheme, hash, nonce or other text.
    Text(String),
}

impl From<Keyword> for Source {
    fn from(keyword: Keyword) -> Self {
        Self::Keyword(keyword)
    }
}

impl From<&str> for Source {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl From<String> for Source {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<&String> for Source {
    fn from(text: &String) -> Self {
        Self::Text(text.clone())
    }
}

/// A directive's values, as [`Policy::add`](crate::Policy::add) receives them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Values {
    /// [`Value::NoValue`].
    NoValue,
    /// A list of values. `None` entries are skipped, like PHP's `null`s.
    List(Vec<Option<Source>>),
}

/// Anything [`Policy::add`](crate::Policy::add) accepts as values: a [`Keyword`], text,
/// [`Value::NoValue`], an `Option` of those, or a list (`Vec`, array, slice or tuple) of them.
pub trait IntoValues {
    /// The values.
    fn into_values(self) -> Values;
}

/// One entry of a list of values: a [`Keyword`], text, a [`Source`] or an `Option` of those.
pub trait IntoSource {
    /// The value, or `None` to skip it.
    fn into_source(self) -> Option<Source>;
}

impl IntoSource for Source {
    fn into_source(self) -> Option<Source> {
        Some(self)
    }
}

impl IntoSource for Keyword {
    fn into_source(self) -> Option<Source> {
        Some(self.into())
    }
}

impl IntoSource for &str {
    fn into_source(self) -> Option<Source> {
        Some(self.into())
    }
}

impl IntoSource for String {
    fn into_source(self) -> Option<Source> {
        Some(self.into())
    }
}

impl IntoSource for &String {
    fn into_source(self) -> Option<Source> {
        Some(self.into())
    }
}

impl<T: IntoSource> IntoSource for Option<T> {
    fn into_source(self) -> Option<Source> {
        self.and_then(IntoSource::into_source)
    }
}

impl IntoValues for Values {
    fn into_values(self) -> Values {
        self
    }
}

impl IntoValues for Value {
    fn into_values(self) -> Values {
        Values::NoValue
    }
}

macro_rules! single {
    ($($type:ty),*) => {$(
        impl IntoValues for $type {
            fn into_values(self) -> Values {
                Values::List(vec![self.into_source()])
            }
        }
    )*};
}

single!(Source, Keyword, &str, String, &String);

impl<T: IntoSource> IntoValues for Option<T> {
    fn into_values(self) -> Values {
        Values::List(vec![self.into_source()])
    }
}

impl<T: IntoSource> IntoValues for Vec<T> {
    fn into_values(self) -> Values {
        Values::List(self.into_iter().map(IntoSource::into_source).collect())
    }
}

impl<T: IntoSource, const N: usize> IntoValues for [T; N] {
    fn into_values(self) -> Values {
        Values::List(self.into_iter().map(IntoSource::into_source).collect())
    }
}

impl<T: IntoSource + Clone> IntoValues for &[T] {
    fn into_values(self) -> Values {
        Values::List(self.iter().cloned().map(IntoSource::into_source).collect())
    }
}

macro_rules! tuple {
    ($($name:ident),+) => {
        impl<$($name: IntoSource),+> IntoValues for ($($name,)+) {
            #[allow(non_snake_case)]
            fn into_values(self) -> Values {
                let ($($name,)+) = self;
                Values::List(vec![$($name.into_source()),+])
            }
        }
    };
}

tuple!(A);
tuple!(A, B);
tuple!(A, B, C);
tuple!(A, B, C, D);
tuple!(A, B, C, D, E);
tuple!(A, B, C, D, E, F);
tuple!(A, B, C, D, E, F, G);
tuple!(A, B, C, D, E, F, G, H);
