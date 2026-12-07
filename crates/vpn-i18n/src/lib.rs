//! Translations of the messages people see: errors, progress steps, statuses and labels that the
//! app, the server and the code they share produce.
//!
//! Messages are written in English as `format!` templates through [`tr!`] (a `String` now) or
//! [`text!`] (a [`Text`], rendered later). The English template is the key: the catalog of each
//! other language maps it to a translation with the same placeholders, possibly reordered
//! (`src/ru/*.rs`). A template a catalog lacks stays English. Technical names (protocols,
//! commands, paths, config keys) stay as they are in every language.
//!
//! The language is, in order: the current task's ([`scope`], [`scoped`]; the server sets it per
//! request from `Accept-Language`), the current thread's ([`with_locale`]), else the process's
//! ([`set_locale`]; the app sets it from its settings). It is English unless set, so the CLI
//! and tests speak English.
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

pub use vpn_i18n_macros::{text, tr};

// `tr!` names this crate `::vpn_i18n`, here too (in the tests).
#[cfg(test)]
extern crate self as vpn_i18n;

mod ru;

/// A language messages are translated to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Locale {
    #[default]
    En,
    Ru,
}

impl Locale {
    pub const ALL: [Self; 2] = [Self::En, Self::Ru];

    /// Its BCP 47 tag, as `Accept-Language` and the UI write it.
    pub fn tag(self) -> &'static str {
        match self {
            Self::En => "en-US",
            Self::Ru => "ru",
        }
    }

    /// The language of a tag (`ru`, `ru-RU`, `en-US`); `None` for one without a translation.
    pub fn from_tag(tag: &str) -> Option<Self> {
        let lang = tag
            .trim()
            .split(['-', '_', ';'])
            .next()?
            .to_ascii_lowercase();
        match lang.as_str() {
            "en" => Some(Self::En),
            "ru" => Some(Self::Ru),
            _ => None,
        }
    }

    /// The first language of an `Accept-Language` header that has a translation; English
    /// otherwise. Weights are ignored: the app sends one language.
    pub fn from_accept_language(header: &str) -> Self {
        header
            .split(',')
            .find_map(Self::from_tag)
            .unwrap_or_default()
    }

    fn from_u8(v: u8) -> Self {
        if v == 1 {
            Self::Ru
        } else {
            Self::En
        }
    }

    fn as_u8(self) -> u8 {
        match self {
            Self::En => 0,
            Self::Ru => 1,
        }
    }
}

static GLOBAL: AtomicU8 = AtomicU8::new(0);

thread_local! {
    static THREAD: Cell<Option<Locale>> = const { Cell::new(None) };
}

#[cfg(feature = "tokio")]
tokio::task_local! {
    static TASK: Locale;
}

/// Sets the process's language, used outside any [`scope`] or [`with_locale`].
pub fn set_locale(locale: Locale) {
    GLOBAL.store(locale.as_u8(), Ordering::Relaxed);
}

/// The language messages are rendered in here and now.
pub fn current() -> Locale {
    #[cfg(feature = "tokio")]
    if let Ok(l) = TASK.try_with(|l| *l) {
        return l;
    }
    THREAD
        .with(Cell::get)
        .unwrap_or_else(|| Locale::from_u8(GLOBAL.load(Ordering::Relaxed)))
}

/// Runs `f` with messages in `locale`, on this thread (e.g. in `spawn_blocking`).
pub fn with_locale<R>(locale: Locale, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Locale>);
    impl Drop for Restore {
        fn drop(&mut self) {
            THREAD.with(|t| t.set(self.0));
        }
    }
    let _restore = Restore(THREAD.with(|t| t.replace(Some(locale))));
    f()
}

/// Runs `fut` with messages in `locale` (e.g. one request of the server).
#[cfg(feature = "tokio")]
pub async fn scope<F: std::future::Future>(locale: Locale, fut: F) -> F::Output {
    TASK.scope(locale, fut).await
}

/// `fut` in the current language, wherever it runs: wrap what `tokio::spawn` gets with it, so
/// a task started by a request answers in that request's language.
#[cfg(feature = "tokio")]
pub fn scoped<F: std::future::Future>(fut: F) -> impl std::future::Future<Output = F::Output> {
    TASK.scope(current(), fut)
}

fn catalog(locale: Locale) -> Option<&'static HashMap<&'static str, &'static str>> {
    static RU: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    match locale {
        Locale::En => None,
        Locale::Ru => {
            Some(RU.get_or_init(|| ru::CATALOG.iter().flat_map(|c| c.iter().copied()).collect()))
        }
    }
}

/// The translation of an English template in `locale`, if its catalog has one.
pub fn translation(locale: Locale, template: &str) -> Option<&'static str> {
    catalog(locale)?.get(template).copied()
}

/// Every Russian entry: for the catalog's test.
#[doc(hidden)]
pub fn russian_entries() -> impl Iterator<Item = (&'static str, &'static str)> {
    ru::CATALOG.iter().flat_map(|c| c.iter().copied())
}

/// What `tr!` expands to: `template` (English) in the current language, with `args` (one per
/// placeholder of `template`, in order, already formatted) put in.
#[doc(hidden)]
pub fn render(template: &str, args: Vec<String>) -> String {
    render_in(current(), template, &args)
}

/// What `text!` expands to.
#[doc(hidden)]
pub fn text(template: &'static str, args: Vec<String>) -> Text {
    Text {
        template: template.into(),
        args,
    }
}

/// `template` in `locale` with `args` put in; see [`render`].
pub fn render_in(locale: Locale, template: &str, args: &[String]) -> String {
    let Some(translated) = translation(locale, template) else {
        return fill(template, None, args);
    };
    fill(translated, Some(template), args)
}

/// A placeholder's identity: its name, or `#n` for the n-th positional argument.
#[doc(hidden)]
pub fn identities(template: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut next = 0;
    scan(template, |inner, _| {
        let arg = inner.split_once(':').map_or(inner, |(a, _)| a).trim();
        out.push(if arg.is_empty() {
            next += 1;
            format!("#{}", next - 1)
        } else if arg.parse::<usize>().is_ok() {
            format!("#{arg}")
        } else {
            arg.to_string()
        });
        None
    });
    out
}

/// Walks a template: literal text goes to the result, each placeholder's inner text to `on`
/// (which returns its replacement). `{{` and `}}` are braces.
fn scan(template: &str, mut on: impl FnMut(&str, usize) -> Option<String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    let mut index = 0;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push_str(&tail[..1]);
            rest = &tail[2..];
        } else if let (true, Some(end)) = (tail.starts_with('{'), tail.find('}')) {
            if let Some(value) = on(&tail[1..end], index) {
                out.push_str(&value);
            }
            index += 1;
            rest = &tail[end + 1..];
        } else {
            out.push_str(&tail[..1]);
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

/// `template` with `args` in. `args` follow the placeholders of `english` (the template itself
/// when it is English); a translation's placeholders are matched to them by identity.
fn fill(template: &str, english: Option<&str>, args: &[String]) -> String {
    let order = english.map(identities);
    let own = order.as_ref().map(|_| identities(template));
    scan(template, |inner, i| {
        let at = match (&order, &own) {
            (Some(order), Some(own)) => {
                own.get(i).and_then(|id| order.iter().position(|o| o == id))
            }
            _ => Some(i),
        };
        Some(
            at.and_then(|at| args.get(at))
                .cloned()
                .unwrap_or_else(|| format!("{{{inner}}}")),
        )
    })
}

/// A message to render later, in the language current then: one kept (a status, the last error
/// of a background job) and shown to whoever asks. Made by [`text!`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text {
    template: std::borrow::Cow<'static, str>,
    args: Vec<String>,
}

impl Text {
    /// A message that is not translated (e.g. the output of a command, or a kept English one).
    pub fn plain(s: impl Into<String>) -> Self {
        Self {
            template: "{}".into(),
            args: vec![s.into()],
        }
    }

    /// It in the current language.
    pub fn render(&self) -> String {
        render_in(current(), &self.template, &self.args)
    }

    /// It in `locale`.
    pub fn render_in(&self, locale: Locale) -> String {
        render_in(locale, &self.template, &self.args)
    }
}

/// In the current language.
impl std::fmt::Display for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render())
    }
}

impl From<String> for Text {
    fn from(s: String) -> Self {
        Self::plain(s)
    }
}

/// Kept as `{"template": ..., "args": [...]}`; a plain string (what was kept before) reads as
/// an untranslated message.
#[cfg(feature = "serde")]
mod serde_impl {
    use super::Text;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Kept {
        template: String,
        args: Vec<String>,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Kept(Kept),
        Plain(String),
    }

    impl Serialize for Text {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            Kept {
                template: self.template.to_string(),
                args: self.args.clone(),
            }
            .serialize(s)
        }
    }

    impl<'de> Deserialize<'de> for Text {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            Ok(match Either::deserialize(d)? {
                Either::Kept(k) => Self {
                    template: k.template.into(),
                    args: k.args,
                },
                Either::Plain(s) => Self::plain(s),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_is_format() {
        let host = "h";
        let n = 3;
        assert_eq!(
            tr!("can't reach {host}: {n:>3} {{x}}"),
            "can't reach h:   3 {x}"
        );
        assert_eq!(tr!("{} and {}", 1, "two"), "1 and two");
        assert_eq!(tr!("{a} {0:?}", "q", a = 5), "5 \"q\"");
    }

    #[test]
    fn reorders_by_identity() {
        let args = vec!["A".to_string(), "B".to_string()];
        assert_eq!(
            fill("{b} then {a}", Some("{a} then {b}"), &args),
            "B then A"
        );
        assert_eq!(fill("{1}, {0}", Some("{}, {}"), &args), "B, A");
        assert_eq!(fill("{} {{lit}}", Some("{} x {}"), &args), "A {lit}");
    }

    #[test]
    fn locale_tags() {
        assert_eq!(Locale::from_accept_language("ru-RU,ru;q=0.9"), Locale::Ru);
        assert_eq!(Locale::from_accept_language("de, en-US"), Locale::En);
        assert_eq!(Locale::from_accept_language("de"), Locale::En);
        with_locale(Locale::Ru, || assert_eq!(current(), Locale::Ru));
        assert_eq!(current(), Locale::En);
    }
}
