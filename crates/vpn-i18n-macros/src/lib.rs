//! `tr!` and `text!`: `format!` whose English template is looked up in the current language.
//!
//! `tr!("can't reach {host}: {e:?}")` takes the same arguments as `format!` (captured
//! identifiers, positional and named arguments, format specs). Each placeholder's value is
//! formatted with its spec first; then `vpn_i18n` puts the values into the translation of the
//! template, matching placeholders by name (or position), so a translation may reorder them.
//!
//! Written without `syn`: the template must be a string literal; arguments are split at
//! top-level commas.
use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree};

/// Formats a message in the current language, like `format!`: `String`.
#[proc_macro]
pub fn tr(input: TokenStream) -> TokenStream {
    expand(input, "render")
}

/// A message rendered later, in the language current then: `vpn_i18n::Text`.
#[proc_macro]
pub fn text(input: TokenStream) -> TokenStream {
    expand(input, "text")
}

fn expand(input: TokenStream, func: &str) -> TokenStream {
    match try_expand(input, func) {
        Ok(ts) => ts,
        Err((msg, span)) => compile_error(&msg, span),
    }
}

type Error = (String, Span);

struct Arg {
    name: Option<String>,
    expr: TokenStream,
}

fn try_expand(input: TokenStream, func: &str) -> Result<TokenStream, Error> {
    let mut parts = split_commas(input);
    if parts.is_empty() || parts[0].is_empty() {
        return Err(("expected a string literal".into(), Span::call_site()));
    }
    let first = parts.remove(0);
    let (template, span) = literal_value(&first)?;
    let args: Vec<Arg> = parts
        .into_iter()
        .filter(|p| !p.is_empty()) // a trailing comma
        .map(|p| {
            let named = match (p.first(), p.get(1)) {
                (Some(TokenTree::Ident(id)), Some(TokenTree::Punct(eq)))
                    if eq.as_char() == '=' && eq.spacing() == Spacing::Alone =>
                {
                    Some(id.to_string())
                }
                _ => None,
            };
            match named {
                Some(name) => Arg {
                    name: Some(name),
                    expr: p[2..].iter().cloned().collect(),
                },
                None => Arg {
                    name: None,
                    expr: p.into_iter().collect(),
                },
            }
        })
        .collect();
    let placeholders = placeholders(&template).map_err(|m| (m, span))?;

    // Each argument is evaluated once, then formatted per placeholder.
    let mut body = TokenStream::new();
    for (i, arg) in args.iter().enumerate() {
        body.extend(stream(&format!("let __vpn_i18n_arg{i} = &")));
        body.extend([TokenTree::Group(Group::new(
            Delimiter::Parenthesis,
            arg.expr.clone(),
        ))]);
        body.extend(stream(";"));
    }
    let mut values = TokenStream::new();
    let mut next = 0;
    for p in &placeholders {
        let expr: TokenStream = if p.arg.is_empty() {
            let i = next;
            next += 1;
            positional(&args, i, span)?
        } else if let Ok(i) = p.arg.parse::<usize>() {
            positional(&args, i, span)?
        } else if let Some(i) = args.iter().position(|a| a.name.as_deref() == Some(&p.arg)) {
            stream(&format!("__vpn_i18n_arg{i}"))
        } else {
            // A captured identifier, resolved where the macro is called.
            TokenTree::Ident(Ident::new(&p.arg, Span::call_site())).into()
        };
        let fmt = if p.spec.is_empty() {
            "{}".to_string()
        } else {
            format!("{{:{}}}", p.spec)
        };
        let mut call = stream("::std::format!");
        let mut inner = TokenStream::new();
        inner.extend([
            TokenTree::Literal(Literal::string(&fmt)),
            TokenTree::Punct(Punct::new(',', Spacing::Alone)),
        ]);
        inner.extend(expr);
        call.extend([TokenTree::Group(Group::new(Delimiter::Parenthesis, inner))]);
        values.extend(call);
        values.extend([TokenTree::Punct(Punct::new(',', Spacing::Alone))]);
    }
    let mut call = stream(&format!("::vpn_i18n::{func}"));
    let mut inner = TokenStream::new();
    inner.extend([
        TokenTree::Literal(Literal::string(&template)),
        TokenTree::Punct(Punct::new(',', Spacing::Alone)),
    ]);
    inner.extend(stream("::std::vec!"));
    inner.extend([TokenTree::Group(Group::new(Delimiter::Bracket, values))]);
    call.extend([TokenTree::Group(Group::new(Delimiter::Parenthesis, inner))]);
    body.extend(call);
    Ok(TokenTree::Group(Group::new(Delimiter::Brace, body)).into())
}

fn positional(args: &[Arg], i: usize, span: Span) -> Result<TokenStream, Error> {
    if args.get(i).is_some_and(|a| a.name.is_none()) {
        Ok(stream(&format!("__vpn_i18n_arg{i}")))
    } else {
        Err((format!("no positional argument {i} for the template"), span))
    }
}

fn stream(code: &str) -> TokenStream {
    code.parse().expect("valid tokens")
}

fn compile_error(msg: &str, span: Span) -> TokenStream {
    let mut ts = stream("::core::compile_error!");
    let mut lit = Literal::string(msg);
    lit.set_span(span);
    ts.extend([TokenTree::Group(Group::new(
        Delimiter::Parenthesis,
        TokenTree::Literal(lit).into(),
    ))]);
    let mut g = Group::new(Delimiter::Brace, ts);
    g.set_span(span);
    TokenTree::Group(g).into()
}

fn split_commas(input: TokenStream) -> Vec<Vec<TokenTree>> {
    let mut parts = vec![Vec::new()];
    for tt in input {
        match &tt {
            TokenTree::Punct(p) if p.as_char() == ',' => parts.push(Vec::new()),
            _ => parts.last_mut().expect("never empty").push(tt),
        }
    }
    if parts.len() == 1 && parts[0].is_empty() {
        parts.clear();
    }
    parts
}

/// The value of the string literal `tokens` is (possibly wrapped in invisible groups).
fn literal_value(tokens: &[TokenTree]) -> Result<(String, Span), Error> {
    match tokens {
        [TokenTree::Literal(lit)] => {
            let span = lit.span();
            unquote(&lit.to_string())
                .map(|s| (s, span))
                .ok_or(("expected a string literal".into(), span))
        }
        [TokenTree::Group(g)] if g.delimiter() == Delimiter::None => {
            literal_value(&g.stream().into_iter().collect::<Vec<_>>())
        }
        [first, ..] => Err(("expected a string literal".into(), first.span())),
        [] => Err(("expected a string literal".into(), Span::call_site())),
    }
}

/// Decodes a Rust string literal's source: `"..."` with escapes, or `r#"..."#`.
fn unquote(src: &str) -> Option<String> {
    if let Some(raw) = src.strip_prefix('r') {
        let hashes = raw.len() - raw.trim_start_matches('#').len();
        let inner = &raw[hashes..];
        let inner = inner
            .strip_prefix('"')?
            .strip_suffix(&format!("\"{}", "#".repeat(hashes)))?;
        return Some(inner.to_string());
    }
    let inner = src.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            '0' => out.push('\0'),
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            'x' => {
                let hex: String = [chars.next()?, chars.next()?].iter().collect();
                out.push(char::from(u8::from_str_radix(&hex, 16).ok()?));
            }
            'u' => {
                if chars.next()? != '{' {
                    return None;
                }
                let mut hex = String::new();
                loop {
                    match chars.next()? {
                        '}' => break,
                        '_' => {}
                        h => hex.push(h),
                    }
                }
                out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
            }
            // A line continuation: the newline and the next line's leading whitespace go.
            '\n' | '\r' => {
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

struct Placeholder {
    /// Empty (the next positional argument), a position, or a name.
    arg: String,
    spec: String,
}

fn placeholders(template: &str) -> Result<Vec<Placeholder>, String> {
    let mut out = Vec::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
            }
            '{' => {
                let mut inner = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(ch) => inner.push(ch),
                        None => return Err("unclosed `{` in the template".into()),
                    }
                }
                let (arg, spec) = inner.split_once(':').unwrap_or((&inner, ""));
                if spec.contains('$') {
                    return Err("`$` arguments in format specs are not supported by tr!".into());
                }
                out.push(Placeholder {
                    arg: arg.trim().to_string(),
                    spec: spec.to_string(),
                });
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
            }
            '}' => return Err("unmatched `}` in the template (write `}}`)".into()),
            _ => {}
        }
    }
    Ok(out)
}
