//! Strict identifier and string-literal sanitization to guarantee Review Focus #5:
//! arbitrary Unicode, Arabic names, quotes, newlines, ECMAScript U+2028/U+2029
//! terminators, or Bidi Trojan Source controls can never break generated syntax
//! or inject code into Python/TS/Rust/Lua targets.

use std::collections::HashSet;

const RESERVED_KEYWORDS: &[&str] = &[
    "and",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "buf",
    "case",
    "catch",
    "chk",
    "chk_pos",
    "class",
    "const",
    "continue",
    "crate",
    "def",
    "default",
    "del",
    "delete",
    "do",
    "dyn",
    "elif",
    "else",
    "elseif",
    "end",
    "enum",
    "except",
    "export",
    "extends",
    "extern",
    "false",
    "finally",
    "fn",
    "for",
    "from",
    "function",
    "gen",
    "global",
    "goto",
    "if",
    "impl",
    "import",
    "in",
    "instanceof",
    "is",
    "lambda",
    "let",
    "local",
    "loop",
    "match",
    "mod",
    "move",
    "mut",
    "new",
    "nil",
    "none",
    "nonlocal",
    "not",
    "null",
    "or",
    "params",
    "pass",
    "pub",
    "raise",
    "range",
    "ref",
    "repeat",
    "return",
    "self",
    "slice",
    "static",
    "struct",
    "super",
    "switch",
    "then",
    "this",
    "throw",
    "trait",
    "true",
    "try",
    "type",
    "typeof",
    "unsafe",
    "until",
    "use",
    "var",
    "view",
    "void",
    "where",
    "while",
    "with",
    "yield",
];

fn is_unsafe_unicode(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{0085}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Allocates unique, collision-free identifiers within a lexical scope.
#[derive(Debug, Default)]
pub struct ScopeAllocator {
    used: HashSet<String>,
}

impl ScopeAllocator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn alloc_snake(&mut self, raw: &str) -> String {
        let base = to_snake_ident(raw);
        self.dedup(base)
    }

    pub fn alloc_camel(&mut self, raw: &str) -> String {
        let base = to_camel_ident(raw);
        self.dedup(base)
    }

    pub fn alloc_pascal(&mut self, raw: &str) -> String {
        let base = to_pascal_ident(raw);
        self.dedup(base)
    }

    fn dedup(&mut self, base: String) -> String {
        if self.used.insert(base.clone()) {
            return base;
        }
        let mut n = 2usize;
        loop {
            let cand = format!("{base}_{n}");
            if self.used.insert(cand.clone()) {
                return cand;
            }
            n += 1;
        }
    }
}

/// Produces a strictly safe ASCII `snake_case` identifier valid across Python, TS, Rust, and Lua.
#[must_use]
pub fn to_snake_ident(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }

    let mut clean = out.trim_matches('_').to_string();
    if clean.is_empty() {
        clean = "item".to_string();
    }
    if clean.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        clean.insert_str(0, "id_");
    }
    if RESERVED_KEYWORDS.contains(&clean.as_str()) {
        clean.push_str("_val");
    }
    clean
}

/// Produces a safe ASCII `PascalCase` class/struct identifier.
#[must_use]
pub fn to_pascal_ident(raw: &str) -> String {
    let snake = to_snake_ident(raw);
    let mut out = String::new();
    for part in snake.split('_').filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
        }
    }
    if out.is_empty() {
        "Device".to_string()
    } else if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("Dev{out}")
    } else {
        out
    }
}

/// Produces a safe ASCII `camelCase` method/property identifier.
#[must_use]
pub fn to_camel_ident(raw: &str) -> String {
    let pascal = to_pascal_ident(raw);
    let mut chars = pascal.chars();
    let Some(first) = chars.next() else {
        return "item".to_string();
    };
    let mut camel = format!("{}{}", first.to_ascii_lowercase(), chars.as_str());
    if RESERVED_KEYWORDS.contains(&camel.as_str()) {
        camel.push_str("Val");
    }
    camel
}

/// Escapes an arbitrary string safely for embedding inside double-quoted string literals
/// in Python, TypeScript, Rust, and Lua (neutralizing quotes, backslashes, ECMAScript
/// line terminators U+2028/U+2029, control chars, and Bidi overrides).
#[must_use]
pub fn escape_string_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe_unicode(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Escapes an arbitrary string safely for double-quoted literals in Go and YAML 1.2
/// where `\'` is illegal (leaves `'` unescaped while escaping `\`, `"`, control chars,
/// U+2028/U+2029, and Bidi overrides).
#[must_use]
pub fn escape_double_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe_unicode(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Sanitizes arbitrary text into a safe single-line comment (stripping CR/LF, U+2028/U+2029,
/// NUL, control characters, and Unicode Bidi controls).
#[must_use]
pub fn sanitize_comment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}') {
            out.push(' ');
        } else if !is_unsafe_unicode(ch) {
            out.push(ch);
        }
    }
    out.trim().to_string()
}
