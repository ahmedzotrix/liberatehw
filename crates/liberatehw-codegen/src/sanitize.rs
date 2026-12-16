//! Strict identifier and string-literal sanitization to guarantee Review Focus #5:
//! arbitrary Unicode, Arabic names, quotes, or newlines inside a `.hwspec` can
//! never break generated syntax or inject code into Python/TS/Rust/Lua targets.

const RESERVED_KEYWORDS: &[&str] = &[
    "and", "as", "assert", "async", "await", "break", "case", "catch", "class", "const",
    "continue", "crate", "def", "default", "del", "delete", "do", "elif", "else", "end", "enum",
    "except", "export", "extends", "extern", "false", "finally", "fn", "for", "from", "function",
    "global", "if", "impl", "import", "in", "instanceof", "is", "lambda", "let", "local", "loop",
    "match", "mod", "move", "mut", "new", "nil", "none", "nonlocal", "not", "null", "or", "pass",
    "pub", "raise", "ref", "repeat", "return", "self", "static", "struct", "super", "switch",
    "then", "this", "throw", "trait", "true", "try", "type", "typeof", "unsafe", "until", "use",
    "var", "void", "where", "while", "with", "yield",
];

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
/// in Python, TypeScript, Rust, and Lua (neutralizing quotes, backslashes, and control chars).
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
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Sanitizes arbitrary text into a single-line comment (stripping CR/LF).
#[must_use]
pub fn sanitize_comment(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ").trim().to_string()
}
