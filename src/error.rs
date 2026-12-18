use std::fmt;

/// Default maximum output length for a single sanitized log field.
pub const LOG_FIELD_MAX: usize = 256;
/// Default maximum output length for a single sanitized log line or formatted error.
pub const LOG_LINE_MAX: usize = 1024;

/// Escapes control, line-separator, and bidi-override characters and caps output length
/// so untrusted values cannot forge log lines or inject terminal escape sequences.
#[must_use]
pub fn sanitize_log(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut count = 0usize;
    for ch in input.chars() {
        let needs_escape = ch.is_control()
            || matches!(
                ch,
                '\u{2028}'
                    | '\u{2029}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{061C}'
            );
        if needs_escape {
            for esc in ch.escape_default() {
                if count >= max_chars {
                    out.push_str("...");
                    return out;
                }
                out.push(esc);
                count += 1;
            }
        } else {
            if count >= max_chars {
                out.push_str("...");
                return out;
            }
            out.push(ch);
            count += 1;
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoronaError {
    Acme(String),
    ValidationFailed(String),
    Cloudflare(String),
    Config(String),
    Transport(String),
    Io(String),
}

impl CoronaError {
    #[must_use]
    pub const fn is_validation_failed(&self) -> bool {
        matches!(self, Self::ValidationFailed(_))
    }
}

impl fmt::Display for CoronaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Acme(m)
            | Self::ValidationFailed(m)
            | Self::Cloudflare(m)
            | Self::Config(m)
            | Self::Transport(m)
            | Self::Io(m) => m,
        };
        f.write_str(&sanitize_log(msg, LOG_LINE_MAX))
    }
}

impl std::error::Error for CoronaError {}
