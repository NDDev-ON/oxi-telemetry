use std::borrow::Cow;
use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;
use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

use crate::error::{ScrubError, TelemetryError};

/// What stands in the place of free text that may not leave.
pub(crate) const REPLACED_TEXT: &str = "[REDACTED_FREE_TEXT]";

/// OpenTelemetry GenAI semantic convention token counter keys whose non-negative integer values
/// may be preserved without redaction.
///
/// Matching is strictly case-sensitive and exact (no leading or trailing whitespace). These keys
/// remain sensitive under [`Scrubber::is_sensitive_key`] so string-only redaction and non-integer
/// values fail closed to `[REDACTED]`.
pub const GENAI_NUMERIC_TOKEN_COUNTER_KEYS: [&str; 7] = [
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
    "gen_ai.request.max_tokens",
    "gen_ai.usage.cache_read.input_tokens",
    "gen_ai.usage.cache_write.input_tokens",
    "gen_ai.usage.cache_creation.input_tokens",
    "gen_ai.usage.reasoning.output_tokens",
];

/// OpenTelemetry GenAI semantic convention attribute keys carrying prompts, completions, messages,
/// instructions, tool payloads, retrieval context, or session/conversation identifiers that are
/// unconditionally redacted under all [`ScrubProfile`] modes.
pub const GENAI_SENSITIVE_EXACT_KEYS: [&str; 18] = [
    "gen_ai.conversation.id",
    "gen_ai.realtime_session.id",
    "gen_ai.prompt",
    "gen_ai.completion",
    "gen_ai.input.messages",
    "gen_ai.input.messages_ref",
    "gen_ai.output.messages",
    "gen_ai.output.messages_ref",
    "gen_ai.system_instructions",
    "gen_ai.system_instructions_ref",
    "gen_ai.tool.call.arguments",
    "gen_ai.tool.call.result",
    "gen_ai.tool.definitions",
    "gen_ai.retrieval.documents",
    "gen_ai.memory.records",
    "gen_ai.prompt.variables",
    "gen_ai.choice",
    "gen_ai.content",
];

/// OpenTelemetry GenAI semantic convention attribute key prefixes whose nested or indexed
/// attributes carry prompt, completion, message, reference, tool, retrieval, or content payloads
/// and are unconditionally redacted under all [`ScrubProfile`] modes.
pub const GENAI_SENSITIVE_KEY_PREFIXES: [&str; 15] = [
    "gen_ai.prompt.",
    "gen_ai.completion.",
    "gen_ai.input.messages.",
    "gen_ai.input.messages_ref.",
    "gen_ai.output.messages.",
    "gen_ai.output.messages_ref.",
    "gen_ai.system_instructions.",
    "gen_ai.system_instructions_ref.",
    "gen_ai.tool.call.arguments.",
    "gen_ai.tool.call.result.",
    "gen_ai.tool.definitions.",
    "gen_ai.retrieval.documents.",
    "gen_ai.memory.records.",
    "gen_ai.choice.",
    "gen_ai.content.",
];

/// Scrubbing rule profile controlling secret and personal-data redaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScrubProfile {
    /// Redacts secrets, Bearer/Basic/API tokens, passwords, DSNs, age keys, PEM keys, JWTs,
    /// query/JSON secrets, credentialed URLs, emails, and IPv4 literals.
    #[default]
    SecretsDefault,
    /// Everything in [`Self::SecretsDefault`] plus IPv6 literals, international phone numbers,
    /// payment card PANs, generic personal-data fields, Unicode NFKC/confusable normalization,
    /// and free-text denial (`scrub_free_text` -> `[REDACTED_FREE_TEXT]`).
    Strict,
}

impl ScrubProfile {
    /// Canonical kebab-case profile name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecretsDefault => "secrets-default",
            Self::Strict => "strict",
        }
    }
}

impl fmt::Display for ScrubProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScrubProfile {
    type Err = TelemetryError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "secrets-default" => Ok(Self::SecretsDefault),
            "strict" => Ok(Self::Strict),
            other => Err(TelemetryError::InvalidCompliance(format!(
                "unknown scrub profile '{other}'; expected one of: secrets-default, strict"
            ))),
        }
    }
}

fn compile_builtin(name: &'static str, pattern: &str) -> Result<Regex, ScrubError> {
    Regex::new(pattern).map_err(|err| ScrubError::InternalPattern {
        name,
        detail: err.to_string(),
    })
}

struct CorePatterns {
    pem_private_key: Regex,
    sentry_dsn: Regex,
    credentialed_url: Regex,
    jwt: Regex,
    query_secret: Regex,
    json_secret: Regex,
    auth_header: Regex,
    auth_scheme: Regex,
    kv_secret: Regex,
    known_token: Regex,
    email: Regex,
    ipv4: Regex,
}

fn core_patterns() -> Result<&'static CorePatterns, ScrubError> {
    static PATTERNS: OnceLock<Result<CorePatterns, String>> = OnceLock::new();
    let res = PATTERNS.get_or_init(|| {
        Ok(CorePatterns {
            pem_private_key: compile_builtin(
                "pem_private_key",
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            )
            .map_err(|e| e.to_string())?,
            sentry_dsn: compile_builtin(
                "sentry_dsn",
                r"https?://[a-fA-F0-9]{16,}@[A-Za-z0-9.-]*(?:ingest|sentry)[^/\s\x22']*/[0-9]+",
            )
            .map_err(|e| e.to_string())?,
            credentialed_url: compile_builtin(
                "credentialed_url",
                r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@\x22'<>]+:[^/\s@\x22'<>]+)(@)",
            )
            .map_err(|e| e.to_string())?,
            jwt: compile_builtin(
                "jwt",
                r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b",
            )
            .map_err(|e| e.to_string())?,
            query_secret: compile_builtin(
                "query_secret",
                r"(?i)([?&](?:token|access_token|refresh_token|id_token|api[_-]?key|apikey|key|secret|password|passwd|credential|credentials|auth|(?:proxy[_-])?authorization|sig|signature|code|session(?:[_-]?id)?|jwt|dsn|cookie)=)([^&\s#\x22']+)",
            )
            .map_err(|e| e.to_string())?,
            json_secret: compile_builtin(
                "json_secret",
                r#"(?i)("(?:password|passwd|secret|token|api[_-]?key|(?:proxy[_-])?authorization|cookie|set-cookie|private[_-]?key|dsn|access[_-]?key|secret[_-]?key|refresh[_-]?token|access[_-]?token|credential|credentials|session(?:[_-]?id)?)"\s*:\s*")[^"]+(")"#,
            )
            .map_err(|e| e.to_string())?,
            auth_header: compile_builtin(
                "auth_header",
                r"(?i)(\b(?:proxy[-_])?authorization\s*[:=]\s*(?:(?:bearer|basic|token|api[_-]?key|digest|hmac)\s+)?|\bauth\s*[:=]\s*(?:bearer|basic|token|api[_-]?key)\s+)(\S+)",
            )
            .map_err(|e| e.to_string())?,
            auth_scheme: compile_builtin(
                "auth_scheme",
                r"(?i)(\bbearer\s+)([A-Za-z0-9._\-+/=]{4,})|(?i)(\bbasic\s+)([A-Za-z0-9+/=]{8,})",
            )
            .map_err(|e| e.to_string())?,
            kv_secret: compile_builtin(
                "kv_secret",
                r"(?i)(\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|dsn|cookie|set-cookie|access[_-]?key|secret[_-]?key|credential|credentials|session(?:[_-]?id)?)\s*[:=]\s*)(\S+)",
            )
            .map_err(|e| e.to_string())?,
            known_token: compile_builtin(
                "known_token",
                r"\b(?:ghp_|github_pat_|gho_|ghu_|ghs_|ghr_|sntryu_|sntrys_|AGE-SECRET-KEY-[A-Z0-9-]*|sk-[A-Za-z0-9_-]*|xox[baprs]-|AKIA[0-9A-Z]{8,}|v4\.(?:public|local)\.)[A-Za-z0-9_\-.]{6,}\b|\bAIza[0-9A-Za-z_-]{30,}|\bSCRAM-SHA-256\$\d+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+|\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b",
            )
            .map_err(|e| e.to_string())?,
            email: compile_builtin(
                "email",
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            )
            .map_err(|e| e.to_string())?,
            ipv4: compile_builtin("ipv4", r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
                .map_err(|e| e.to_string())?,
        })
    });
    match res {
        Ok(p) => Ok(p),
        Err(detail) => Err(ScrubError::InternalPattern {
            name: "core_patterns",
            detail: detail.clone(),
        }),
    }
}

struct StrictPatterns {
    card_pan: Regex,
    intl_phone: Regex,
    json_phone: Regex,
    json_name: Regex,
    json_doc: Regex,
    json_address: Regex,
    json_sensitive: Regex,
    doc_kv: Regex,
    name_labeled: Regex,
    address_labeled: Regex,
    ipv6_candidate: Regex,
}

fn strict_patterns() -> Result<&'static StrictPatterns, ScrubError> {
    static PATTERNS: OnceLock<Result<StrictPatterns, String>> = OnceLock::new();
    let res = PATTERNS.get_or_init(|| {
        Ok(StrictPatterns {
            card_pan: compile_builtin("card_pan", r"\b(?:\d{4}[-\s]){3}\d{4}\b|\b\d{16}\b")
                .map_err(|e| e.to_string())?,
            intl_phone: compile_builtin(
                "intl_phone",
                r"\+[1-9]\d{0,2}[\s\-]?\(?\d{2,4}\)?[\s\-]?\d{2,4}[\s\-]?\d{2,4}(?:[\s\-]?\d{2,4})?\b",
            )
            .map_err(|e| e.to_string())?,
            json_phone: compile_builtin(
                "json_phone",
                r#"(?i)("(?:phone|mobile|tel)"\s*:\s*")[^"]+(")"#,
            )
            .map_err(|e| e.to_string())?,
            json_name: compile_builtin(
                "json_name",
                r#"(?i)("(?:full[_-]?name|first[_-]?name|last[_-]?name|middle[_-]?name|surname)"\s*:\s*")[^"]+(")"#,
            )
            .map_err(|e| e.to_string())?,
            json_doc: compile_builtin(
                "json_doc",
                r#"(?i)("(?:passport|doc[_-]?number|document[_-]?number|id[_-]?card|ssn|national[_-]?id|tax[_-]?id)"\s*:\s*")[^"]+(")"#,
            )
            .map_err(|e| e.to_string())?,
            json_address: compile_builtin(
                "json_address",
                r#"(?i)("(?:address|street[_-]?address|registration[_-]?address)"\s*:\s*")[^"]+(")"#,
            )
            .map_err(|e| e.to_string())?,
            json_sensitive: compile_builtin(
                "json_sensitive",
                r#"(?i)("(?:birth[_-]?date|dob|card[_-]?number|iban|user[_-]?id|subject[_-]?id|client[_-]?id)"\s*:\s*")[^"]+(")"#,
            )
            .map_err(|e| e.to_string())?,
            doc_kv: compile_builtin(
                "doc_kv",
                r"(?i)((?:passport|doc[_-]?number|document[_-]?number|id[_-]?card|ssn|national[_-]?id|tax[_-]?id)\s*[:=#]\s*)[A-Za-z0-9\-]{5,24}",
            )
            .map_err(|e| e.to_string())?,
            name_labeled: compile_builtin(
                "name_labeled",
                r"(?i)((?:full[_-]?name|first[_-]?name|last[_-]?name)\s*[:=]\s*)([^\r\n,;\x22\}]+)",
            )
            .map_err(|e| e.to_string())?,
            address_labeled: compile_builtin(
                "address_labeled",
                r"(?i)((?:address|street[_-]?address)\s*[:=]\s*)([^\r\n;\x22\}]+)",
            )
            .map_err(|e| e.to_string())?,
            ipv6_candidate: compile_builtin(
                "ipv6_candidate",
                r"(?i)[0-9a-z_]*:[0-9a-z_:]*:[0-9a-z_:.]*",
            )
            .map_err(|e| e.to_string())?,
        })
    });
    match res {
        Ok(p) => Ok(p),
        Err(detail) => Err(ScrubError::InternalPattern {
            name: "strict_patterns",
            detail: detail.clone(),
        }),
    }
}

struct VolatilePatterns {
    veth: Regex,
    bridge: Regex,
    hex: Regex,
    pid: Regex,
}

fn volatile_patterns() -> Result<&'static VolatilePatterns, ScrubError> {
    static PATTERNS: OnceLock<Result<VolatilePatterns, String>> = OnceLock::new();
    let res = PATTERNS.get_or_init(|| {
        Ok(VolatilePatterns {
            veth: compile_builtin("veth", r"(?i)\bveth[0-9a-f]+\b").map_err(|e| e.to_string())?,
            bridge: compile_builtin("bridge", r"(?i)\bbr-[0-9a-f]+\b")
                .map_err(|e| e.to_string())?,
            hex: compile_builtin("hex", r"(?i)\b[0-9a-f]{12,64}\b").map_err(|e| e.to_string())?,
            pid: compile_builtin("pid", r"(?i)\bpid[= ]\d+\b").map_err(|e| e.to_string())?,
        })
    });
    match res {
        Ok(p) => Ok(p),
        Err(detail) => Err(ScrubError::InternalPattern {
            name: "volatile_patterns",
            detail: detail.clone(),
        }),
    }
}

/// Normalizes Unicode compatibility forms, dashes, non-breaking spaces, and zero-width characters
/// so obfuscated identifiers cannot evade strict detectors.
#[must_use]
pub fn normalize_for_strict_scrub(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.nfkc() {
        match ch {
            // Strip zero-width and soft-hyphen obfuscators.
            '\u{00AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' => {}
            // Normalize Unicode dashes to ASCII hyphen-minus.
            '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2212}' => {
                out.push('-');
            }
            // Normalize non-breaking / thin / figure spaces to ASCII space.
            '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' => {
                out.push(' ');
            }
            other => out.push(other),
        }
    }
    out
}

fn is_known_redaction_placeholder(val: &str, extra_placeholders: &[String]) -> bool {
    let trimmed = val.trim_end_matches([',', ';', ')', '}', '"', '\'']);
    matches!(
        trimmed,
        "[REDACTED]"
            | "[REDACTED_PRIVATE_KEY]"
            | "[REDACTED_DSN]"
            | "[REDACTED_CREDENTIALS]"
            | "[REDACTED_JWT]"
            | "[REDACTED_TOKEN]"
            | "[REDACTED_EMAIL]"
            | "[REDACTED_IP]"
            | "[REDACTED_CARD]"
            | "[REDACTED_PHONE]"
            | "[REDACTED_DOC_ID]"
            | "[REDACTED_NAME]"
            | "[REDACTED_ADDRESS]"
            | REPLACED_TEXT
            | "[REDACTED_CUSTOM]"
    ) || extra_placeholders.iter().any(|p| p == trimmed)
}

fn scrub_ipv6_tokens(text: &str, candidate_regex: &Regex) -> String {
    candidate_regex
        .replace_all(text, |caps: &Captures<'_>| {
            let matched = caps.get(0).map_or("", |m| m.as_str());
            let core = matched.trim_end_matches('.');
            let trailing_dots = &matched[core.len()..];

            if is_valid_ipv6_literal(core) {
                return format!("[REDACTED_IP]{trailing_dots}");
            }

            if let Some((label, rest)) = core.split_once(':')
                && !label.is_empty()
                && label.bytes().any(|b| !b.is_ascii_hexdigit())
                && is_valid_ipv6_literal(rest)
            {
                return format!("{label}:[REDACTED_IP]{trailing_dots}");
            }

            matched.to_string()
        })
        .into_owned()
}

fn is_valid_ipv6_literal(candidate: &str) -> bool {
    candidate.bytes().any(|b| b.is_ascii_hexdigit()) && Ipv6Addr::from_str(candidate).is_ok()
}

fn replace_preserving_placeholder<'a>(
    regex: &Regex,
    text: &'a str,
    extra_placeholders: &[String],
) -> Cow<'a, str> {
    regex.replace_all(text, |caps: &Captures<'_>| {
        let prefix = caps.get(1).map_or("", |m| m.as_str());
        let value = caps.get(2).map_or("", |m| m.as_str());
        if is_known_redaction_placeholder(value, extra_placeholders) {
            format!("{prefix}{value}")
        } else {
            format!("{prefix}[REDACTED]")
        }
    })
}

fn replace_auth_scheme<'a>(
    regex: &Regex,
    text: &'a str,
    extra_placeholders: &[String],
) -> Cow<'a, str> {
    regex.replace_all(text, |caps: &Captures<'_>| {
        let (prefix, value) = if let (Some(p), Some(v)) = (caps.get(1), caps.get(2)) {
            (p.as_str(), v.as_str())
        } else if let (Some(p), Some(v)) = (caps.get(3), caps.get(4)) {
            (p.as_str(), v.as_str())
        } else {
            return caps.get(0).map_or("", |m| m.as_str()).to_string();
        };
        if is_known_redaction_placeholder(value, extra_placeholders) {
            format!("{prefix}{value}")
        } else {
            format!("{prefix}[REDACTED]")
        }
    })
}

fn is_genai_sep(byte: u8) -> bool {
    matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
}

fn eq_genai_sep_insensitive(candidate: &str, canonical: &str) -> bool {
    let a = candidate.as_bytes();
    let b = canonical.as_bytes();
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(&ca, &cb)| ca == cb || (is_genai_sep(ca) && is_genai_sep(cb)))
}

fn starts_with_genai_sep_insensitive(candidate: &str, canonical_prefix: &str) -> bool {
    let a = candidate.as_bytes();
    let b = canonical_prefix.as_bytes();
    a.len() >= b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(&ca, &cb)| ca == cb || (is_genai_sep(ca) && is_genai_sep(cb)))
}

fn is_genai_sensitive_key(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    if bytes.len() < 7
        || !bytes.starts_with(b"gen")
        || !is_genai_sep(bytes[3])
        || &bytes[4..6] != b"ai"
        || !is_genai_sep(bytes[6])
    {
        return false;
    }
    GENAI_SENSITIVE_EXACT_KEYS
        .iter()
        .any(|key| eq_genai_sep_insensitive(lower, key))
        || GENAI_SENSITIVE_KEY_PREFIXES
            .iter()
            .any(|prefix| starts_with_genai_sep_insensitive(lower, prefix))
}

/// Composable secret and personal-data scrubber supporting [`ScrubProfile::SecretsDefault`]
/// and [`ScrubProfile::Strict`] with fail-closed custom key and named regex extensions.
#[derive(Debug, Clone)]
pub struct Scrubber {
    profile: ScrubProfile,
    extra_keys: Vec<String>,
    extra_patterns: Vec<(Regex, String)>,
    extra_placeholders: Vec<String>,
}

impl Scrubber {
    /// Constructs a scrubber for the given profile, validating built-in patterns once.
    pub fn new(profile: ScrubProfile) -> Result<Self, ScrubError> {
        let _ = core_patterns()?;
        match profile {
            ScrubProfile::SecretsDefault => {}
            ScrubProfile::Strict => {
                let _ = strict_patterns()?;
            }
        }
        Ok(Self {
            profile,
            extra_keys: Vec::new(),
            extra_patterns: Vec::new(),
            extra_placeholders: Vec::new(),
        })
    }

    /// Constructs a scrubber with additional sensitive key names and custom regex patterns
    /// (replaced with `[REDACTED_CUSTOM]`).
    ///
    /// Fails closed on any invalid regular expression; never silently drops broken rules.
    pub fn with_extensions(
        profile: ScrubProfile,
        extra_keys: Vec<String>,
        extra_patterns: Vec<String>,
    ) -> Result<Self, ScrubError> {
        let named = extra_patterns
            .into_iter()
            .map(|pattern| (pattern, "[REDACTED_CUSTOM]".to_owned()))
            .collect();
        Self::with_named_patterns(profile, extra_keys, named)
    }

    /// Constructs a scrubber with additional sensitive key names and custom `(regex, replacement)`
    /// pairs validated fail-closed.
    ///
    /// Downstream wrappers can layer domain- or jurisdiction-specific rules without weakening
    /// built-in denials. Every pattern must compile as a valid regular expression and every
    /// replacement placeholder must be non-empty.
    pub fn with_named_patterns(
        profile: ScrubProfile,
        extra_keys: Vec<String>,
        extra_named_patterns: Vec<(String, String)>,
    ) -> Result<Self, ScrubError> {
        let mut base = Self::new(profile)?;
        let mut compiled = Vec::with_capacity(extra_named_patterns.len());
        let mut placeholders = Vec::new();
        for (pattern, replacement) in extra_named_patterns {
            let trimmed_replacement = replacement.trim();
            if trimmed_replacement.is_empty() {
                return Err(ScrubError::InvalidReplacement {
                    pattern,
                    reason: "replacement placeholder must be non-empty".to_owned(),
                });
            }
            let regex = Regex::new(&pattern).map_err(|source| ScrubError::InvalidPattern {
                pattern: pattern.clone(),
                source,
            })?;
            if trimmed_replacement.starts_with('[') && trimmed_replacement.ends_with(']') {
                placeholders.push(trimmed_replacement.to_owned());
            }
            compiled.push((regex, replacement));
        }
        base.extra_keys = extra_keys
            .into_iter()
            .map(|k| k.trim().to_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        base.extra_patterns = compiled;
        base.extra_placeholders = placeholders;
        Ok(base)
    }

    /// Returns the active [`ScrubProfile`].
    #[must_use]
    pub const fn profile(&self) -> ScrubProfile {
        self.profile
    }

    /// Returns `true` if `key` is classified as sensitive under the active profile or extensions.
    #[must_use]
    pub fn is_sensitive_key(&self, key: &str) -> bool {
        let lower = key.trim().to_lowercase();
        if self.extra_keys.iter().any(|extra| extra == &lower) {
            return true;
        }
        let base_sensitive = matches!(
            lower.as_str(),
            "email"
                | "ip_address"
                | "client_ip"
                | "remote_addr"
                | "x-forwarded-for"
                | "x-real-ip"
                | "username"
                | "password"
                | "passwd"
                | "secret"
                | "token"
                | "authorization"
                | "cookie"
                | "set-cookie"
                | "x-api-key"
                | "api_key"
                | "apikey"
                | "dsn"
                | "private_key"
                | "access_key"
                | "secret_key"
                | "jwt"
                | "credential"
                | "credentials"
                | "session"
                | "session_id"
                | "session-id"
                | "sessionid"
        ) || lower.contains("password")
            || lower.contains("secret")
            || lower.contains("token")
            || lower.contains("authorization")
            || lower.contains("cookie")
            || is_genai_sensitive_key(&lower);

        if base_sensitive {
            return true;
        }

        match self.profile {
            ScrubProfile::SecretsDefault => false,
            ScrubProfile::Strict => matches!(
                lower.as_str(),
                "full_name"
                    | "first_name"
                    | "last_name"
                    | "middle_name"
                    | "surname"
                    | "phone"
                    | "mobile"
                    | "tel"
                    | "passport"
                    | "document_number"
                    | "doc_number"
                    | "id_card"
                    | "birth_date"
                    | "dob"
                    | "address"
                    | "street_address"
                    | "registration_address"
                    | "card_number"
                    | "iban"
                    | "ssn"
                    | "national_id"
                    | "tax_id"
                    | "user_id"
                    | "subject_id"
                    | "client_id"
            ),
        }
    }

    /// Returns `true` if `key` is an exact allowlisted LLM usage token-counter key whose
    /// non-negative integer value may be preserved without redaction.
    ///
    /// Legacy flat keys match case-insensitively after trimming; OpenTelemetry GenAI semantic
    /// convention keys ([`GENAI_NUMERIC_TOKEN_COUNTER_KEYS`]) require an exact canonical lowercase
    /// match with no leading or trailing whitespace. Caller-configured `extra_keys` always take
    /// precedence (fail closed).
    #[must_use]
    pub fn is_numeric_token_counter_key(&self, key: &str) -> bool {
        let lower = key.trim().to_lowercase();
        if self.extra_keys.iter().any(|extra| extra == &lower) {
            return false;
        }
        matches!(
            lower.as_str(),
            "tokens_in"
                | "tokens_out"
                | "tokens_cached"
                | "input_tokens"
                | "output_tokens"
                | "cache_read_tokens"
                | "cache_creation_tokens"
        ) || GENAI_NUMERIC_TOKEN_COUNTER_KEYS.contains(&key)
    }

    /// Redacts secrets and (under [`ScrubProfile::Strict`]) personal identifiers from arbitrary text.
    #[must_use]
    pub fn scrub_text(&self, text: &str) -> String {
        let Ok(p) = core_patterns() else {
            return "[REDACTED]".to_owned();
        };

        let normalized: Cow<'_, str> = match self.profile {
            ScrubProfile::SecretsDefault => Cow::Borrowed(text),
            ScrubProfile::Strict => Cow::Owned(normalize_for_strict_scrub(text)),
        };

        let s = p
            .pem_private_key
            .replace_all(&normalized, "[REDACTED_PRIVATE_KEY]");
        let s = p.sentry_dsn.replace_all(&s, "[REDACTED_DSN]");
        let s = p
            .credentialed_url
            .replace_all(&s, "${1}[REDACTED_CREDENTIALS]${3}");
        let s = p.jwt.replace_all(&s, "[REDACTED_JWT]");
        let s = replace_preserving_placeholder(&p.query_secret, &s, &self.extra_placeholders);
        let s = p.json_secret.replace_all(&s, "${1}[REDACTED]${2}");
        let s = replace_preserving_placeholder(&p.auth_header, &s, &self.extra_placeholders);
        let s = replace_auth_scheme(&p.auth_scheme, &s, &self.extra_placeholders);
        let s = replace_preserving_placeholder(&p.kv_secret, &s, &self.extra_placeholders);
        let s = p.known_token.replace_all(&s, "[REDACTED_TOKEN]");
        let s = p.email.replace_all(&s, "[REDACTED_EMAIL]");

        // Scrub IPv6 before IPv4 under Strict so IPv4-mapped IPv6 addresses
        // (e.g. ::ffff:192.0.2.1) redact cleanly as a single [REDACTED_IP].
        let s = match self.profile {
            ScrubProfile::SecretsDefault => s,
            ScrubProfile::Strict => match strict_patterns() {
                Ok(strict) => Cow::Owned(scrub_ipv6_tokens(&s, &strict.ipv6_candidate)),
                Err(_) => return "[REDACTED]".to_owned(),
            },
        };

        let mut out = p.ipv4.replace_all(&s, "[REDACTED_IP]").into_owned();

        if self.profile == ScrubProfile::Strict {
            let Ok(strict) = strict_patterns() else {
                return "[REDACTED]".to_owned();
            };
            let s = strict
                .json_phone
                .replace_all(&out, "${1}[REDACTED_PHONE]${2}");
            let s = strict.json_name.replace_all(&s, "${1}[REDACTED_NAME]${2}");
            let s = strict.json_doc.replace_all(&s, "${1}[REDACTED_DOC_ID]${2}");
            let s = strict
                .json_address
                .replace_all(&s, "${1}[REDACTED_ADDRESS]${2}");
            let s = strict.json_sensitive.replace_all(&s, "${1}[REDACTED]${2}");
            let s = strict.card_pan.replace_all(&s, "[REDACTED_CARD]");
            let s = strict.intl_phone.replace_all(&s, "[REDACTED_PHONE]");
            let s = strict.doc_kv.replace_all(&s, "${1}[REDACTED_DOC_ID]");
            let s = strict.name_labeled.replace_all(&s, "${1}[REDACTED_NAME]");
            out = strict
                .address_labeled
                .replace_all(&s, "${1}[REDACTED_ADDRESS]")
                .into_owned();
        }

        for (regex, replacement) in &self.extra_patterns {
            out = regex.replace_all(&out, replacement.as_str()).into_owned();
        }

        out
    }

    /// Denies arbitrary free text under [`ScrubProfile::Strict`].
    ///
    /// Under [`ScrubProfile::SecretsDefault`], runs [`Self::scrub_text`]; under
    /// [`ScrubProfile::Strict`], returns `[REDACTED_FREE_TEXT]` because free text cannot be
    /// scrubbed reliably for arbitrary personal names or unstructured details.
    #[must_use]
    pub fn scrub_free_text(&self, text: &str) -> String {
        match self.profile {
            ScrubProfile::SecretsDefault => self.scrub_text(text),
            ScrubProfile::Strict => REPLACED_TEXT.to_owned(),
        }
    }

    /// Scrubs a key-value pair, redacting the whole value when `key` is sensitive.
    #[must_use]
    pub fn scrub_kv(&self, key: &str, value: &str) -> String {
        if self.is_sensitive_key(key) {
            "[REDACTED]".to_owned()
        } else {
            self.scrub_text(value)
        }
    }

    /// Scrubs a raw URL query string (`a=1&token=xyz`).
    #[must_use]
    pub fn scrub_query_string(&self, query: &str) -> String {
        query
            .split('&')
            .map(|part| match part.split_once('=') {
                Some((k, v)) => format!("{k}={}", self.scrub_kv(k, v)),
                None => self.scrub_text(part),
            })
            .collect::<Vec<_>>()
            .join("&")
    }

    /// Recursively scrubs a JSON value (objects, arrays, and strings).
    #[must_use]
    pub fn scrub_json(&self, val: &Value) -> Value {
        match val {
            Value::String(s) => Value::String(self.scrub_text(s)),
            Value::Array(items) => Value::Array(items.iter().map(|v| self.scrub_json(v)).collect()),
            Value::Object(map) => {
                let mut cleaned = Map::with_capacity(map.len());
                for (k, v) in map {
                    if self.is_numeric_token_counter_key(k)
                        && matches!(v, Value::Number(n) if n.as_u64().is_some())
                    {
                        cleaned.insert(k.clone(), v.clone());
                    } else if self.is_sensitive_key(k) {
                        cleaned.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                    } else {
                        cleaned.insert(k.clone(), self.scrub_json(v));
                    }
                }
                Value::Object(cleaned)
            }
            other => other.clone(),
        }
    }

    /// Detects whether a configuration or inventory string contains a plaintext secret literal.
    #[must_use]
    pub fn contains_secret_literal(text: &str) -> Option<&'static str> {
        let Ok(p) = core_patterns() else {
            return Some("internal_pattern_unavailable");
        };
        if p.pem_private_key.is_match(text) {
            return Some("pem_private_key");
        }
        if p.sentry_dsn.is_match(text) {
            return Some("sentry_dsn");
        }
        if p.credentialed_url.is_match(text) {
            return Some("credentialed_url");
        }
        if p.jwt.is_match(text) {
            return Some("jwt_literal");
        }
        if p.known_token.is_match(text) {
            return Some("known_token");
        }
        if p.auth_header.is_match(text) || p.auth_scheme.is_match(text) {
            return Some("auth_header_token");
        }
        if p.kv_secret.is_match(text) {
            return Some("kv_secret_literal");
        }
        None
    }

    /// Normalizes volatile runtime identifiers for stable deduplication fingerprints.
    #[must_use]
    pub fn normalize_fingerprint(text: &str) -> String {
        let Ok(p) = volatile_patterns() else {
            return text.chars().take(120).collect();
        };
        let s = p.veth.replace_all(text, "veth<id>");
        let s = p.bridge.replace_all(&s, "br-<id>");
        let s = p.hex.replace_all(&s, "<hex>");
        let s = p.pid.replace_all(&s, "pid=<n>");
        s.chars().take(120).collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn numeric_token_counter_allowlist_does_not_weaken_is_sensitive_key() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault).expect("scrubber");

        for key in [
            "tokens_in",
            "tokens_out",
            "tokens_cached",
            "input_tokens",
            "output_tokens",
            "cache_read_tokens",
            "cache_creation_tokens",
            " TOKENS_IN ",
        ] {
            assert!(
                scrubber.is_sensitive_key(key),
                "is_sensitive_key must remain true for '{key}'"
            );
            assert!(
                scrubber.is_numeric_token_counter_key(key),
                "is_numeric_token_counter_key must be true for '{key}'"
            );
            assert_eq!(
                scrubber.scrub_kv(key, "12450"),
                "[REDACTED]",
                "string-only scrub_kv must remain fail-closed for '{key}'"
            );
        }

        for non_counter in [
            "token",
            "access_token",
            "api_token",
            "auth_token",
            "refresh_token",
            "tokens_in_secret",
            "my_tokens_in",
        ] {
            assert!(
                scrubber.is_sensitive_key(non_counter),
                "is_sensitive_key must remain true for '{non_counter}'"
            );
            assert!(
                !scrubber.is_numeric_token_counter_key(non_counter),
                "is_numeric_token_counter_key must be false for '{non_counter}'"
            );
        }
    }

    #[test]
    fn scrub_json_preserves_non_negative_integer_token_counters_and_redacts_everything_else() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault).expect("scrubber");
        let secret_canary = concat!("sk-", "test-secret-canary-1234567890");

        let payload = json!({
            "tokens_in": 12450_i64,
            "tokens_out": 890_i64,
            "tokens_cached": 4000_i64,
            "input_tokens": 0_i64,
            "output_tokens": 0_i64,
            "cache_read_tokens": 12_i64,
            "cache_creation_tokens": 34_i64,
            "nested": {
                "tokens_in": 12450_i64,
                "tokens_out": -1_i64,
                "tokens_cached": 12.5_f64,
                "input_tokens": true,
                "output_tokens": [1, 2],
                "cache_read_tokens": { "n": 1 },
                "cache_creation_tokens": secret_canary
            },
            "token": 123_i64,
            "access_token": 456_i64,
            "api_token": "abc",
            "auth_token": 0_i64
        });

        let cleaned = scrubber.scrub_json(&payload);
        assert_eq!(cleaned["tokens_in"].as_u64(), Some(12450));
        assert_eq!(cleaned["tokens_out"].as_u64(), Some(890));
        assert_eq!(cleaned["tokens_cached"].as_u64(), Some(4000));
        assert_eq!(cleaned["input_tokens"].as_u64(), Some(0));
        assert_eq!(cleaned["output_tokens"].as_u64(), Some(0));
        assert_eq!(cleaned["cache_read_tokens"].as_u64(), Some(12));
        assert_eq!(cleaned["cache_creation_tokens"].as_u64(), Some(34));

        assert_eq!(cleaned["nested"]["tokens_in"].as_u64(), Some(12450));
        assert_eq!(cleaned["nested"]["tokens_out"], json!("[REDACTED]"));
        assert_eq!(cleaned["nested"]["tokens_cached"], json!("[REDACTED]"));
        assert_eq!(cleaned["nested"]["input_tokens"], json!("[REDACTED]"));
        assert_eq!(cleaned["nested"]["output_tokens"], json!("[REDACTED]"));
        assert_eq!(cleaned["nested"]["cache_read_tokens"], json!("[REDACTED]"));
        assert_eq!(
            cleaned["nested"]["cache_creation_tokens"],
            json!("[REDACTED]")
        );

        assert_eq!(cleaned["token"], json!("[REDACTED]"));
        assert_eq!(cleaned["access_token"], json!("[REDACTED]"));
        assert_eq!(cleaned["api_token"], json!("[REDACTED]"));
        assert_eq!(cleaned["auth_token"], json!("[REDACTED]"));

        for bad_val in [
            json!(secret_canary),
            json!("12450"),
            json!(-1_i64),
            json!(12.5_f64),
            json!(12.0_f64),
            json!(true),
            json!(null),
            json!([12450]),
            json!({"count": 12450}),
        ] {
            let out = scrubber.scrub_json(&json!({ "tokens_in": bad_val }));
            assert_eq!(out["tokens_in"], json!("[REDACTED]"));
        }
    }

    #[test]
    fn extra_keys_override_numeric_token_counter_allowlist() {
        let scrubber = Scrubber::with_extensions(
            ScrubProfile::SecretsDefault,
            vec!["tokens_in".to_owned()],
            Vec::new(),
        )
        .expect("scrubber");

        assert!(!scrubber.is_numeric_token_counter_key("tokens_in"));
        assert!(!scrubber.is_numeric_token_counter_key(" TOKENS_IN "));
        assert!(scrubber.is_numeric_token_counter_key("tokens_out"));

        let cleaned = scrubber.scrub_json(&json!({
            "tokens_in": 123_i64,
            "tokens_out": 890_i64
        }));
        assert_eq!(cleaned["tokens_in"], json!("[REDACTED]"));
        assert_eq!(cleaned["tokens_out"].as_u64(), Some(890));
    }

    #[test]
    fn with_named_patterns_applies_custom_placeholders_and_fails_closed() {
        let scrubber = Scrubber::with_named_patterns(
            ScrubProfile::Strict,
            vec!["member_code".to_owned()],
            vec![
                (
                    r"\bTAX-\d{3}-\d{4}\b".to_owned(),
                    "[REDACTED_TAX_ID]".to_owned(),
                ),
                (
                    r"(?i)(member\s*=\s*)[A-Z0-9]{8}".to_owned(),
                    "${1}[REDACTED_MEMBER]".to_owned(),
                ),
            ],
        )
        .expect("named patterns");

        let input = "record TAX-123-4567 member=ABCD1234 ip=2001:db8::1";
        let scrubbed = scrubber.scrub_text(input);
        assert_eq!(
            scrubbed,
            "record [REDACTED_TAX_ID] member=[REDACTED_MEMBER] ip=[REDACTED_IP]"
        );
        // Strictly idempotent.
        assert_eq!(scrubber.scrub_text(&scrubbed), scrubbed);
        assert!(scrubber.is_sensitive_key("member_code"));

        // Empty replacement fails closed.
        let empty_err = Scrubber::with_named_patterns(
            ScrubProfile::SecretsDefault,
            Vec::new(),
            vec![(r"\bFOO\b".to_owned(), "   ".to_owned())],
        )
        .expect_err("empty replacement must fail closed");
        assert!(matches!(empty_err, ScrubError::InvalidReplacement { .. }));

        // Malformed regex fails closed.
        let regex_err = Scrubber::with_named_patterns(
            ScrubProfile::SecretsDefault,
            Vec::new(),
            vec![("[broken".to_owned(), "[REDACTED_BROKEN]".to_owned())],
        )
        .expect_err("malformed regex must fail closed");
        assert!(matches!(regex_err, ScrubError::InvalidPattern { .. }));
    }

    #[test]
    fn genai_numeric_token_counters_preserve_only_exact_non_negative_integers()
    -> Result<(), ScrubError> {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault)?;

        for key in GENAI_NUMERIC_TOKEN_COUNTER_KEYS {
            assert!(
                scrubber.is_numeric_token_counter_key(key),
                "expected GenAI counter allowlist match for '{key}'"
            );
            assert!(
                scrubber.is_sensitive_key(key),
                "is_sensitive_key must remain true for '{key}'"
            );
            assert_eq!(
                scrubber.scrub_kv(key, "120"),
                "[REDACTED]",
                "string-only scrub_kv must fail closed for '{key}'"
            );

            let valid_json = json!({
                key: 0_i64,
                "nested": {
                    key: 120_i64,
                    "big": { key: u64::MAX }
                }
            });
            let cleaned = scrubber.scrub_json(&valid_json);
            assert_eq!(cleaned[key].as_u64(), Some(0));
            assert_eq!(cleaned["nested"][key].as_u64(), Some(120));
            assert_eq!(cleaned["nested"]["big"][key].as_u64(), Some(u64::MAX));

            for bad_val in [
                json!(12.0_f64),
                json!(12.5_f64),
                json!(-1_i64),
                json!("120"),
                json!(true),
                json!(null),
                json!([120]),
                json!({ "count": 120 }),
            ] {
                let mut map = Map::new();
                map.insert(key.to_owned(), bad_val);
                let out = scrubber.scrub_json(&Value::Object(map));
                assert_eq!(
                    out[key],
                    json!("[REDACTED]"),
                    "non-integer value must redact for '{key}'"
                );
            }
        }

        for non_exact in [
            "GEN_AI.USAGE.INPUT_TOKENS",
            " gen_ai.usage.input_tokens ",
            "gen_ai.usage.input_tokens ",
            " gen_ai.usage.output_tokens",
            "Gen_Ai.Request.Max_Tokens",
        ] {
            assert!(
                !scrubber.is_numeric_token_counter_key(non_exact),
                "wrong-case or padded GenAI key must fail closed: '{non_exact}'"
            );
            assert!(scrubber.is_sensitive_key(non_exact));
            let mut map = Map::new();
            map.insert(non_exact.to_owned(), json!(120_i64));
            let out = scrubber.scrub_json(&Value::Object(map));
            assert_eq!(out[non_exact], json!("[REDACTED]"));
        }

        for non_allowlisted in [
            "gen_ai.token",
            "gen_ai.api_token",
            "gen_ai.usage.tokens",
            "gen_ai.usage.custom_tokens",
            "gen_ai.usage.input_tokens.raw",
            "session_token",
        ] {
            assert!(
                !scrubber.is_numeric_token_counter_key(non_allowlisted),
                "non-allowlisted token key must fail closed: '{non_allowlisted}'"
            );
            assert!(scrubber.is_sensitive_key(non_allowlisted));
            let mut map = Map::new();
            map.insert(non_allowlisted.to_owned(), json!(120_i64));
            let out = scrubber.scrub_json(&Value::Object(map));
            assert_eq!(out[non_allowlisted], json!("[REDACTED]"));
        }

        let overridden = Scrubber::with_extensions(
            ScrubProfile::SecretsDefault,
            vec![
                "gen_ai.usage.input_tokens".to_owned(),
                "GEN_AI.USAGE.OUTPUT_TOKENS".to_owned(),
            ],
            Vec::new(),
        )?;
        assert!(!overridden.is_numeric_token_counter_key("gen_ai.usage.input_tokens"));
        assert!(!overridden.is_numeric_token_counter_key("gen_ai.usage.output_tokens"));
        assert!(overridden.is_numeric_token_counter_key("gen_ai.request.max_tokens"));

        let cleaned = overridden.scrub_json(&json!({
            "gen_ai.usage.input_tokens": 120_i64,
            "gen_ai.usage.output_tokens": 42_i64,
            "gen_ai.request.max_tokens": 512_i64,
        }));
        assert_eq!(cleaned["gen_ai.usage.input_tokens"], json!("[REDACTED]"));
        assert_eq!(cleaned["gen_ai.usage.output_tokens"], json!("[REDACTED]"));
        assert_eq!(cleaned["gen_ai.request.max_tokens"].as_u64(), Some(512));

        Ok(())
    }

    #[test]
    fn genai_sensitive_exact_and_prefixed_keys_redact_unconditionally_under_all_profiles()
    -> Result<(), ScrubError> {
        for profile in [ScrubProfile::SecretsDefault, ScrubProfile::Strict] {
            let scrubber = Scrubber::new(profile)?;

            for key in GENAI_SENSITIVE_EXACT_KEYS {
                assert!(
                    scrubber.is_sensitive_key(key),
                    "exact GenAI key '{key}' must be sensitive under {profile}"
                );
                assert!(
                    scrubber.is_sensitive_key(&key.to_ascii_uppercase()),
                    "uppercase GenAI key '{key}' must be sensitive under {profile}"
                );
                assert_eq!(scrubber.scrub_kv(key, "sensitive-payload"), "[REDACTED]");

                let payload = json!({
                    key: "sensitive-payload",
                    "nested": { key: { "role": "user", "content": "secret" } },
                    "items": [{ key: ["secret-a", "secret-b"] }]
                });
                let cleaned = scrubber.scrub_json(&payload);
                assert_eq!(cleaned[key], json!("[REDACTED]"));
                assert_eq!(cleaned["nested"][key], json!("[REDACTED]"));
                assert_eq!(cleaned["items"][0][key], json!("[REDACTED]"));
            }

            for prefix in GENAI_SENSITIVE_KEY_PREFIXES {
                let indexed = format!("{prefix}0");
                let mixed_case = format!("{}0", prefix.to_ascii_uppercase());
                for variant in [&indexed, &mixed_case] {
                    assert!(
                        scrubber.is_sensitive_key(variant),
                        "prefixed GenAI key '{variant}' must be sensitive under {profile}"
                    );
                    assert_eq!(
                        scrubber.scrub_kv(variant, "sensitive-payload"),
                        "[REDACTED]"
                    );
                    let payload = json!({
                        variant.as_str(): "sensitive-payload",
                        "nested": { variant.as_str(): { "text": "secret" } },
                        "items": [{ variant.as_str(): ["secret"] }]
                    });
                    let cleaned = scrubber.scrub_json(&payload);
                    assert_eq!(cleaned[variant.as_str()], json!("[REDACTED]"));
                    assert_eq!(cleaned["nested"][variant.as_str()], json!("[REDACTED]"));
                    assert_eq!(cleaned["items"][0][variant.as_str()], json!("[REDACTED]"));
                }
            }

            for benign_key in [
                "gen_ai.provider.name",
                "gen_ai.request.model",
                "gen_ai.operation.name",
            ] {
                assert!(
                    !scrubber.is_sensitive_key(benign_key),
                    "benign GenAI metadata '{benign_key}' must not be classified as sensitive"
                );
                assert_eq!(scrubber.scrub_kv(benign_key, "model-v1"), "model-v1");
                let scrubbed_secret =
                    scrubber.scrub_kv(benign_key, "model Authorization: Bearer superSecretToken");
                assert!(!scrubbed_secret.contains("superSecretToken"));
                assert!(scrubbed_secret.contains("[REDACTED]"));
            }

            // Reference prefixes and [._:/-] separator variants redact unconditionally without
            // widening canonical numeric token counter allowlisting.
            for sep_variant in [
                "gen_ai.input.messages_ref.0",
                "gen_ai.output.messages_ref.0",
                "gen_ai.system_instructions_ref.0",
                "gen_ai_prompt",
                "gen-ai:prompt:0",
                "gen/ai/input/messages-ref/0",
                "gen_ai:realtime-session/id",
                "gen-ai.tool/call:arguments_0",
                "GEN-AI:SYSTEM_INSTRUCTIONS_REF-1",
            ] {
                assert!(
                    scrubber.is_sensitive_key(sep_variant),
                    "GenAI separator variant '{sep_variant}' must be sensitive under {profile}"
                );
                assert_eq!(scrubber.scrub_kv(sep_variant, "payload-val"), "[REDACTED]");
            }

            for non_canonical_counter in [
                "gen_ai_usage_input_tokens",
                "gen-ai:usage:output_tokens",
                "gen_ai/request/max_tokens",
            ] {
                assert!(
                    !scrubber.is_numeric_token_counter_key(non_canonical_counter),
                    "separator-variant token counter '{non_canonical_counter}' must not bypass exact allowlist"
                );
                assert!(scrubber.is_sensitive_key(non_canonical_counter));
            }
        }

        Ok(())
    }

    #[test]
    fn added_token_and_sensitive_key_parity_scrubs_without_damaging_technical_fields()
    -> Result<(), ScrubError> {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault)?;
        let ghr = concat!("ghr_", "aaaa0000bbbb1111cccc2222dddd3333eeee");
        let gapi = concat!("AIza", "SyAA0000bbbb1111cccc2222dddd3333eee");
        // Minimum 30-char suffix ending with base64url hyphen ('-') must redact completely.
        let gapi_hyphen = concat!("AIza", "aaaa0000bbbb1111cccc2222ddddd-");
        let scram_salt = "YWFhYWFhYWFhYWFhYWFhYQ==";
        let scram_stored = "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi";
        let scram_server = "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj";
        let scram = format!("SCRAM-SHA-256$4096:{scram_salt}${scram_stored}:{scram_server}");

        let text = format!(
            "Proxy-Authorization: Basic dXNlcjpwYXNz proxy_authorization=rawProxyVal \
             credential=credVal99 session_id=sessVal77 ghr={ghr} gapi={gapi} \
             gapi_hyphen={gapi_hyphen} pg={scram} session_count=12 status=ok"
        );
        let scrubbed = scrubber.scrub_text(&text);
        for (idx, marker) in [
            "dXNlcjpwYXNz",
            "rawProxyVal",
            "credVal99",
            "sessVal77",
            ghr,
            gapi,
            gapi_hyphen,
            "SCRAM-SHA-256",
            scram_salt,
            scram_stored,
            scram_server,
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !scrubbed.contains(marker),
                "parity marker #{idx} remained after redaction"
            );
        }
        assert!(
            scrubbed.contains("gapi_hyphen=[REDACTED_TOKEN] "),
            "hyphen-terminated AIza key must not leave trailing '-': {scrubbed}"
        );
        assert!(scrubbed.contains("session_count=12"));
        assert!(scrubbed.contains("status=ok"));
        assert_eq!(scrubber.scrub_text(&scrubbed), scrubbed);

        // Isolated query-parameter checks prevent auth_header/kv_secret from masking query_secret.
        for (idx, (url, marker, expected_tail)) in [
            (
                "https://example.invalid/cb?keep=ok&session-id=qrySess",
                "qrySess",
                "keep=ok&session-id=[REDACTED]",
            ),
            (
                "https://example.invalid/cb?keep=ok&credential=qryCred",
                "qryCred",
                "keep=ok&credential=[REDACTED]",
            ),
            (
                "https://example.invalid/cb?keep=ok&proxy-authorization=qryProxy",
                "qryProxy",
                "keep=ok&proxy-authorization=[REDACTED]",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let scrubbed_url = scrubber.scrub_text(url);
            assert!(
                !scrubbed_url.contains(marker),
                "query marker #{idx} remained after redaction"
            );
            assert!(
                scrubbed_url.contains(expected_tail),
                "expected '{expected_tail}' in url={scrubbed_url}"
            );
            assert_eq!(scrubber.scrub_text(&scrubbed_url), scrubbed_url);
        }
        let scrubbed_qs = scrubber.scrub_query_string(
            "session-id=qrySess&credential=qryCred&proxy-authorization=qryProxy&session_count=3",
        );
        for (idx, marker) in ["qrySess", "qryCred", "qryProxy"].into_iter().enumerate() {
            assert!(
                !scrubbed_qs.contains(marker),
                "query-string marker #{idx} remained after redaction"
            );
        }
        assert!(scrubbed_qs.contains("session_count=3"), "qs={scrubbed_qs}");

        // Exercise json_secret in scrub_text directly across all added JSON string keys.
        let raw_json_text = r#"{"proxy-authorization":"valProxy1","proxy_authorization":"valProxy2","credential":"valCred1","credentials":"valCred2","session":"valSess1","session_id":"valSess2","session-id":"valSess3","sessionid":"valSess4","session_count":4,"status":"ok"}"#;
        let scrubbed_json_text = scrubber.scrub_text(raw_json_text);
        for (idx, marker) in [
            "valProxy1",
            "valProxy2",
            "valCred1",
            "valCred2",
            "valSess1",
            "valSess2",
            "valSess3",
            "valSess4",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !scrubbed_json_text.contains(marker),
                "json marker #{idx} remained after redaction"
            );
        }
        assert!(scrubbed_json_text.contains(r#""session_count":4"#));
        assert!(scrubbed_json_text.contains(r#""status":"ok""#));
        assert_eq!(scrubber.scrub_text(&scrubbed_json_text), scrubbed_json_text);

        assert_eq!(Scrubber::contains_secret_literal(ghr), Some("known_token"));
        assert_eq!(Scrubber::contains_secret_literal(gapi), Some("known_token"));
        assert_eq!(
            Scrubber::contains_secret_literal(gapi_hyphen),
            Some("known_token")
        );
        assert_eq!(
            Scrubber::contains_secret_literal(&scram),
            Some("known_token")
        );

        for sensitive_key in [
            "proxy-authorization",
            "proxy_authorization",
            "credential",
            "credentials",
            "session",
            "session_id",
            "session-id",
            "sessionid",
        ] {
            assert!(
                scrubber.is_sensitive_key(sensitive_key),
                "'{sensitive_key}' must be sensitive"
            );
            assert_eq!(scrubber.scrub_kv(sensitive_key, "val-123"), "[REDACTED]");
        }

        for benign_key in ["session_count", "session_duration_ms", "active_sessions"] {
            assert!(
                !scrubber.is_sensitive_key(benign_key),
                "technical counter '{benign_key}' must not be redacted as sensitive"
            );
        }

        let json_payload = json!({
            "proxy-authorization": "Basic dXNlcjpwYXNz",
            "credential": "cred-val",
            "session_id": "sess-123",
            "session_count": 4,
            "http_status": 200
        });
        let cleaned = scrubber.scrub_json(&json_payload);
        assert_eq!(cleaned["proxy-authorization"], json!("[REDACTED]"));
        assert_eq!(cleaned["credential"], json!("[REDACTED]"));
        assert_eq!(cleaned["session_id"], json!("[REDACTED]"));
        assert_eq!(cleaned["session_count"], json!(4));
        assert_eq!(cleaned["http_status"], json!(200));

        Ok(())
    }
}
