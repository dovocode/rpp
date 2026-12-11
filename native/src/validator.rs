use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;

#[derive(Debug, Deserialize)]
#[serde(tag = "t")]
pub enum NativeSchemaIR {
    #[serde(rename = "string")]
    String {
        min: Option<usize>,
        max: Option<usize>,
        len: Option<usize>,
        email: Option<bool>,
        uuid: Option<bool>,
        #[serde(rename = "startsWith")]
        starts_with: Option<String>,
        #[serde(rename = "endsWith")]
        ends_with: Option<String>,
        pattern: Option<String>,
        coerce: Option<bool>,
    },
    #[serde(rename = "number")]
    Number {
        min: Option<f64>,
        max: Option<f64>,
        gt: Option<f64>,
        lt: Option<f64>,
        int: Option<bool>,
        coerce: Option<bool>,
    },
    #[serde(rename = "boolean")]
    Boolean { coerce: Option<bool> },
    #[serde(rename = "null")]
    Null,
    #[serde(rename = "any")]
    Any,
    #[serde(rename = "literal")]
    Literal { v: Value },
    #[serde(rename = "enum")]
    Enum { values: Vec<String> },
    #[serde(rename = "object")]
    Object {
        fields: Vec<ObjectFieldIR>,
        mode: String,
    },
    #[serde(rename = "array")]
    Array {
        item: Box<NativeSchemaIR>,
        min: Option<usize>,
        max: Option<usize>,
        len: Option<usize>,
    },
    #[serde(rename = "union")]
    Union { options: Vec<NativeSchemaIR> },
    #[serde(rename = "optional")]
    Optional { inner: Box<NativeSchemaIR> },
    #[serde(rename = "nullable")]
    Nullable { inner: Box<NativeSchemaIR> },
}

#[derive(Debug, Deserialize)]
pub struct ObjectFieldIR {
    pub k: String,
    pub s: NativeSchemaIR,
    pub opt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownKeysMode {
    Strip,
    Passthrough,
    Strict,
}

pub enum CompiledValidator {
    String {
        min: Option<usize>,
        max: Option<usize>,
        len: Option<usize>,
        email: bool,
        uuid: bool,
        starts_with: Option<String>,
        ends_with: Option<String>,
        pattern: Option<Regex>,
        coerce: bool,
    },
    Number {
        min: Option<f64>,
        max: Option<f64>,
        gt: Option<f64>,
        lt: Option<f64>,
        int: bool,
        coerce: bool,
    },
    Boolean {
        coerce: bool,
    },
    Null,
    Any,
    Literal(Value),
    Enum(Vec<String>),
    Object {
        fields: Vec<CompiledField>,
        mode: UnknownKeysMode,
    },
    Array {
        item: Box<CompiledValidator>,
        min: Option<usize>,
        max: Option<usize>,
        len: Option<usize>,
    },
    Union(Vec<CompiledValidator>),
    Optional(Box<CompiledValidator>),
    Nullable(Box<CompiledValidator>),
}

pub struct CompiledField {
    pub key: String,
    pub validator: CompiledValidator,
    pub optional: bool,
}

#[derive(Debug, Serialize)]
pub struct ValidationIssue {
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<Value>>,
}

#[derive(Debug, Serialize)]
struct ValidationErrorPayload<'a> {
    error: &'a str,
    issues: &'a [ValidationIssue],
}

fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[^\s@]+@[^\s@]+\.[^\s@]+$").unwrap())
}

fn uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
            .unwrap()
    })
}

impl CompiledValidator {
    pub fn from_json(json_str: &str) -> Result<Self, String> {
        let ir: NativeSchemaIR =
            serde_json::from_str(json_str).map_err(|e| format!("Invalid schema IR: {e}"))?;
        Self::compile(ir)
    }

    pub fn compile(ir: NativeSchemaIR) -> Result<Self, String> {
        match ir {
            NativeSchemaIR::String {
                min,
                max,
                len,
                email,
                uuid,
                starts_with,
                ends_with,
                pattern,
                coerce,
            } => {
                let re = match pattern {
                    Some(p) => Some(Regex::new(&p).map_err(|e| format!("Invalid regex: {e}"))?),
                    None => None,
                };
                Ok(Self::String {
                    min,
                    max,
                    len,
                    email: email.unwrap_or(false),
                    uuid: uuid.unwrap_or(false),
                    starts_with,
                    ends_with,
                    pattern: re,
                    coerce: coerce.unwrap_or(false),
                })
            }
            NativeSchemaIR::Number {
                min,
                max,
                gt,
                lt,
                int,
                coerce,
            } => Ok(Self::Number {
                min,
                max,
                gt,
                lt,
                int: int.unwrap_or(false),
                coerce: coerce.unwrap_or(false),
            }),
            NativeSchemaIR::Boolean { coerce } => Ok(Self::Boolean {
                coerce: coerce.unwrap_or(false),
            }),
            NativeSchemaIR::Null => Ok(Self::Null),
            NativeSchemaIR::Any => Ok(Self::Any),
            NativeSchemaIR::Literal { v } => Ok(Self::Literal(v)),
            NativeSchemaIR::Enum { values } => Ok(Self::Enum(values)),
            NativeSchemaIR::Object { fields, mode } => {
                let compiled_fields = fields
                    .into_iter()
                    .map(|f| {
                        Ok(CompiledField {
                            key: f.k,
                            validator: Self::compile(f.s)?,
                            optional: f.opt,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let mode = match mode.as_str() {
                    "strict" => UnknownKeysMode::Strict,
                    "passthrough" => UnknownKeysMode::Passthrough,
                    _ => UnknownKeysMode::Strip,
                };
                Ok(Self::Object {
                    fields: compiled_fields,
                    mode,
                })
            }
            NativeSchemaIR::Array {
                item,
                min,
                max,
                len,
            } => Ok(Self::Array {
                item: Box::new(Self::compile(*item)?),
                min,
                max,
                len,
            }),
            NativeSchemaIR::Union { options } => {
                let opts = options
                    .into_iter()
                    .map(Self::compile)
                    .collect::<Result<Vec<_>, String>>()?;
                Ok(Self::Union(opts))
            }
            NativeSchemaIR::Optional { inner } => {
                Ok(Self::Optional(Box::new(Self::compile(*inner)?)))
            }
            NativeSchemaIR::Nullable { inner } => {
                Ok(Self::Nullable(Box::new(Self::compile(*inner)?)))
            }
        }
    }

    /// Validates raw JSON bytes.
    /// Returns:
    /// - `Ok(None)` if valid AND raw bytes are already canonical (no stripping/coercion needed!)
    /// - `Ok(Some(Vec<u8>))` if valid AND transformed/stripped JSON bytes should replace the raw body
    /// - `Err(Vec<u8>)` containing serialized Standard Schema error JSON for HTTP 400
    pub fn validate_json_bytes(&self, raw: &[u8]) -> Result<Option<Vec<u8>>, Vec<u8>> {
        let mut val: Value = match serde_json::from_slice(raw) {
            Ok(v) => v,
            Err(e) => {
                let issues = [ValidationIssue {
                    message: format!("Invalid JSON: {e}"),
                    path: None,
                }];
                let payload = ValidationErrorPayload {
                    error: "Validation failed",
                    issues: &issues,
                };
                return Err(serde_json::to_vec(&payload).unwrap_or_default());
            }
        };

        let mut modified = false;
        if self.fast_check(&mut val, &mut modified) {
            if modified {
                match serde_json::to_vec(&val) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(_) => Ok(None),
                }
            } else {
                Ok(None)
            }
        } else {
            let mut path = Vec::new();
            let mut issues = Vec::new();
            self.collect_issues(&val, &mut path, &mut issues);
            if issues.is_empty() {
                issues.push(ValidationIssue {
                    message: "Validation failed".to_string(),
                    path: None,
                });
            }
            let payload = ValidationErrorPayload {
                error: "Validation failed",
                issues: &issues,
            };
            Err(serde_json::to_vec(&payload).unwrap_or_default())
        }
    }

    fn fast_check(&self, val: &mut Value, modified: &mut bool) -> bool {
        match self {
            Self::Any => true,
            Self::Null => val.is_null(),
            Self::Literal(lit) => val == lit,
            Self::Enum(values) => match val.as_str() {
                Some(s) => values.iter().any(|v| v == s),
                None => false,
            },
            Self::Boolean { coerce } => {
                if val.is_boolean() {
                    return true;
                }
                if *coerce {
                    let coerced = match val {
                        Value::String(s) if s == "true" || s == "1" => Some(true),
                        Value::String(s) if s == "false" || s == "0" || s.is_empty() => Some(false),
                        Value::Number(n) if n.as_i64() == Some(1) => Some(true),
                        Value::Number(n) if n.as_i64() == Some(0) => Some(false),
                        _ => None,
                    };
                    if let Some(b) = coerced {
                        *val = Value::Bool(b);
                        *modified = true;
                        return true;
                    }
                }
                false
            }
            Self::String {
                min,
                max,
                len,
                email,
                uuid,
                starts_with,
                ends_with,
                pattern,
                coerce,
            } => {
                if !val.is_string() {
                    if *coerce {
                        let s = match val {
                            Value::Number(n) => Some(n.to_string()),
                            Value::Bool(b) => Some(b.to_string()),
                            _ => None,
                        };
                        if let Some(s) = s {
                            *val = Value::String(s);
                            *modified = true;
                        } else {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }
                let s = val.as_str().unwrap();
                let char_len = if s.is_ascii() {
                    s.len()
                } else {
                    s.encode_utf16().count()
                };
                if let Some(m) = min {
                    if char_len < *m {
                        return false;
                    }
                }
                if let Some(m) = max {
                    if char_len > *m {
                        return false;
                    }
                }
                if let Some(l) = len {
                    if char_len != *l {
                        return false;
                    }
                }
                if *email && !email_regex().is_match(s) {
                    return false;
                }
                if *uuid && !uuid_regex().is_match(s) {
                    return false;
                }
                if let Some(p) = starts_with {
                    if !s.starts_with(p.as_str()) {
                        return false;
                    }
                }
                if let Some(p) = ends_with {
                    if !s.ends_with(p.as_str()) {
                        return false;
                    }
                }
                if let Some(re) = pattern {
                    if !re.is_match(s) {
                        return false;
                    }
                }
                true
            }
            Self::Number {
                min,
                max,
                gt,
                lt,
                int,
                coerce,
            } => {
                let n = if let Some(n) = val.as_f64() {
                    n
                } else if *coerce {
                    if let Some(s) = val.as_str() {
                        if s.is_empty() {
                            return false;
                        }
                        if let Ok(parsed) = s.parse::<f64>() {
                            if !parsed.is_finite() {
                                return false;
                            }
                            *val = serde_json::Number::from_f64(parsed)
                                .map(Value::Number)
                                .unwrap_or(Value::Null);
                            *modified = true;
                            parsed
                        } else {
                            return false;
                        }
                    } else {
                        return false;
                    }
                } else {
                    return false;
                };
                if !n.is_finite() {
                    return false;
                }
                if *int && n.fract() != 0.0 {
                    return false;
                }
                if let Some(m) = min {
                    if n < *m {
                        return false;
                    }
                }
                if let Some(m) = max {
                    if n > *m {
                        return false;
                    }
                }
                if let Some(g) = gt {
                    if n <= *g {
                        return false;
                    }
                }
                if let Some(l) = lt {
                    if n >= *l {
                        return false;
                    }
                }
                true
            }
            Self::Optional(inner) => inner.fast_check(val, modified),
            Self::Nullable(inner) => {
                if val.is_null() {
                    true
                } else {
                    inner.fast_check(val, modified)
                }
            }
            Self::Object { fields, mode } => {
                let map = match val.as_object_mut() {
                    Some(m) => m,
                    None => return false,
                };
                let mut present_known = 0usize;
                for f in fields {
                    if let Some(field_val) = map.get_mut(&f.key) {
                        present_known += 1;
                        if !f.validator.fast_check(field_val, modified) {
                            return false;
                        }
                    } else if !f.optional {
                        return false;
                    }
                }
                if map.len() > present_known {
                    match mode {
                        UnknownKeysMode::Strict => return false,
                        UnknownKeysMode::Passthrough => {}
                        UnknownKeysMode::Strip => {
                            map.retain(|k, _| fields.iter().any(|f| f.key == *k));
                            *modified = true;
                        }
                    }
                }
                true
            }
            Self::Array {
                item,
                min,
                max,
                len,
            } => {
                let arr = match val.as_array_mut() {
                    Some(a) => a,
                    None => return false,
                };
                if let Some(m) = min {
                    if arr.len() < *m {
                        return false;
                    }
                }
                if let Some(m) = max {
                    if arr.len() > *m {
                        return false;
                    }
                }
                if let Some(l) = len {
                    if arr.len() != *l {
                        return false;
                    }
                }
                for elem in arr.iter_mut() {
                    if !item.fast_check(elem, modified) {
                        return false;
                    }
                }
                true
            }
            Self::Union(options) => {
                for opt in options {
                    let mut clone_val = val.clone();
                    let mut sub_mod = false;
                    if opt.fast_check(&mut clone_val, &mut sub_mod) {
                        if sub_mod {
                            *val = clone_val;
                            *modified = true;
                        }
                        return true;
                    }
                }
                false
            }
        }
    }

    fn collect_issues(&self, val: &Value, path: &mut Vec<Value>, issues: &mut Vec<ValidationIssue>) {
        let push = |issues: &mut Vec<ValidationIssue>, path: &[Value], message: String| {
            issues.push(ValidationIssue {
                message,
                path: if path.is_empty() {
                    None
                } else {
                    Some(path.to_vec())
                },
            });
        };

        match self {
            Self::Any => {}
            Self::Null => {
                if !val.is_null() {
                    push(issues, path, format!("Expected null, received {}", json_type(val)));
                }
            }
            Self::Literal(lit) => {
                if val != lit {
                    push(issues, path, format!("Expected literal {lit}, received {val}"));
                }
            }
            Self::Enum(values) => {
                if val.as_str().is_none_or(|s| !values.iter().any(|v| v == s)) {
                    push(issues, path, format!("Expected one of {}", values.join(" | ")));
                }
            }
            Self::Boolean { .. } => {
                if !val.is_boolean() {
                    push(issues, path, format!("Expected boolean, received {}", json_type(val)));
                }
            }
            Self::String {
                min,
                max,
                len,
                email,
                uuid,
                starts_with,
                ends_with,
                pattern,
                ..
            } => {
                let s = match val.as_str() {
                    Some(s) => s,
                    None => {
                        push(issues, path, format!("Expected string, received {}", json_type(val)));
                        return;
                    }
                };
                let char_len = if s.is_ascii() {
                    s.len()
                } else {
                    s.encode_utf16().count()
                };
                if let Some(m) = min {
                    if char_len < *m {
                        push(
                            issues,
                            path,
                            format!("String must contain at least {m} character(s)"),
                        );
                    }
                }
                if let Some(m) = max {
                    if char_len > *m {
                        push(
                            issues,
                            path,
                            format!("String must contain at most {m} character(s)"),
                        );
                    }
                }
                if let Some(l) = len {
                    if char_len != *l {
                        push(
                            issues,
                            path,
                            format!("String must contain exactly {l} character(s)"),
                        );
                    }
                }
                if *email && !email_regex().is_match(s) {
                    push(issues, path, "Invalid email address".to_string());
                }
                if *uuid && !uuid_regex().is_match(s) {
                    push(issues, path, "Invalid UUID".to_string());
                }
                if let Some(p) = starts_with {
                    if !s.starts_with(p.as_str()) {
                        push(issues, path, format!("String must start with \"{p}\""));
                    }
                }
                if let Some(p) = ends_with {
                    if !s.ends_with(p.as_str()) {
                        push(issues, path, format!("String must end with \"{p}\""));
                    }
                }
                if let Some(re) = pattern {
                    if !re.is_match(s) {
                        push(issues, path, "Invalid format".to_string());
                    }
                }
            }
            Self::Number {
                min,
                max,
                gt,
                lt,
                int,
                ..
            } => {
                let n = match val.as_f64() {
                    Some(n) => n,
                    None => {
                        push(issues, path, format!("Expected number, received {}", json_type(val)));
                        return;
                    }
                };
                if *int && n.fract() != 0.0 {
                    push(issues, path, "Expected integer".to_string());
                }
                if let Some(m) = min {
                    if n < *m {
                        push(issues, path, format!("Number must be greater than or equal to {m}"));
                    }
                }
                if let Some(m) = max {
                    if n > *m {
                        push(issues, path, format!("Number must be less than or equal to {m}"));
                    }
                }
                if let Some(g) = gt {
                    if n <= *g {
                        push(issues, path, format!("Number must be greater than {g}"));
                    }
                }
                if let Some(l) = lt {
                    if n >= *l {
                        push(issues, path, format!("Number must be less than {l}"));
                    }
                }
            }
            Self::Optional(inner) => inner.collect_issues(val, path, issues),
            Self::Nullable(inner) => {
                if !val.is_null() {
                    inner.collect_issues(val, path, issues);
                }
            }
            Self::Object { fields, mode } => {
                let map = match val.as_object() {
                    Some(m) => m,
                    None => {
                        push(issues, path, format!("Expected object, received {}", json_type(val)));
                        return;
                    }
                };
                for f in fields {
                    path.push(Value::String(f.key.clone()));
                    if let Some(fv) = map.get(&f.key) {
                        f.validator.collect_issues(fv, path, issues);
                    } else if !f.optional {
                        push(issues, path, "Required".to_string());
                    }
                    path.pop();
                }
                if *mode == UnknownKeysMode::Strict {
                    let extra: Vec<&str> = map
                        .keys()
                        .filter(|k| !fields.iter().any(|f| f.key == **k))
                        .map(|s| s.as_str())
                        .collect();
                    if !extra.is_empty() {
                        push(
                            issues,
                            path,
                            format!("Unrecognized key(s) in object: {}", extra.join(", ")),
                        );
                    }
                }
            }
            Self::Array {
                item,
                min,
                max,
                len,
            } => {
                let arr = match val.as_array() {
                    Some(a) => a,
                    None => {
                        push(issues, path, format!("Expected array, received {}", json_type(val)));
                        return;
                    }
                };
                if let Some(m) = min {
                    if arr.len() < *m {
                        push(issues, path, format!("Array must contain at least {m} element(s)"));
                    }
                }
                if let Some(m) = max {
                    if arr.len() > *m {
                        push(issues, path, format!("Array must contain at most {m} element(s)"));
                    }
                }
                if let Some(l) = len {
                    if arr.len() != *l {
                        push(issues, path, format!("Array must contain exactly {l} element(s)"));
                    }
                }
                for (i, elem) in arr.iter().enumerate() {
                    path.push(Value::Number(i.into()));
                    item.collect_issues(elem, path, issues);
                    path.pop();
                }
            }
            Self::Union(_) => {
                push(issues, path, "Value did not match any union variant".to_string());
            }
        }
    }
}

fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
