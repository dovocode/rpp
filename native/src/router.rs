use crate::validator::CompiledValidator;
use std::collections::HashMap;

pub const METHOD_GET: usize = 0;
pub const METHOD_POST: usize = 1;
pub const METHOD_PUT: usize = 2;
pub const METHOD_DELETE: usize = 3;
pub const METHOD_PATCH: usize = 4;
pub const METHOD_HEAD: usize = 5;
pub const METHOD_OPTIONS: usize = 6;
pub const METHOD_COUNT: usize = 7;

pub const FLAG_NEEDS_QUERY: u32 = 1 << 1;
pub const FLAG_NEEDS_HEADERS: u32 = 1 << 2;
pub const FLAG_NEEDS_BODY: u32 = 1 << 3;
pub const FLAG_NEEDS_PATH: u32 = 1 << 4;

pub const NOT_FOUND_ROUTE_ID: u32 = u32::MAX;

pub fn method_to_index(method: &str) -> Option<usize> {
    match method {
        "GET" => Some(METHOD_GET),
        "POST" => Some(METHOD_POST),
        "PUT" => Some(METHOD_PUT),
        "DELETE" => Some(METHOD_DELETE),
        "PATCH" => Some(METHOD_PATCH),
        "HEAD" => Some(METHOD_HEAD),
        "OPTIONS" => Some(METHOD_OPTIONS),
        _ => None,
    }
}

pub struct RouteEntry {
    pub id: u32,
    pub flags: u32,
    pub param_names: Vec<String>,
    pub body_validator: Option<CompiledValidator>,
}

pub struct MethodRouter {
    static_routes: HashMap<String, usize>,
    dynamic_router: matchit::Router<usize>,
    has_dynamic: bool,
}

impl MethodRouter {
    fn new() -> Self {
        Self {
            static_routes: HashMap::new(),
            dynamic_router: matchit::Router::new(),
            has_dynamic: false,
        }
    }
}

pub struct AppRouter {
    methods: [MethodRouter; METHOD_COUNT],
    pub routes: Vec<RouteEntry>,
    pub has_custom_not_found: bool,
    pub has_global_middleware: bool,
}

pub struct MatchResult<'a> {
    pub entry: &'a RouteEntry,
    pub params: Vec<String>,
}

/// Converts Express/Hono style `/users/:id/files/*rest` into matchit 0.8 `{id}` / `{*rest}`
/// and returns `(matchit_path, param_names, is_dynamic)`.
pub fn normalize_pattern(pattern: &str) -> (String, Vec<String>, bool) {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut params = Vec::new();
    let mut is_dynamic = false;

    if pattern == "/" {
        return ("/".to_string(), params, false);
    }

    for seg in pattern.split('/') {
        if seg.is_empty() {
            continue;
        }
        out.push('/');
        if let Some(name) = seg.strip_prefix(':') {
            is_dynamic = true;
            params.push(name.to_string());
            out.push('{');
            out.push_str(name);
            out.push('}');
        } else if let Some(rest) = seg.strip_prefix('*') {
            is_dynamic = true;
            let name = if rest.is_empty() { "wildcard" } else { rest };
            params.push(name.to_string());
            out.push_str("{*");
            out.push_str(name);
            out.push('}');
        } else if seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2 {
            is_dynamic = true;
            let inner = &seg[1..seg.len() - 1];
            let name = inner.strip_prefix('*').unwrap_or(inner);
            params.push(name.to_string());
            out.push_str(seg);
        } else {
            out.push_str(seg);
        }
    }

    if out.is_empty() {
        out.push('/');
    }

    (out, params, is_dynamic)
}

impl AppRouter {
    pub fn new() -> Self {
        Self {
            methods: std::array::from_fn(|_| MethodRouter::new()),
            routes: Vec::new(),
            has_custom_not_found: false,
            has_global_middleware: false,
        }
    }

    pub fn add_route(
        &mut self,
        method: &str,
        pattern: &str,
        route_id: u32,
        flags: u32,
        body_schema_json: Option<&str>,
    ) -> Result<(), String> {
        let method_idx = method_to_index(method)
            .ok_or_else(|| format!("Unsupported HTTP method: {method}"))?;

        let (normalized, param_names, is_dynamic) = normalize_pattern(pattern);

        let body_validator = match body_schema_json {
            Some(json) => Some(CompiledValidator::from_json(json)?),
            None => None,
        };

        let entry_idx = self.routes.len();
        self.routes.push(RouteEntry {
            id: route_id,
            flags,
            param_names,
            body_validator,
        });

        let mr = &mut self.methods[method_idx];
        if !is_dynamic {
            mr.static_routes.insert(normalized, entry_idx);
        } else {
            mr.dynamic_router
                .insert(normalized, entry_idx)
                .map_err(|e| format!("Route registration error for {method} {pattern}: {e}"))?;
            mr.has_dynamic = true;
        }

        Ok(())
    }

    #[inline]
    pub fn lookup(&self, method_idx: usize, path: &str) -> Option<MatchResult<'_>> {
        let mr = &self.methods[method_idx];
        if let Some(&entry_idx) = mr.static_routes.get(path) {
            return Some(MatchResult {
                entry: &self.routes[entry_idx],
                params: Vec::new(),
            });
        }
        if mr.has_dynamic {
            if let Ok(matched) = mr.dynamic_router.at(path) {
                let entry = &self.routes[*matched.value];
                let mut params = Vec::with_capacity(entry.param_names.len());
                for name in &entry.param_names {
                    let raw = matched.params.get(name.as_str()).unwrap_or("");
                    params.push(percent_decode_if_needed(raw));
                }
                return Some(MatchResult { entry, params });
            }
        }
        None
    }
}

#[inline]
fn percent_decode_if_needed(s: &str) -> String {
    if !s.as_bytes().contains(&b'%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

#[inline]
fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
