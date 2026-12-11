use crate::validator::CompiledValidator;
use regex::Regex;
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
pub const FLAG_NEEDS_IP: u32 = 1 << 5;
pub const FLAG_STREAM_BODY: u32 = 1 << 6;

pub const NOT_FOUND_ROUTE_ID: u32 = u32::MAX;
pub const OPTIONAL_ABSENT_LEN: u32 = u32::MAX;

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

/// Zero-heap-allocation container for matched route parameters up to 96 bytes.
/// Already encoded in exact wire format for `reqByteBuf`:
/// - `count == 0`: empty
/// - `count == 1 && !has_optional`: raw UTF-8 bytes of the single parameter
/// - otherwise: sequence of `(u32 LE len, bytes)` where `u32::MAX` denotes absent optional param.
pub enum PackedParams {
    Empty,
    Inline {
        count: u16,
        len: u8,
        buf: [u8; 96],
    },
    Heap {
        count: u16,
        buf: Vec<u8>,
    },
}

impl PackedParams {
    #[inline]
    pub fn count(&self) -> u32 {
        match self {
            Self::Empty => 0,
            Self::Inline { count, .. } | Self::Heap { count, .. } => *count as u32,
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Inline { len, buf, .. } => &buf[..*len as usize],
            Self::Heap { buf, .. } => buf.as_slice(),
        }
    }

    #[inline]
    fn from_single_raw(val: &[u8]) -> Self {
        if val.len() <= 96 {
            let mut buf = [0u8; 96];
            buf[..val.len()].copy_from_slice(val);
            Self::Inline {
                count: 1,
                len: val.len() as u8,
                buf,
            }
        } else {
            Self::Heap {
                count: 1,
                buf: val.to_vec(),
            }
        }
    }
}

struct ParamsPacker {
    inline: [u8; 96],
    inline_len: usize,
    heap: Option<Vec<u8>>,
    count: u16,
}

impl ParamsPacker {
    #[inline]
    fn new(count: usize) -> Self {
        Self {
            inline: [0u8; 96],
            inline_len: 0,
            heap: None,
            count: count as u16,
        }
    }

    #[inline]
    fn push_bytes(&mut self, data: &[u8]) {
        if let Some(ref mut v) = self.heap {
            v.extend_from_slice(data);
        } else if self.inline_len + data.len() <= 96 {
            self.inline[self.inline_len..self.inline_len + data.len()].copy_from_slice(data);
            self.inline_len += data.len();
        } else {
            let mut v = Vec::with_capacity(self.inline_len + data.len() + 32);
            v.extend_from_slice(&self.inline[..self.inline_len]);
            v.extend_from_slice(data);
            self.heap = Some(v);
        }
    }

    #[inline]
    fn push_param(&mut self, val: Option<&[u8]>) {
        match val {
            Some(bytes) => {
                self.push_bytes(&(bytes.len() as u32).to_le_bytes());
                self.push_bytes(bytes);
            }
            None => {
                self.push_bytes(&OPTIONAL_ABSENT_LEN.to_le_bytes());
            }
        }
    }

    #[inline]
    fn finish(self) -> PackedParams {
        if self.count == 0 {
            return PackedParams::Empty;
        }
        if let Some(buf) = self.heap {
            PackedParams::Heap {
                count: self.count,
                buf,
            }
        } else {
            PackedParams::Inline {
                count: self.count,
                len: self.inline_len as u8,
                buf: self.inline,
            }
        }
    }
}

pub struct RouteEntry {
    pub id: u32,
    pub flags: u32,
    pub param_names: Vec<String>,
    pub matchit_param_names: Vec<String>,
    pub has_optional_params: bool,
    pub body_validator: Option<CompiledValidator>,
}

/// Zero-allocation fallback matcher for routes with inline regex constraints,
/// prefix/suffix segments, or conflicting dynamic siblings
/// (e.g., `/users/:id{[0-9]+}` alongside `/users/:username`).
struct ConstrainedRoute {
    entry_idx: usize,
    segments: Vec<SegMatcher>,
}

enum SegMatcher {
    Static(String),
    Param {
        prefix: String,
        suffix: String,
        optional: bool,
        regex: Option<Regex>,
    },
    Wildcard {
        optional: bool,
    },
}

struct MethodRouter {
    static_routes: HashMap<String, usize>,
    constrained_routes: Vec<ConstrainedRoute>,
    param_router: matchit::Router<usize>,
    param_fallback: Vec<ConstrainedRoute>,
    wildcard_router: matchit::Router<usize>,
    wildcard_fallback: Vec<ConstrainedRoute>,
    has_dynamic: bool,
    has_params: bool,
    has_wildcards: bool,
}

impl MethodRouter {
    fn new() -> Self {
        Self {
            static_routes: HashMap::new(),
            constrained_routes: Vec::new(),
            param_router: matchit::Router::new(),
            param_fallback: Vec::new(),
            wildcard_router: matchit::Router::new(),
            wildcard_fallback: Vec::new(),
            has_dynamic: false,
            has_params: false,
            has_wildcards: false,
        }
    }
}

pub struct AppRouter {
    methods: [MethodRouter; METHOD_COUNT],
    pub routes: Vec<RouteEntry>,
    pub has_custom_not_found: bool,
    pub has_global_middleware: bool,
    pub has_stream_body_routes: bool,
}

pub struct MatchResult<'a> {
    pub entry: &'a RouteEntry,
    pub params: PackedParams,
}

struct ParsedSegment {
    kind: ParsedSegKind,
}

enum ParsedSegKind {
    Static(String),
    Param {
        name: String,
        prefix: String,
        suffix: String,
        optional: bool,
        regex_src: Option<String>,
    },
    Wildcard {
        name: String,
        optional: bool,
    },
}

fn parse_pattern_segments(pattern: &str) -> Result<Vec<ParsedSegment>, String> {
    if pattern == "/" || pattern.is_empty() {
        return Ok(Vec::new());
    }

    let raw_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let total = raw_segs.len();
    let mut parsed = Vec::with_capacity(total);
    let mut anon_wild_idx = 0usize;

    for (idx, seg) in raw_segs.iter().enumerate() {
        let is_last = idx + 1 == total;

        // 1. Catch-all wildcard: `*`, `*name`, `*name?`, `{*name}`
        if seg.starts_with('*') || (seg.starts_with("{*") && seg.ends_with('}')) {
            let inner = if seg.starts_with("{*") {
                &seg[2..seg.len() - 1]
            } else {
                &seg[1..]
            };
            let (base, optional) = match inner.strip_suffix('?') {
                Some(b) => (b, true),
                None => (inner, false),
            };
            if is_last {
                let name = if base.is_empty() {
                    let n = if anon_wild_idx == 0 {
                        "*".to_string()
                    } else {
                        format!("*{anon_wild_idx}")
                    };
                    anon_wild_idx += 1;
                    n
                } else {
                    base.to_string()
                };
                parsed.push(ParsedSegment {
                    kind: ParsedSegKind::Wildcard { name, optional },
                });
            } else {
                // Mid-path single-segment wildcard: `/api/*/status`
                let name = if base.is_empty() {
                    let n = if anon_wild_idx == 0 {
                        "*".to_string()
                    } else {
                        format!("*{anon_wild_idx}")
                    };
                    anon_wild_idx += 1;
                    n
                } else {
                    base.to_string()
                };
                parsed.push(ParsedSegment {
                    kind: ParsedSegKind::Param {
                        name,
                        prefix: String::new(),
                        suffix: String::new(),
                        optional,
                        regex_src: None,
                    },
                });
            }
            continue;
        }

        // 2. Dynamic parameter segment: `:id`, `:id?`, `:id{[0-9]+}`, `prefix-:id.json`, `{id}`
        if let Some(colon_pos) = seg.find(':') {
            let prefix = seg[..colon_pos].to_string();
            let after_colon = &seg[colon_pos + 1..];

            // Extract param name, optional `{regex}`, optional `?`, and static suffix
            let mut name_end = 0usize;
            for (i, ch) in after_colon.char_indices() {
                if ch.is_ascii_alphanumeric() || ch == '_' {
                    name_end = i + ch.len_utf8();
                } else {
                    break;
                }
            }
            if name_end == 0 {
                parsed.push(ParsedSegment {
                    kind: ParsedSegKind::Static((*seg).to_string()),
                });
                continue;
            }
            let name = after_colon[..name_end].to_string();
            let mut rest = &after_colon[name_end..];
            let mut regex_src = None;
            let mut optional = false;

            if rest.starts_with('{') {
                if let Some(close_brace) = find_matching_brace(rest) {
                    regex_src = Some(rest[1..close_brace].to_string());
                    rest = &rest[close_brace + 1..];
                }
            }
            if let Some(r) = rest.strip_prefix('?') {
                optional = true;
                rest = r;
            }
            let suffix = rest.to_string();

            parsed.push(ParsedSegment {
                kind: ParsedSegKind::Param {
                    name,
                    prefix,
                    suffix,
                    optional,
                    regex_src,
                },
            });
            continue;
        }

        if seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2 {
            let inner = &seg[1..seg.len() - 1];
            let (name, optional) = match inner.strip_suffix('?') {
                Some(b) => (b.to_string(), true),
                None => (inner.to_string(), false),
            };
            parsed.push(ParsedSegment {
                kind: ParsedSegKind::Param {
                    name,
                    prefix: String::new(),
                    suffix: String::new(),
                    optional,
                    regex_src: None,
                },
            });
            continue;
        }

        parsed.push(ParsedSegment {
            kind: ParsedSegKind::Static((*seg).to_string()),
        });
    }

    Ok(parsed)
}

fn find_matching_brace(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// Maps JS parameter names like `*` or `*1` to safe `matchit` identifiers.
fn to_matchit_param_name(name: &str) -> String {
    if let Some(rest) = name.strip_prefix('*') {
        if rest.is_empty() {
            "__rpp_w".to_string()
        } else {
            format!("__rpp_w{rest}")
        }
    } else {
        name.to_string()
    }
}

/// Generates all matchit path expansions for optional trailing parameters/wildcards.
fn expand_matchit_paths(segments: &[ParsedSegment]) -> Vec<String> {
    let mut results = Vec::new();
    let mut active_len = segments.len();

    loop {
        let mut path = String::new();
        for seg in &segments[..active_len] {
            path.push('/');
            match &seg.kind {
                ParsedSegKind::Static(s) => path.push_str(s),
                ParsedSegKind::Param {
                    name,
                    prefix,
                    suffix,
                    ..
                } => {
                    let safe = to_matchit_param_name(name);
                    path.push_str(prefix);
                    path.push('{');
                    path.push_str(&safe);
                    path.push('}');
                    path.push_str(suffix);
                }
                ParsedSegKind::Wildcard { name, .. } => {
                    let safe = to_matchit_param_name(name);
                    path.push_str("{*");
                    path.push_str(&safe);
                    path.push('}');
                }
            }
        }
        if path.is_empty() {
            path.push('/');
        }
        results.push(path);

        if active_len == 0 {
            break;
        }
        let is_opt = match &segments[active_len - 1].kind {
            ParsedSegKind::Param { optional, .. } => *optional,
            ParsedSegKind::Wildcard { optional, .. } => *optional,
            ParsedSegKind::Static(_) => false,
        };
        if !is_opt {
            break;
        }
        active_len -= 1;
    }

    results
}

fn build_constrained_matcher(entry_idx: usize, segments: &[ParsedSegment]) -> Result<ConstrainedRoute, String> {
    let mut out = Vec::with_capacity(segments.len());
    for seg in segments {
        match &seg.kind {
            ParsedSegKind::Static(s) => out.push(SegMatcher::Static(s.clone())),
            ParsedSegKind::Param {
                prefix,
                suffix,
                optional,
                regex_src,
                ..
            } => {
                let re = match regex_src {
                    Some(src) => Some(
                        Regex::new(&format!("^(?:{src})$"))
                            .map_err(|e| format!("Invalid route param regex `{src}`: {e}"))?,
                    ),
                    None => None,
                };
                out.push(SegMatcher::Param {
                    prefix: prefix.clone(),
                    suffix: suffix.clone(),
                    optional: *optional,
                    regex: re,
                });
            }
            ParsedSegKind::Wildcard { optional, .. } => {
                out.push(SegMatcher::Wildcard {
                    optional: *optional,
                });
            }
        }
    }
    Ok(ConstrainedRoute {
        entry_idx,
        segments: out,
    })
}

/// Reads the next non-empty `/`-delimited segment from `bytes` starting at `*pos`.
#[inline]
fn next_path_segment<'a>(path: &'a str, pos: &mut usize) -> Option<&'a str> {
    let bytes = path.as_bytes();
    let len = bytes.len();
    while *pos < len && bytes[*pos] == b'/' {
        *pos += 1;
    }
    if *pos >= len {
        return None;
    }
    let start = *pos;
    match memchr::memchr(b'/', &bytes[start..]) {
        Some(rel) => {
            *pos = start + rel;
            Some(&path[start..start + rel])
        }
        None => {
            *pos = len;
            Some(&path[start..len])
        }
    }
}

impl ConstrainedRoute {
    /// Zero-heap-allocation path matcher for regex-constrained, affix, and sibling-conflict routes.
    #[inline]
    fn try_match(&self, path: &str, entry: &RouteEntry) -> Option<PackedParams> {
        let pcount = entry.param_names.len();
        let single_raw = pcount == 1 && !entry.has_optional_params;
        let mut packer = if single_raw {
            ParamsPacker::new(0)
        } else {
            ParamsPacker::new(pcount)
        };
        let mut single_val: Option<PackedParams> = None;

        let bytes = path.as_bytes();
        let len = bytes.len();
        let mut pos = 0usize;

        for seg in &self.segments {
            match seg {
                SegMatcher::Static(expected) => {
                    let raw = next_path_segment(path, &mut pos)?;
                    if raw != expected.as_str() {
                        return None;
                    }
                }
                SegMatcher::Param {
                    prefix,
                    suffix,
                    optional,
                    regex,
                } => {
                    let Some(raw_seg) = next_path_segment(path, &mut pos) else {
                        if *optional {
                            packer.push_param(None);
                            continue;
                        }
                        return None;
                    };
                    let after_pre = raw_seg.strip_prefix(prefix.as_str())?;
                    let core = after_pre.strip_suffix(suffix.as_str())?;
                    if core.is_empty() {
                        return None;
                    }
                    let decoded = percent_decode_cow(core);
                    if let Some(re) = regex {
                        if !re.is_match(decoded.as_ref()) {
                            return None;
                        }
                    }
                    if single_raw {
                        single_val = Some(PackedParams::from_single_raw(decoded.as_bytes()));
                    } else {
                        packer.push_param(Some(decoded.as_bytes()));
                    }
                }
                SegMatcher::Wildcard { optional } => {
                    while pos < len && bytes[pos] == b'/' {
                        pos += 1;
                    }
                    if pos >= len {
                        if !*optional {
                            return None;
                        }
                        packer.push_param(None);
                    } else {
                        let rest = &path[pos..len];
                        let trimmed = rest.trim_end_matches('/');
                        pos = len;
                        if trimmed.is_empty() {
                            if !*optional {
                                return None;
                            }
                            packer.push_param(None);
                        } else {
                            let decoded = percent_decode_cow(trimmed);
                            if single_raw {
                                single_val = Some(PackedParams::from_single_raw(decoded.as_bytes()));
                            } else {
                                packer.push_param(Some(decoded.as_bytes()));
                            }
                        }
                    }
                }
            }
        }

        // Ensure no unconsumed non-empty segments remain
        while pos < len && bytes[pos] == b'/' {
            pos += 1;
        }
        if pos < len {
            return None;
        }

        if single_raw {
            return single_val;
        }
        Some(packer.finish())
    }
}

impl AppRouter {
    pub fn new() -> Self {
        Self {
            methods: std::array::from_fn(|_| MethodRouter::new()),
            routes: Vec::new(),
            has_custom_not_found: false,
            has_global_middleware: false,
            has_stream_body_routes: false,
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

        let segments = parse_pattern_segments(pattern)?;
        let mut param_names = Vec::new();
        let mut matchit_param_names = Vec::new();
        let mut has_optional_params = false;
        let mut is_dynamic = false;
        let mut has_regex_or_affix = false;
        let mut has_wildcard = false;

        for seg in &segments {
            match &seg.kind {
                ParsedSegKind::Static(_) => {}
                ParsedSegKind::Param {
                    name,
                    prefix,
                    suffix,
                    optional,
                    regex_src,
                } => {
                    is_dynamic = true;
                    if *optional {
                        has_optional_params = true;
                    }
                    if !prefix.is_empty() || !suffix.is_empty() {
                        has_regex_or_affix = true;
                    }
                    if regex_src.is_some() {
                        has_regex_or_affix = true;
                    }
                    matchit_param_names.push(to_matchit_param_name(name));
                    param_names.push(name.clone());
                }
                ParsedSegKind::Wildcard { name, optional } => {
                    is_dynamic = true;
                    has_wildcard = true;
                    if *optional {
                        has_optional_params = true;
                    }
                    matchit_param_names.push(to_matchit_param_name(name));
                    param_names.push(name.clone());
                }
            }
        }

        let body_validator = match body_schema_json {
            Some(json) => Some(CompiledValidator::from_json(json)?),
            None => None,
        };

        let entry_idx = self.routes.len();
        if (flags & FLAG_STREAM_BODY) != 0 {
            self.has_stream_body_routes = true;
        }
        self.routes.push(RouteEntry {
            id: route_id,
            flags,
            param_names,
            matchit_param_names,
            has_optional_params,
            body_validator,
        });

        let mr = &mut self.methods[method_idx];
        if !is_dynamic {
            let static_path = expand_matchit_paths(&segments)
                .into_iter()
                .next()
                .unwrap_or_else(|| "/".to_string());
            mr.static_routes.insert(static_path, entry_idx);
            return Ok(());
        }

        mr.has_dynamic = true;

        // Routes with regex constraints or prefix/suffix segments use the zero-alloc
        // constrained matcher, keeping non-wildcard routes ahead of generic params and
        // wildcard routes in wildcard_fallback.
        if has_regex_or_affix {
            let matcher = build_constrained_matcher(entry_idx, &segments)?;
            if has_wildcard {
                mr.has_wildcards = true;
                mr.wildcard_fallback.push(matcher);
            } else {
                mr.constrained_routes.push(matcher);
            }
            return Ok(());
        }

        let expanded = expand_matchit_paths(&segments);
        for matchit_path in expanded {
            let is_path_static = !matchit_path.contains('{');
            let is_path_wildcard = matchit_path.contains("{*");
            if is_path_static {
                mr.static_routes.entry(matchit_path).or_insert(entry_idx);
            } else if is_path_wildcard {
                mr.has_wildcards = true;
                if mr.wildcard_router.insert(matchit_path, entry_idx).is_err() {
                    mr.wildcard_fallback
                        .push(build_constrained_matcher(entry_idx, &segments)?);
                    break;
                }
            } else {
                mr.has_params = true;
                if mr.param_router.insert(matchit_path, entry_idx).is_err() {
                    // Conflicting sibling dynamic route (e.g. `/users/:id` + `/users/:userId/posts`)
                    mr.param_fallback
                        .push(build_constrained_matcher(entry_idx, &segments)?);
                    break;
                }
            }
        }

        Ok(())
    }

    #[inline]
    fn pack_matchit_result<'a>(
        &'a self,
        matched: matchit::Match<'_, '_, &usize>,
    ) -> MatchResult<'a> {
        let entry = &self.routes[*matched.value];
        let pcount = entry.matchit_param_names.len();

        if pcount == 0 {
            return MatchResult {
                entry,
                params: PackedParams::Empty,
            };
        }

        if pcount == 1 && !entry.has_optional_params {
            let raw = matched
                .params
                .get(entry.matchit_param_names[0].as_str())
                .unwrap_or("");
            let decoded = percent_decode_cow(raw);
            return MatchResult {
                entry,
                params: PackedParams::from_single_raw(decoded.as_bytes()),
            };
        }

        let mut packer = ParamsPacker::new(pcount);
        for name in &entry.matchit_param_names {
            match matched.params.get(name.as_str()) {
                Some(raw) => {
                    let decoded = percent_decode_cow(raw);
                    packer.push_param(Some(decoded.as_bytes()));
                }
                None => packer.push_param(None),
            }
        }
        MatchResult {
            entry,
            params: packer.finish(),
        }
    }

    #[inline]
    pub fn lookup(&self, method_idx: usize, path: &str) -> Option<MatchResult<'_>> {
        let mr = &self.methods[method_idx];

        // 1. O(1) static exact match (highest specificity)
        if let Some(&entry_idx) = mr.static_routes.get(path) {
            let entry = &self.routes[entry_idx];
            if entry.has_optional_params {
                let mut packer = ParamsPacker::new(entry.param_names.len());
                for _ in &entry.param_names {
                    packer.push_param(None);
                }
                return Some(MatchResult {
                    entry,
                    params: packer.finish(),
                });
            }
            return Some(MatchResult {
                entry,
                params: PackedParams::Empty,
            });
        }

        if !mr.has_dynamic {
            return None;
        }

        // 2. Regex-constrained / affix non-wildcard routes
        if !mr.constrained_routes.is_empty() {
            for cr in &mr.constrained_routes {
                let entry = &self.routes[cr.entry_idx];
                if let Some(params) = cr.try_match(path, entry) {
                    return Some(MatchResult { entry, params });
                }
            }
        }

        // 3. Zero-allocation matchit radix-tree lookup for dynamic param routes
        if mr.has_params {
            if let Ok(matched) = mr.param_router.at(path) {
                return Some(self.pack_matchit_result(matched));
            }
            if !mr.param_fallback.is_empty() {
                for cr in &mr.param_fallback {
                    let entry = &self.routes[cr.entry_idx];
                    if let Some(params) = cr.try_match(path, entry) {
                        return Some(MatchResult { entry, params });
                    }
                }
            }
        }

        // 4. Zero-allocation matchit radix-tree lookup for catch-all wildcard routes
        if mr.has_wildcards {
            if let Ok(matched) = mr.wildcard_router.at(path) {
                return Some(self.pack_matchit_result(matched));
            }
            if !mr.wildcard_fallback.is_empty() {
                for cr in &mr.wildcard_fallback {
                    let entry = &self.routes[cr.entry_idx];
                    if let Some(params) = cr.try_match(path, entry) {
                        return Some(MatchResult { entry, params });
                    }
                }
            }
        }

        None
    }
}

#[inline]
fn percent_decode_cow(s: &str) -> std::borrow::Cow<'_, str> {
    if memchr::memchr(b'%', s.as_bytes()).is_none() {
        return std::borrow::Cow::Borrowed(s);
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
    match String::from_utf8(out) {
        Ok(decoded) => std::borrow::Cow::Owned(decoded),
        Err(_) => std::borrow::Cow::Borrowed(s),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_packed(entry: &RouteEntry, packed: &PackedParams) -> Vec<(String, Option<String>)> {
        let count = packed.count() as usize;
        assert_eq!(count, entry.param_names.len());
        if count == 0 {
            return Vec::new();
        }
        let bytes = packed.as_bytes();
        if count == 1 && !entry.has_optional_params {
            return vec![(
                entry.param_names[0].clone(),
                Some(String::from_utf8(bytes.to_vec()).unwrap()),
            )];
        }
        let mut cursor = 0usize;
        let mut out = Vec::with_capacity(count);
        for name in &entry.param_names {
            let len = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap());
            cursor += 4;
            if len == OPTIONAL_ABSENT_LEN {
                out.push((name.clone(), None));
            } else {
                let end = cursor + len as usize;
                let s = String::from_utf8(bytes[cursor..end].to_vec()).unwrap();
                cursor = end;
                out.push((name.clone(), Some(s)));
            }
        }
        assert_eq!(cursor, bytes.len());
        out
    }

    #[test]
    fn test_dynamic_wildcard_regex_optional_and_priority() {
        let mut router = AppRouter::new();
        router.add_route("GET", "/users/me", 1, 0, None).unwrap();
        router.add_route("GET", "/users/:id{[0-9]+}", 2, 0, None).unwrap();
        router.add_route("GET", "/users/:username", 3, 0, None).unwrap();
        router.add_route("GET", "/users/*rest", 4, 0, None).unwrap();
        router.add_route("GET", "/orgs/:orgId/repos/:repoId/issues/:issueId", 5, 0, None).unwrap();
        router.add_route("GET", "/archive/:year/:month?", 6, 0, None).unwrap();
        router.add_route("GET", "/docs/*slug?", 7, 0, None).unwrap();
        router.add_route("GET", "/assets/*", 8, 0, None).unwrap();
        router.add_route("GET", "/api/*/status", 9, 0, None).unwrap();
        router.add_route("GET", "/files/:name.json", 10, 0, None).unwrap();
        router.add_route("GET", "/users/:userId/posts", 11, 0, None).unwrap();
        router.add_route("GET", "/optional-num/:id{[0-9]+}?", 12, 0, None).unwrap();

        // Priority: static > regex > dynamic > wildcard
        let m = router.lookup(METHOD_GET, "/users/me").unwrap();
        assert_eq!(m.entry.id, 1);

        let m = router.lookup(METHOD_GET, "/users/42").unwrap();
        assert_eq!(m.entry.id, 2);
        assert_eq!(decode_packed(m.entry, &m.params), vec![("id".into(), Some("42".into()))]);

        let m = router.lookup(METHOD_GET, "/users/alice").unwrap();
        assert_eq!(m.entry.id, 3);
        assert_eq!(decode_packed(m.entry, &m.params), vec![("username".into(), Some("alice".into()))]);

        // Sibling conflict (`/users/:userId/posts` alongside `/users/:username`)
        let m = router.lookup(METHOD_GET, "/users/99/posts").unwrap();
        assert_eq!(m.entry.id, 11);
        assert_eq!(decode_packed(m.entry, &m.params), vec![("userId".into(), Some("99".into()))]);

        // Wildcard under `/users/*rest`
        let m = router.lookup(METHOD_GET, "/users/alice/settings/profile").unwrap();
        assert_eq!(m.entry.id, 4);
        assert_eq!(decode_packed(m.entry, &m.params), vec![("rest".into(), Some("alice/settings/profile".into()))]);

        // Deep multi-param
        let m = router.lookup(METHOD_GET, "/orgs/acme/repos/rpp/issues/777").unwrap();
        assert_eq!(m.entry.id, 5);
        assert_eq!(
            decode_packed(m.entry, &m.params),
            vec![
                ("orgId".into(), Some("acme".into())),
                ("repoId".into(), Some("rpp".into())),
                ("issueId".into(), Some("777".into())),
            ]
        );

        // Optional trailing param
        let m = router.lookup(METHOD_GET, "/archive/2026").unwrap();
        assert_eq!(m.entry.id, 6);
        assert_eq!(
            decode_packed(m.entry, &m.params),
            vec![("year".into(), Some("2026".into())), ("month".into(), None)]
        );
        let m = router.lookup(METHOD_GET, "/archive/2026/12").unwrap();
        assert_eq!(m.entry.id, 6);
        assert_eq!(
            decode_packed(m.entry, &m.params),
            vec![("year".into(), Some("2026".into())), ("month".into(), Some("12".into()))]
        );

        // Optional catch-all wildcard
        let m = router.lookup(METHOD_GET, "/docs").unwrap();
        assert_eq!(m.entry.id, 7);
        assert_eq!(decode_packed(m.entry, &m.params), vec![("slug".into(), None)]);
        let m = router.lookup(METHOD_GET, "/docs/guide/routing").unwrap();
        assert_eq!(m.entry.id, 7);
        assert_eq!(
            decode_packed(m.entry, &m.params),
            vec![("slug".into(), Some("guide/routing".into()))]
        );

        // Anonymous catch-all wildcard
        let m = router.lookup(METHOD_GET, "/assets/img/logo.png").unwrap();
        assert_eq!(m.entry.id, 8);
        assert_eq!(
            decode_packed(m.entry, &m.params),
            vec![("*".into(), Some("img/logo.png".into()))]
        );

        // Mid-path anonymous single-segment wildcard
        let m = router.lookup(METHOD_GET, "/api/v2/status").unwrap();
        assert_eq!(m.entry.id, 9);
        assert_eq!(decode_packed(m.entry, &m.params), vec![("*".into(), Some("v2".into()))]);

        // Prefix/suffix segment
        let m = router.lookup(METHOD_GET, "/files/report.json").unwrap();
        assert_eq!(m.entry.id, 10);
        assert_eq!(decode_packed(m.entry, &m.params), vec![("name".into(), Some("report".into()))]);
        assert!(router.lookup(METHOD_GET, "/files/report.xml").is_none());

        // Optional regex-constrained param
        let m = router.lookup(METHOD_GET, "/optional-num").unwrap();
        assert_eq!(m.entry.id, 12);
        assert_eq!(decode_packed(m.entry, &m.params), vec![("id".into(), None)]);
        let m = router.lookup(METHOD_GET, "/optional-num/123").unwrap();
        assert_eq!(m.entry.id, 12);
        assert_eq!(decode_packed(m.entry, &m.params), vec![("id".into(), Some("123".into()))]);
        assert!(router.lookup(METHOD_GET, "/optional-num/abc").is_none());
    }

    #[test]
    fn test_order_independent_priority_and_root_wildcard() {
        let mut router = AppRouter::new();
        // Register broadest routes first, most specific last
        router.add_route("GET", "/*path?", 1, 0, None).unwrap();
        router.add_route("GET", "/users/*rest", 2, 0, None).unwrap();
        router.add_route("GET", "/users/:username", 3, 0, None).unwrap();
        router.add_route("GET", "/users/:id{[0-9]+}", 4, 0, None).unwrap();
        router.add_route("GET", "/users/me", 5, 0, None).unwrap();

        assert_eq!(router.lookup(METHOD_GET, "/users/me").unwrap().entry.id, 5);
        assert_eq!(router.lookup(METHOD_GET, "/users/42").unwrap().entry.id, 4);
        assert_eq!(router.lookup(METHOD_GET, "/users/alice").unwrap().entry.id, 3);
        assert_eq!(router.lookup(METHOD_GET, "/users/alice/edit").unwrap().entry.id, 2);

        let root = router.lookup(METHOD_GET, "/").unwrap();
        assert_eq!(root.entry.id, 1);
        assert_eq!(decode_packed(root.entry, &root.params), vec![("path".into(), None)]);

        let deep = router.lookup(METHOD_GET, "/any/nested/path").unwrap();
        assert_eq!(deep.entry.id, 1);
        assert_eq!(
            decode_packed(deep.entry, &deep.params),
            vec![("path".into(), Some("any/nested/path".into()))]
        );
    }
}
