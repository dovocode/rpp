use crate::http::{
    classify_content_type, BodyStreamRx, DateCache, HttpResponse, PendingRequest, ResponseSink,
    SmallBytes, CT_FORM_URLENC, CT_HTML, CT_JSON, CT_NONE, CT_OCTET, CT_TEXT, CT_TOML, IN_CT_JSON,
    IN_CT_MULTIPART, IN_CT_NONE,
};
use crate::middleware::{
    encoding_header_value, NativeMiddlewareStack, RateLimitDecision, ENC_NONE,
};
use crate::router::{
    method_to_index, AppRouter, PackedParams, FLAG_NEEDS_BODY, FLAG_NEEDS_HEADERS, FLAG_NEEDS_IP,
    FLAG_NEEDS_PATH, FLAG_NEEDS_QUERY, FLAG_STREAM_BODY, METHOD_HEAD, METHOD_OPTIONS,
    NOT_FOUND_ROUTE_ID,
};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Response, StatusCode, Uri};
use std::sync::OnceLock;
use tokio::sync::mpsc;

static CL_CACHE: OnceLock<Vec<HeaderValue>> = OnceLock::new();

#[inline]
fn content_length_header_value(len: usize) -> HeaderValue {
    if len <= 512 {
        let table = CL_CACHE.get_or_init(|| {
            (0..=512)
                .map(|n| HeaderValue::from_str(&n.to_string()).unwrap())
                .collect()
        });
        return table[len].clone();
    }
    let mut itoa_buf = itoa::Buffer::new();
    HeaderValue::from_str(itoa_buf.format(len)).unwrap()
}

pub struct ResponseBuildCtx {
    pub is_head: bool,
    pub has_native_mw: bool,
    pub origin: Option<Vec<u8>>,
    pub rate_decision: Option<RateLimitDecision>,
    pub req_id_header: Option<Vec<u8>>,
    pub accept_enc: u8,
}

pub enum PreparedDispatch {
    Immediate((Response<()>, Bytes)),
    ImmediateStream((Response<()>, mpsc::UnboundedReceiver<Option<Vec<u8>>>)),
    Pending {
        pending: PendingRequest,
        ctx: ResponseBuildCtx,
    },
}

/// Synchronously runs Rust core middlewares, radix-tree routing, and native JSON pre-validation
/// for an HTTP/2 or HTTP/3 request — returning either an immediate response (preflight/401/429/400/404)
/// or a `PendingRequest` ready to be dispatched singly or batched via `enqueue_many`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_http_request_with_sink<F>(
    method_str: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: Vec<u8>,
    peer_ip: &str,
    router: &AppRouter,
    middlewares: &NativeMiddlewareStack,
    date_cache: &DateCache,
    alt_svc_hv: Option<&HeaderValue>,
    make_sink: F,
) -> PreparedDispatch
where
    F: FnOnce() -> ResponseSink,
{
    prepare_http_request_with_sink_and_stream(
        method_str,
        uri,
        headers,
        body,
        None,
        peer_ip,
        router,
        middlewares,
        date_cache,
        alt_svc_hv,
        make_sink,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_http_request_with_sink_and_stream<F>(
    method_str: &str,
    uri: &Uri,
    headers: &HeaderMap,
    mut body: Vec<u8>,
    body_stream: Option<BodyStreamRx>,
    peer_ip: &str,
    router: &AppRouter,
    middlewares: &NativeMiddlewareStack,
    date_cache: &DateCache,
    alt_svc_hv: Option<&HeaderValue>,
    make_sink: F,
) -> PreparedDispatch
where
    F: FnOnce() -> ResponseSink,
{
    let has_native_mw = !middlewares.is_empty();

    let method_idx = match method_to_index(method_str) {
        Some(idx) => idx,
        None => {
            return PreparedDispatch::Immediate(build_http_response(
                HttpResponse::simple_slice(405, CT_TEXT, b"Method Not Allowed"),
                date_cache,
                false,
                None,
                None,
                None,
                None,
                ENC_NONE,
                alt_svc_hv,
            ));
        }
    };
    let is_head = method_idx == METHOD_HEAD;
    let path_str = uri.path();
    let query_opt = uri.query();

    // Only inspect Content-Type when there is a body or body stream
    let in_ct = if !body.is_empty() || body_stream.is_some() {
        headers
            .get(http::header::CONTENT_TYPE)
            .map(|v| classify_content_type(v.as_bytes()))
            .unwrap_or(IN_CT_NONE)
    } else {
        IN_CT_NONE
    };

    let mut origin_owned: Option<Vec<u8>> = None;
    let mut rate_decision: Option<RateLimitDecision> = None;
    let mut req_id_owned: Option<Vec<u8>> = None;
    let mut accept_enc = ENC_NONE;
    let mut jwt_payload: Option<Vec<u8>> = None;

    if has_native_mw {
        let origin = if middlewares.cors.is_some() {
            headers.get(http::header::ORIGIN).map(|v| v.as_bytes())
        } else {
            None
        };
        let ac_req_headers = if middlewares.cors.is_some() {
            headers
                .get("access-control-request-headers")
                .map(|v| v.as_bytes())
        } else {
            None
        };
        let auth_header = if middlewares.jwt_auth.is_some() {
            headers
                .get(http::header::AUTHORIZATION)
                .map(|v| v.as_bytes())
        } else {
            None
        };
        let cookie_joined: Option<Vec<u8>> = if middlewares
            .jwt_auth
            .as_ref()
            .and_then(|j| j.cookie_name())
            .is_some()
        {
            let mut it = headers.get_all(http::header::COOKIE).iter();
            if let Some(first) = it.next() {
                if let Some(second) = it.next() {
                    let mut buf = Vec::with_capacity(first.len() + second.len() + 2);
                    buf.extend_from_slice(first.as_bytes());
                    buf.extend_from_slice(b"; ");
                    buf.extend_from_slice(second.as_bytes());
                    for next_c in it {
                        buf.extend_from_slice(b"; ");
                        buf.extend_from_slice(next_c.as_bytes());
                    }
                    Some(buf)
                } else {
                    Some(first.as_bytes().to_vec())
                }
            } else {
                None
            }
        } else {
            None
        };
        let cookie_header = cookie_joined.as_deref();
        if let Some(ref comp) = middlewares.compression {
            accept_enc = headers
                .get(http::header::ACCEPT_ENCODING)
                .map(|v| comp.negotiate(v.as_bytes()))
                .unwrap_or(ENC_NONE);
        }
        let req_id_header = middlewares
            .request_id
            .as_ref()
            .and_then(|r| headers.get(r.header_name()))
            .map(|v| v.as_bytes());

        // 1. CORS Preflight -> 204 directly in Rust
        if method_idx == METHOD_OPTIONS {
            if let Some(ref cors) = middlewares.cors {
                if origin.is_some() {
                    let mut extra = Vec::with_capacity(256);
                    cors.write_preflight_headers(origin, ac_req_headers, &mut extra);
                    if let Some(ref sec) = middlewares.security_headers {
                        sec.write_headers(&mut extra);
                    }
                    if let Some(ref rid) = middlewares.request_id {
                        rid.write_header(req_id_header, &mut extra);
                    }
                    let resp = HttpResponse {
                        status: 204,
                        content_type: CT_NONE,
                        body: SmallBytes::Empty,
                        extra_headers: extra,
                        stream_rx: None,
                    };
                    return PreparedDispatch::Immediate(build_http_response(
                        resp,
                        date_cache,
                        false,
                        None,
                        None,
                        None,
                        None,
                        ENC_NONE,
                        alt_svc_hv,
                    ));
                }
            }
        }

        // 2. Native Sharded Rate Limiter -> 429 directly in Rust
        if let Some(ref rl) = middlewares.rate_limiter {
            let key_owned = rl
                .key_header_name()
                .and_then(|k| headers.get(k))
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string());
            let key = key_owned.as_deref().unwrap_or(peer_ip);
            let dec = rl.check(key);
            let allowed = dec.allowed;
            rate_decision = Some(dec);
            if !allowed {
                return PreparedDispatch::Immediate(build_http_response(
                    HttpResponse::simple_slice(
                        429,
                        CT_JSON,
                        b"{\"error\":\"Too Many Requests\"}",
                    ),
                    date_cache,
                    is_head,
                    Some(middlewares),
                    origin,
                    rate_decision.as_ref(),
                    req_id_header,
                    accept_enc,
                    alt_svc_hv,
                ));
            }
        }

        // 3. Native JWT Authentication -> 401 directly in Rust
        if let Some(ref jwt_mw) = middlewares.jwt_auth {
            if !jwt_mw.is_excluded(path_str) {
                match jwt_mw.authenticate(auth_header, cookie_header) {
                    Ok(payload) => jwt_payload = payload,
                    Err(reason) => {
                        let err_body = format!("{{\"error\":\"{reason}\"}}").into_bytes();
                        return PreparedDispatch::Immediate(build_http_response(
                            HttpResponse::simple(401, CT_JSON, err_body),
                            date_cache,
                            is_head,
                            Some(middlewares),
                            origin,
                            rate_decision.as_ref(),
                            req_id_header,
                            accept_enc,
                            alt_svc_hv,
                        ));
                    }
                }
            }
        }

        origin_owned = origin.map(|o| o.to_vec());
        req_id_owned = req_id_header.map(|r| r.to_vec());
    }

    let matched = router.lookup(method_idx, path_str);

    // Native Rust static file serving on HTTP/2 (zero JS/V8 wakeup!)
    if matched.is_none() && !middlewares.static_files.is_empty() {
        let inm = headers.get(http::header::IF_NONE_MATCH).map(|v| v.as_bytes());
        let ims = headers
            .get(http::header::IF_MODIFIED_SINCE)
            .map(|v| v.as_bytes());
        let rng = headers.get(http::header::RANGE).map(|v| v.as_bytes());
        let ae = headers
            .get(http::header::ACCEPT_ENCODING)
            .map(|v| v.as_bytes());
        if let Some(mut static_resp) = middlewares
            .static_files
            .try_serve(method_idx, path_str, inm, ims, rng, ae)
        {
            if let Some(stream_rx) = static_resp.stream_rx.take() {
                let head = build_http_stream_head(
                    &static_resp,
                    date_cache,
                    if has_native_mw { Some(middlewares) } else { None },
                    origin_owned.as_deref(),
                    rate_decision.as_ref(),
                    req_id_owned.as_deref(),
                    alt_svc_hv,
                );
                return PreparedDispatch::ImmediateStream((head, stream_rx));
            }
            return PreparedDispatch::Immediate(build_http_response(
                static_resp,
                date_cache,
                is_head,
                if has_native_mw { Some(middlewares) } else { None },
                origin_owned.as_deref(),
                rate_decision.as_ref(),
                req_id_owned.as_deref(),
                accept_enc,
                alt_svc_hv,
            ));
        }
    }

    match matched {
        None if !router.has_custom_not_found && !router.has_global_middleware => {
            PreparedDispatch::Immediate(build_http_response(
                HttpResponse::simple_slice(404, CT_JSON, b"{\"error\":\"Not Found\"}"),
                date_cache,
                is_head,
                if has_native_mw { Some(middlewares) } else { None },
                origin_owned.as_deref(),
                rate_decision.as_ref(),
                req_id_owned.as_deref(),
                accept_enc,
                alt_svc_hv,
            ))
        }
        maybe_match => {
            let (route_id, flags, params, body_validator) = match maybe_match {
                Some(m) => (
                    m.entry.id,
                    m.entry.flags,
                    m.params,
                    m.entry.body_validator.as_ref(),
                ),
                None => (
                    NOT_FOUND_ROUTE_ID,
                    FLAG_NEEDS_PATH | FLAG_NEEDS_QUERY | FLAG_NEEDS_HEADERS,
                    PackedParams::Empty,
                    None,
                ),
            };

            let owned_path = if (flags & FLAG_NEEDS_PATH) != 0 {
                Some(path_str.as_bytes().to_vec())
            } else {
                None
            };
            let owned_query = if (flags & FLAG_NEEDS_QUERY) != 0 {
                query_opt.map(|q| q.as_bytes().to_vec())
            } else {
                None
            };

            let needs_headers = (flags & FLAG_NEEDS_HEADERS) != 0
                || (in_ct == IN_CT_MULTIPART && (flags & FLAG_NEEDS_BODY) != 0);
            let packed_headers = if needs_headers {
                let mut hdrs_buf = Vec::with_capacity(256);
                for (name, val) in headers.iter() {
                    hdrs_buf.extend_from_slice(name.as_str().as_bytes());
                    hdrs_buf.push(0);
                    hdrs_buf.extend_from_slice(val.as_bytes());
                    hdrs_buf.push(0);
                }
                Some(hdrs_buf)
            } else {
                None
            };

            let mut body_bytes = if (flags & FLAG_STREAM_BODY) == 0 && (flags & FLAG_NEEDS_BODY) != 0
            {
                Some(std::mem::take(&mut body))
            } else {
                None
            };
            let req_body_stream = if (flags & FLAG_STREAM_BODY) != 0 {
                body_stream
            } else {
                None
            };

            let mut body_validated = false;
            if req_body_stream.is_none() {
                if let Some(validator) = body_validator {
                    if in_ct == IN_CT_NONE || in_ct == IN_CT_JSON {
                        let raw_slice = body_bytes.as_deref().unwrap_or(&[]);
                        match validator.validate_json_bytes(raw_slice) {
                            Ok(maybe_canonical) => {
                                if let Some(canonical) = maybe_canonical {
                                    body_bytes = Some(canonical);
                                }
                                body_validated = true;
                            }
                            Err(err_json) => {
                                return PreparedDispatch::Immediate(build_http_response(
                                    HttpResponse::simple(400, CT_JSON, err_json),
                                    date_cache,
                                    is_head,
                                    if has_native_mw { Some(middlewares) } else { None },
                                    origin_owned.as_deref(),
                                    rate_decision.as_ref(),
                                    req_id_owned.as_deref(),
                                    accept_enc,
                                    alt_svc_hv,
                                ));
                            }
                        }
                    }
                }
            }

            let owned_peer_ip = if (flags & FLAG_NEEDS_IP) != 0 {
                Some(peer_ip.as_bytes().to_vec())
            } else {
                None
            };

            let resp_tx = make_sink();
            let pending = PendingRequest {
                route_id,
                method_code: method_idx as u8,
                in_ct,
                body_validated,
                path: owned_path,
                params,
                query: owned_query,
                headers: packed_headers,
                body: body_bytes,
                body_stream: req_body_stream,
                jwt_payload,
                peer_ip: owned_peer_ip,
                resp_tx,
            };

            PreparedDispatch::Pending {
                pending,
                ctx: ResponseBuildCtx {
                    is_head,
                    has_native_mw,
                    origin: origin_owned,
                    rate_decision,
                    req_id_header: req_id_owned,
                    accept_enc,
                },
            }
        }
    }
}

#[inline]
pub fn finalize_http_response(
    mut resp: HttpResponse,
    ctx: &ResponseBuildCtx,
    middlewares: &NativeMiddlewareStack,
    date_cache: &DateCache,
    alt_svc_hv: Option<&HeaderValue>,
) -> (
    Response<()>,
    Bytes,
    Option<mpsc::UnboundedReceiver<Option<Vec<u8>>>>,
) {
    let stream_rx = resp.stream_rx.take();
    if stream_rx.is_some() {
        let head = build_http_stream_head(
            &resp,
            date_cache,
            if ctx.has_native_mw { Some(middlewares) } else { None },
            ctx.origin.as_deref(),
            ctx.rate_decision.as_ref(),
            ctx.req_id_header.as_deref(),
            alt_svc_hv,
        );
        return (head, Bytes::new(), stream_rx);
    }
    let (head, body) = build_http_response(
        resp,
        date_cache,
        ctx.is_head,
        if ctx.has_native_mw { Some(middlewares) } else { None },
        ctx.origin.as_deref(),
        ctx.rate_decision.as_ref(),
        ctx.req_id_header.as_deref(),
        ctx.accept_enc,
        alt_svc_hv,
    );
    (head, body, None)
}

fn append_raw_header_lines(raw: &[u8], hdrs: &mut HeaderMap) {
    if raw.is_empty() {
        return;
    }
    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if let Some(colon) = memchr::memchr(b':', line) {
            let name_raw = &line[..colon];
            let val_raw = trim_ascii_ws(&line[colon + 1..]);
            if name_raw.eq_ignore_ascii_case(b"connection")
                || name_raw.eq_ignore_ascii_case(b"keep-alive")
                || name_raw.eq_ignore_ascii_case(b"transfer-encoding")
                || name_raw.eq_ignore_ascii_case(b"upgrade")
            {
                continue;
            }
            if let Ok(name_str) = std::str::from_utf8(name_raw) {
                let lower = name_str.trim().to_ascii_lowercase();
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(lower.as_bytes()),
                    HeaderValue::from_bytes(val_raw),
                ) {
                    hdrs.append(hn, hv);
                }
            }
        }
    }
}

#[inline]
fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[allow(clippy::too_many_arguments)]
fn build_http_response(
    resp: HttpResponse,
    date_cache: &DateCache,
    is_head: bool,
    middlewares: Option<&NativeMiddlewareStack>,
    origin: Option<&[u8]>,
    rate_decision: Option<&RateLimitDecision>,
    req_id_header: Option<&[u8]>,
    accept_enc: u8,
    alt_svc_hv: Option<&HeaderValue>,
) -> (Response<()>, Bytes) {
    let body_allowed = !is_head && resp.status != 204 && resp.status != 304;
    let resp_body_slice = resp.body.as_slice();

    let mut compressed: Option<Vec<u8>> = None;
    let mut enc_val: Option<&'static str> = None;

    let extra_has_encoding = !resp.extra_headers.is_empty()
        && resp
            .extra_headers
            .windows(17)
            .any(|w| w.eq_ignore_ascii_case(b"content-encoding:"));

    if body_allowed && resp.content_type != CT_OCTET && accept_enc != ENC_NONE && !extra_has_encoding
    {
        if let Some(mws) = middlewares {
            if let Some(ref comp) = mws.compression {
                if let Some(encoded) = comp.compress(accept_enc, resp_body_slice) {
                    if encoded.len() < resp_body_slice.len() {
                        compressed = Some(encoded);
                        enc_val = encoding_header_value(accept_enc);
                    }
                }
            }
        }
    }

    let final_bytes = if !body_allowed {
        Bytes::new()
    } else if let Some(c) = compressed {
        Bytes::from(c)
    } else {
        match resp.body {
            SmallBytes::Empty => Bytes::new(),
            SmallBytes::Inline { len, buf } => Bytes::copy_from_slice(&buf[..len as usize]),
            SmallBytes::Heap(v) => Bytes::from(v),
        }
    };

    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
    let mut http_resp = Response::new(());
    *http_resp.status_mut() = status;
    let hdrs = http_resp.headers_mut();
    hdrs.reserve(6);

    match resp.content_type {
        CT_TEXT => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
        }
        CT_JSON => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            );
        }
        CT_HTML => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
        }
        CT_OCTET => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
        }
        CT_TOML => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/toml; charset=utf-8"),
            );
        }
        CT_FORM_URLENC => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
            );
        }
        _ => {}
    }

    if let Some(enc) = enc_val {
        hdrs.insert(http::header::CONTENT_ENCODING, HeaderValue::from_static(enc));
        hdrs.insert(http::header::VARY, HeaderValue::from_static("accept-encoding"));
    }

    if let Some(alt_svc) = alt_svc_hv {
        hdrs.insert(HeaderName::from_static("alt-svc"), alt_svc.clone());
    }

    let extra_has_cl = !resp.extra_headers.is_empty()
        && resp
            .extra_headers
            .windows(15)
            .any(|w| w.eq_ignore_ascii_case(b"content-length:"));

    if resp.status != 204 && resp.status != 304 && !extra_has_cl {
        hdrs.insert(
            http::header::CONTENT_LENGTH,
            content_length_header_value(final_bytes.len()),
        );
    }

    hdrs.insert(http::header::DATE, date_cache.current_date_header_value());

    if let Some(mws) = middlewares {
        let mut mw_buf = Vec::with_capacity(256);
        if let Some(ref cors) = mws.cors {
            cors.write_response_headers(origin, &mut mw_buf);
        }
        if let Some(ref sec) = mws.security_headers {
            sec.write_headers(&mut mw_buf);
        }
        if let (Some(ref rl), Some(dec)) = (&mws.rate_limiter, rate_decision) {
            rl.write_headers(dec, &mut mw_buf);
        }
        if let Some(ref rid) = mws.request_id {
            rid.write_header(req_id_header, &mut mw_buf);
        }
        append_raw_header_lines(&mw_buf, hdrs);
    }

    if !resp.extra_headers.is_empty() {
        append_raw_header_lines(&resp.extra_headers, hdrs);
    }

    (http_resp, final_bytes)
}

#[allow(clippy::too_many_arguments)]
fn build_http_stream_head(
    resp: &HttpResponse,
    date_cache: &DateCache,
    middlewares: Option<&NativeMiddlewareStack>,
    origin: Option<&[u8]>,
    rate_decision: Option<&RateLimitDecision>,
    req_id_header: Option<&[u8]>,
    alt_svc_hv: Option<&HeaderValue>,
) -> Response<()> {
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
    let mut http_resp = Response::new(());
    *http_resp.status_mut() = status;
    let hdrs = http_resp.headers_mut();
    hdrs.reserve(8);
    match resp.content_type {
        CT_TEXT => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
        }
        CT_JSON => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            );
        }
        CT_HTML => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
        }
        CT_OCTET => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
        }
        CT_TOML => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/toml; charset=utf-8"),
            );
        }
        CT_FORM_URLENC => {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
            );
        }
        _ => {}
    }
    if let Some(alt_svc) = alt_svc_hv {
        hdrs.insert(HeaderName::from_static("alt-svc"), alt_svc.clone());
    }
    hdrs.insert(http::header::DATE, date_cache.current_date_header_value());
    if let Some(mws) = middlewares {
        let mut mw_buf = Vec::with_capacity(256);
        if let Some(ref cors) = mws.cors {
            cors.write_response_headers(origin, &mut mw_buf);
        }
        if let Some(ref sec) = mws.security_headers {
            sec.write_headers(&mut mw_buf);
        }
        if let (Some(ref rl), Some(dec)) = (&mws.rate_limiter, rate_decision) {
            rl.write_headers(dec, &mut mw_buf);
        }
        if let Some(ref rid) = mws.request_id {
            rid.write_header(req_id_header, &mut mw_buf);
        }
        append_raw_header_lines(&mw_buf, hdrs);
    }
    if !resp.extra_headers.is_empty() {
        append_raw_header_lines(&resp.extra_headers, hdrs);
    }
    http_resp
}
