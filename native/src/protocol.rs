use crate::http::{
    classify_content_type, DateCache, HttpResponse, PendingRequest, RequestDispatcher, SmallBytes,
    CT_FORM_URLENC, CT_HTML, CT_JSON, CT_OCTET, CT_TEXT, CT_TOML, IN_CT_JSON, IN_CT_MULTIPART,
    IN_CT_NONE,
};
use crate::middleware::{
    CompressionMiddleware, NativeMiddlewareStack, RateLimitDecision, ENC_DEFLATE, ENC_GZIP,
    ENC_NONE,
};
use crate::router::{
    method_to_index, AppRouter, PackedParams, FLAG_NEEDS_BODY, FLAG_NEEDS_HEADERS, FLAG_NEEDS_PATH,
    FLAG_NEEDS_QUERY, METHOD_HEAD, METHOD_OPTIONS, NOT_FOUND_ROUTE_ID,
};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Response, StatusCode, Uri};
use std::sync::Arc;
use tokio::sync::oneshot;

/// Protocol-agnostic request dispatch shared by HTTP/2 (`h2` / `h2c`) and HTTP/3 (`h3` / QUIC).
/// Runs the exact same Rust core middleware stack (CORS, Helmet, RateLimit, RequestId, JWT,
/// native JSON validation, gzip/deflate compression) and batched JS bridge as HTTP/1.1.
pub async fn dispatch_http_request<D: RequestDispatcher>(
    method_str: &str,
    uri: &Uri,
    headers: &HeaderMap,
    mut body: Vec<u8>,
    peer_ip: &str,
    router: &Arc<AppRouter>,
    middlewares: &Arc<NativeMiddlewareStack>,
    dispatcher: &Arc<D>,
    date_cache: &DateCache,
    alt_svc_value: Option<&str>,
) -> (Response<()>, Bytes) {
    let has_native_mw = !middlewares.is_empty();

    let method_idx = match method_to_index(method_str) {
        Some(idx) => idx,
        None => {
            return build_http_response(
                &HttpResponse::simple_slice(405, CT_TEXT, b"Method Not Allowed"),
                date_cache,
                false,
                None,
                None,
                None,
                None,
                ENC_NONE,
                alt_svc_value,
            );
        }
    };
    let is_head = method_idx == METHOD_HEAD;

    let path_str = uri.path();
    let query_opt = uri.query();

    let in_ct = headers
        .get("content-type")
        .map(|v| classify_content_type(v.as_bytes()))
        .unwrap_or(IN_CT_NONE);

    let origin = if has_native_mw && middlewares.cors.is_some() {
        headers.get("origin").map(|v| v.as_bytes())
    } else {
        None
    };
    let ac_req_headers = if has_native_mw && middlewares.cors.is_some() {
        headers
            .get("access-control-request-headers")
            .map(|v| v.as_bytes())
    } else {
        None
    };
    let auth_header = if has_native_mw && middlewares.jwt_auth.is_some() {
        headers.get("authorization").map(|v| v.as_bytes())
    } else {
        None
    };
    let cookie_header = if has_native_mw
        && middlewares
            .jwt_auth
            .as_ref()
            .and_then(|j| j.cookie_name())
            .is_some()
    {
        headers.get("cookie").map(|v| v.as_bytes())
    } else {
        None
    };
    let accept_enc = if has_native_mw && middlewares.compression.is_some() {
        headers
            .get("accept-encoding")
            .map(|v| CompressionMiddleware::negotiate(v.as_bytes()))
            .unwrap_or(ENC_NONE)
    } else {
        ENC_NONE
    };
    let req_id_header = if has_native_mw {
        middlewares
            .request_id
            .as_ref()
            .and_then(|r| headers.get(r.header_name()))
            .map(|v| v.as_bytes())
    } else {
        None
    };
    let mut rate_decision: Option<RateLimitDecision> = None;
    let mut jwt_payload: Option<Vec<u8>> = None;

    if has_native_mw {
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
                        content_type: 4,
                        body: SmallBytes::Empty,
                        extra_headers: extra,
                    };
                    return build_http_response(
                        &resp,
                        date_cache,
                        false,
                        None,
                        None,
                        None,
                        None,
                        ENC_NONE,
                        alt_svc_value,
                    );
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
                return build_http_response(
                    &HttpResponse::simple_slice(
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
                    alt_svc_value,
                );
            }
        }

        // 3. Native JWT Authentication -> 401 directly in Rust
        if let Some(ref jwt_mw) = middlewares.jwt_auth {
            if !jwt_mw.is_excluded(path_str) {
                match jwt_mw.authenticate(auth_header, cookie_header) {
                    Ok(payload) => jwt_payload = payload,
                    Err(reason) => {
                        let err_body = format!("{{\"error\":\"{reason}\"}}").into_bytes();
                        return build_http_response(
                            &HttpResponse::simple(401, CT_JSON, err_body),
                            date_cache,
                            is_head,
                            Some(middlewares),
                            origin,
                            rate_decision.as_ref(),
                            req_id_header,
                            accept_enc,
                            alt_svc_value,
                        );
                    }
                }
            }
        }
    }

    let matched = router.lookup(method_idx, path_str);

    match matched {
        None if !router.has_custom_not_found && !router.has_global_middleware => {
            build_http_response(
                &HttpResponse::simple_slice(404, CT_JSON, b"{\"error\":\"Not Found\"}"),
                date_cache,
                is_head,
                if has_native_mw { Some(middlewares) } else { None },
                origin,
                rate_decision.as_ref(),
                req_id_header,
                accept_enc,
                alt_svc_value,
            )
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

            let mut body_bytes = if (flags & FLAG_NEEDS_BODY) != 0 {
                Some(std::mem::take(&mut body))
            } else {
                None
            };

            let mut body_validated = false;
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
                            return build_http_response(
                                &HttpResponse::simple(400, CT_JSON, err_json),
                                date_cache,
                                is_head,
                                if has_native_mw { Some(middlewares) } else { None },
                                origin,
                                rate_decision.as_ref(),
                                req_id_header,
                                accept_enc,
                                alt_svc_value,
                            );
                        }
                    }
                }
            }

            let (resp_tx, resp_rx) = oneshot::channel();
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
                jwt_payload,
                resp_tx,
            };

            dispatcher.enqueue(pending);

            let response = match resp_rx.await {
                Ok(r) => r,
                Err(_) => HttpResponse::simple_slice(
                    500,
                    CT_JSON,
                    b"{\"error\":\"Internal Server Error\"}",
                ),
            };

            build_http_response(
                &response,
                date_cache,
                is_head,
                if has_native_mw { Some(middlewares) } else { None },
                origin,
                rate_decision.as_ref(),
                req_id_header,
                accept_enc,
                alt_svc_value,
            )
        }
    }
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
            // Skip HTTP/1.1-only hop-by-hop headers forbidden in HTTP/2 & HTTP/3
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
    resp: &HttpResponse,
    date_cache: &DateCache,
    is_head: bool,
    middlewares: Option<&NativeMiddlewareStack>,
    origin: Option<&[u8]>,
    rate_decision: Option<&RateLimitDecision>,
    req_id_header: Option<&[u8]>,
    accept_enc: u8,
    alt_svc_value: Option<&str>,
) -> (Response<()>, Bytes) {
    let body_allowed = !is_head && resp.status != 204 && resp.status != 304;
    let resp_body = resp.body.as_slice();

    let mut compressed: Option<Vec<u8>> = None;
    let mut enc_val: Option<&'static str> = None;

    if body_allowed && resp.content_type != CT_OCTET && accept_enc != ENC_NONE {
        if let Some(mws) = middlewares {
            if let Some(ref comp) = mws.compression {
                if let Some(encoded) = comp.compress(accept_enc, resp_body) {
                    if encoded.len() < resp_body.len() {
                        compressed = Some(encoded);
                        enc_val = match accept_enc {
                            ENC_GZIP => Some("gzip"),
                            ENC_DEFLATE => Some("deflate"),
                            _ => None,
                        };
                    }
                }
            }
        }
    }

    let final_bytes = if !body_allowed {
        Bytes::new()
    } else if let Some(c) = compressed {
        Bytes::from(c)
    } else if resp_body.is_empty() {
        Bytes::new()
    } else {
        Bytes::copy_from_slice(resp_body)
    };

    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
    let mut http_resp = Response::new(());
    *http_resp.status_mut() = status;
    let hdrs = http_resp.headers_mut();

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

    if let Some(alt_svc) = alt_svc_value {
        if let Ok(hv) = HeaderValue::from_str(alt_svc) {
            hdrs.insert(HeaderName::from_static("alt-svc"), hv);
        }
    }

    if resp.status != 204 && resp.status != 304 {
        let mut itoa_buf = itoa::Buffer::new();
        if let Ok(hv) = HeaderValue::from_str(itoa_buf.format(final_bytes.len())) {
            hdrs.insert(http::header::CONTENT_LENGTH, hv);
        }
    }

    if let Ok(hv) = HeaderValue::from_str(&date_cache.current_date_value()) {
        hdrs.insert(http::header::DATE, hv);
    }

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
