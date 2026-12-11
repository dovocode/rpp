//! Native Rust static file server with zero JS/V8 wakeups.
//!
//! Features:
//! - Canonical path resolution + strict directory traversal / symlink-escape protection
//! - Built-in MIME type lookup
//! - Weak `ETag` (`W/"size-mtime"`) + `If-None-Match` -> `304 Not Modified` (zero file read)
//! - `Last-Modified` + `If-Modified-Since` -> `304 Not Modified`
//! - `Range: bytes=start-end` -> `206 Partial Content` + `Accept-Ranges: bytes` + `416`
//! - Optional `index.html`, dotfile policy (`ignore` / `allow` / `deny`), `Cache-Control`,
//!   precompressed `.br` / `.zst` / `.gz` sibling serving, and SPA fallback.

use crate::http::{HttpResponse, SmallBytes, CT_NONE, CT_TEXT};
use crate::router::{METHOD_GET, METHOD_HEAD};
use serde::Deserialize;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::mpsc;

const DOTFILES_IGNORE: u8 = 0;
const DOTFILES_ALLOW: u8 = 1;
const DOTFILES_DENY: u8 = 2;

/// Files larger than 256 KB are streamed asynchronously in 64 KB chunks via `tokio::fs::File`
/// so large downloads never block Tokio I/O workers or spike RSS memory.
const STREAM_THRESHOLD_BYTES: u64 = 256 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
pub struct StaticMountConfigJson {
    pub prefix: String,
    pub root: String,
    pub index: Option<String>,
    #[serde(default)]
    pub disable_index: bool,
    pub max_age: Option<u64>,
    #[serde(default)]
    pub immutable: bool,
    pub dotfiles: Option<String>,
    pub precompressed: Option<bool>,
    pub spa_fallback: Option<String>,
}

pub struct StaticMount {
    prefix: String,
    root: PathBuf,
    index: Option<String>,
    cache_control: String,
    dotfiles: u8,
    precompressed: bool,
    spa_fallback: Option<PathBuf>,
}

#[derive(Default)]
pub struct StaticFileServer {
    mounts: Vec<StaticMount>,
}

impl StaticFileServer {
    pub fn add_mount_json(&mut self, config_json: &str) -> Result<(), String> {
        let cfg: StaticMountConfigJson =
            serde_json::from_str(config_json).map_err(|e| format!("Invalid static config: {e}"))?;

        let root = std::fs::canonicalize(&cfg.root)
            .map_err(|e| format!("Failed to resolve static root `{}`: {e}", cfg.root))?;
        if !root.is_dir() {
            return Err(format!("Static root `{}` is not a directory", cfg.root));
        }

        let mut prefix = cfg.prefix.trim().to_string();
        if !prefix.starts_with('/') {
            prefix.insert(0, '/');
        }
        while prefix.len() > 1 && prefix.ends_with('/') {
            prefix.pop();
        }

        let index = if cfg.disable_index {
            None
        } else {
            Some(cfg.index.unwrap_or_else(|| "index.html".to_string()))
        };

        let max_age = cfg.max_age.unwrap_or(0);
        let cache_control = if cfg.immutable {
            format!("public, max-age={max_age}, immutable")
        } else {
            format!("public, max-age={max_age}")
        };

        let dotfiles = match cfg.dotfiles.as_deref().unwrap_or("ignore") {
            "allow" => DOTFILES_ALLOW,
            "deny" => DOTFILES_DENY,
            _ => DOTFILES_IGNORE,
        };

        let spa_fallback = match cfg.spa_fallback {
            Some(ref rel) if !rel.is_empty() => {
                let candidate = root.join(rel.trim_start_matches('/'));
                match std::fs::canonicalize(&candidate) {
                    Ok(c) if c.starts_with(&root) && c.is_file() => Some(c),
                    _ => return Err(format!("Invalid SPA fallback file `{rel}`")),
                }
            }
            _ => None,
        };

        self.mounts.push(StaticMount {
            prefix,
            root,
            index,
            cache_control,
            dotfiles,
            precompressed: cfg.precompressed.unwrap_or(true),
            spa_fallback,
        });
        Ok(())
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.mounts.is_empty()
    }

    pub fn try_serve(
        &self,
        method_idx: usize,
        path: &str,
        if_none_match: Option<&[u8]>,
        if_modified_since: Option<&[u8]>,
        range_hdr: Option<&[u8]>,
        accept_encoding: Option<&[u8]>,
    ) -> Option<HttpResponse> {
        if self.mounts.is_empty() || (method_idx != METHOD_GET && method_idx != METHOD_HEAD) {
            return None;
        }
        let is_head = method_idx == METHOD_HEAD;

        for mount in &self.mounts {
            let rel = match strip_mount_prefix(&mount.prefix, path) {
                Some(r) => r,
                None => continue,
            };

            let Some(decoded) = percent_decode_path(rel) else {
                return Some(HttpResponse::simple_slice(400, CT_TEXT, b"Bad Request"));
            };

            // Reject traversal & enforce dotfile policy
            let mut safe_rel = PathBuf::new();
            let mut has_dotfile = false;
            for seg in decoded.split('/') {
                if seg.is_empty() || seg == "." {
                    continue;
                }
                if seg == ".." || seg.contains('\0') || seg.contains('\\') {
                    return Some(HttpResponse::simple_slice(403, CT_TEXT, b"Forbidden"));
                }
                if seg.starts_with('.') {
                    has_dotfile = true;
                }
                safe_rel.push(seg);
            }

            if has_dotfile {
                match mount.dotfiles {
                    DOTFILES_DENY => {
                        return Some(HttpResponse::simple_slice(403, CT_TEXT, b"Forbidden"));
                    }
                    DOTFILES_IGNORE => continue,
                    _ => {}
                }
            }

            // Ensure no ParentDir components slipped through
            if safe_rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
            {
                return Some(HttpResponse::simple_slice(403, CT_TEXT, b"Forbidden"));
            }

            let mut candidate = mount.root.join(&safe_rel);
            let mut resolved = match std::fs::canonicalize(&candidate) {
                Ok(p) if p.starts_with(&mount.root) => Some(p),
                _ => None,
            };

            if let Some(ref p) = resolved {
                if p.is_dir() {
                    if let Some(ref idx_name) = mount.index {
                        candidate = p.join(idx_name);
                        resolved = match std::fs::canonicalize(&candidate) {
                            Ok(ip) if ip.starts_with(&mount.root) && ip.is_file() => Some(ip),
                            _ => None,
                        };
                    } else {
                        resolved = None;
                    }
                }
            }

            let file_path = match resolved {
                Some(p) if p.is_file() => p,
                _ => {
                    if let Some(ref spa) = mount.spa_fallback {
                        spa.clone()
                    } else {
                        continue;
                    }
                }
            };

            return Some(serve_resolved_file(
                mount,
                &file_path,
                is_head,
                if_none_match,
                if_modified_since,
                range_hdr,
                accept_encoding,
            ));
        }

        None
    }
}

fn serve_resolved_file(
    mount: &StaticMount,
    original_path: &Path,
    is_head: bool,
    if_none_match: Option<&[u8]>,
    if_modified_since: Option<&[u8]>,
    range_hdr: Option<&[u8]>,
    accept_encoding: Option<&[u8]>,
) -> HttpResponse {
    let mime = mime_for_path(original_path);

    // Check precompressed sibling (.br -> .zst -> .gz) when no Range request
    let mut serve_path = original_path.to_path_buf();
    let mut precomp_enc: Option<&'static str> = None;
    if mount.precompressed && range_hdr.is_none() {
        if let Some(ae) = accept_encoding.and_then(|b| std::str::from_utf8(b).ok()) {
            let candidates: &[(&str, &str)] = &[("br", ".br"), ("zstd", ".zst"), ("gzip", ".gz")];
            for &(enc_name, ext) in candidates {
                if ae.contains(enc_name) {
                    let mut p = original_path.as_os_str().to_os_string();
                    p.push(ext);
                    let pb = PathBuf::from(p);
                    if let Ok(canon) = std::fs::canonicalize(&pb) {
                        if canon.starts_with(&mount.root) && canon.is_file() {
                            serve_path = canon;
                            precomp_enc = Some(enc_name);
                            break;
                        }
                    }
                }
            }
        }
    }

    let Ok(meta) = std::fs::metadata(&serve_path) else {
        return HttpResponse::simple_slice(404, CT_TEXT, b"Not Found");
    };
    let file_len = meta.len();
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    let mtime_secs = mtime
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mtime_ms = mtime
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let etag = format!("W/\"{file_len:x}-{mtime_ms:x}\"");
    let last_modified = httpdate::fmt_http_date(mtime);

    // Conditional 304 Not Modified (ETag takes precedence per RFC 9110 §13.1.2)
    let mut not_modified = false;
    if let Some(inm) = if_none_match.and_then(|b| std::str::from_utf8(b).ok()) {
        let inm_trim = inm.trim();
        if inm_trim == "*" || inm_trim.split(',').any(|t| t.trim() == etag) {
            not_modified = true;
        }
    } else if let Some(ims) = if_modified_since.and_then(|b| std::str::from_utf8(b).ok()) {
        if let Ok(ims_time) = httpdate::parse_http_date(ims.trim()) {
            let ims_secs = ims_time
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if mtime_secs <= ims_secs {
                not_modified = true;
            }
        }
    }

    let mut extra_headers = Vec::with_capacity(256);
    extra_headers.extend_from_slice(b"etag: ");
    extra_headers.extend_from_slice(etag.as_bytes());
    extra_headers.extend_from_slice(b"\r\nlast-modified: ");
    extra_headers.extend_from_slice(last_modified.as_bytes());
    extra_headers.extend_from_slice(b"\r\ncache-control: ");
    extra_headers.extend_from_slice(mount.cache_control.as_bytes());
    extra_headers.extend_from_slice(b"\r\n");

    if not_modified {
        return HttpResponse {
            status: 304,
            content_type: CT_NONE,
            body: SmallBytes::Empty,
            extra_headers,
            stream_rx: None,
        };
    }

    extra_headers.extend_from_slice(b"content-type: ");
    extra_headers.extend_from_slice(mime.as_bytes());
    extra_headers.extend_from_slice(b"\r\naccept-ranges: bytes\r\n");

    if let Some(enc) = precomp_enc {
        extra_headers.extend_from_slice(b"content-encoding: ");
        extra_headers.extend_from_slice(enc.as_bytes());
        extra_headers.extend_from_slice(b"\r\nvary: accept-encoding\r\n");
    }

    // Parse optional Range: bytes=start-end
    if let Some(rng_raw) = range_hdr.and_then(|b| std::str::from_utf8(b).ok()) {
        if let Some(range_res) = parse_single_byte_range(rng_raw, file_len) {
            match range_res {
                Ok((start, end)) => {
                    let slice_len = (end - start + 1) as usize;
                    extra_headers.extend_from_slice(
                        format!("content-range: bytes {start}-{end}/{file_len}\r\n").as_bytes(),
                    );
                    if is_head {
                        extra_headers.extend_from_slice(
                            format!("content-length: {slice_len}\r\n").as_bytes(),
                        );
                        return HttpResponse {
                            status: 206,
                            content_type: CT_NONE,
                            body: SmallBytes::Empty,
                            extra_headers,
                            stream_rx: None,
                        };
                    }
                    if (slice_len as u64) > STREAM_THRESHOLD_BYTES {
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            let rx = spawn_file_stream(&handle, serve_path, start, slice_len as u64);
                            return HttpResponse {
                                status: 206,
                                content_type: CT_NONE,
                                body: SmallBytes::Empty,
                                extra_headers,
                                stream_rx: Some(rx),
                            };
                        }
                    }
                    let Ok(mut f) = File::open(&serve_path) else {
                        return HttpResponse::simple_slice(404, CT_TEXT, b"Not Found");
                    };
                    if f.seek(SeekFrom::Start(start)).is_err() {
                        return HttpResponse::simple_slice(500, CT_TEXT, b"Internal Server Error");
                    }
                    let mut buf = vec![0u8; slice_len];
                    if f.read_exact(&mut buf).is_err() {
                        return HttpResponse::simple_slice(500, CT_TEXT, b"Internal Server Error");
                    }
                    return HttpResponse {
                        status: 206,
                        content_type: CT_NONE,
                        body: SmallBytes::from_vec(buf),
                        extra_headers,
                        stream_rx: None,
                    };
                }
                Err(()) => {
                    let mut hdr416 = Vec::with_capacity(64);
                    hdr416.extend_from_slice(format!("content-range: bytes */{file_len}\r\n").as_bytes());
                    return HttpResponse {
                        status: 416,
                        content_type: CT_TEXT,
                        body: SmallBytes::from_slice(b"Range Not Satisfiable"),
                        extra_headers: hdr416,
                        stream_rx: None,
                    };
                }
            }
        }
    }

    if is_head {
        extra_headers.extend_from_slice(format!("content-length: {file_len}\r\n").as_bytes());
        return HttpResponse {
            status: 200,
            content_type: CT_NONE,
            body: SmallBytes::Empty,
            extra_headers,
            stream_rx: None,
        };
    }

    if file_len > STREAM_THRESHOLD_BYTES {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let rx = spawn_file_stream(&handle, serve_path, 0, file_len);
            return HttpResponse {
                status: 200,
                content_type: CT_NONE,
                body: SmallBytes::Empty,
                extra_headers,
                stream_rx: Some(rx),
            };
        }
    }

    match std::fs::read(&serve_path) {
        Ok(bytes) => HttpResponse {
            status: 200,
            content_type: CT_NONE,
            body: SmallBytes::from_vec(bytes),
            extra_headers,
            stream_rx: None,
        },
        Err(_) => HttpResponse::simple_slice(404, CT_TEXT, b"Not Found"),
    }
}

fn spawn_file_stream(
    handle: &tokio::runtime::Handle,
    path: PathBuf,
    start: u64,
    total_len: u64,
) -> mpsc::UnboundedReceiver<Option<Vec<u8>>> {
    let (tx, rx) = mpsc::unbounded_channel();
    handle.spawn(async move {
        let Ok(mut file) = tokio::fs::File::open(&path).await else {
            let _ = tx.send(None);
            return;
        };
        if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
            let _ = tx.send(None);
            return;
        }
        let mut remaining = total_len;
        while remaining > 0 {
            let to_read = (remaining as usize).min(STREAM_CHUNK_BYTES);
            let mut chunk = vec![0u8; to_read];
            match file.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    chunk.truncate(n);
                    remaining = remaining.saturating_sub(n as u64);
                    if tx.send(Some(chunk)).is_err() {
                        return;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = tx.send(None);
    });
    rx
}

fn strip_mount_prefix<'a>(prefix: &str, path: &'a str) -> Option<&'a str> {
    if prefix == "/" {
        return Some(path.trim_start_matches('/'));
    }
    if path == prefix {
        return Some("");
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        if let Some(stripped) = rest.strip_prefix('/') {
            return Some(stripped);
        }
    }
    None
}

fn percent_decode_path(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_single_byte_range(hdr: &str, file_len: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = hdr.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        // Multi-range not needed; serve full file cleanly
        return None;
    }
    if file_len == 0 {
        return Some(Err(()));
    }
    let (start_s, end_s) = spec.split_once('-')?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();

    if start_s.is_empty() {
        // Suffix range: bytes=-500
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return Some(Err(()));
        }
        let start = file_len.saturating_sub(suffix);
        return Some(Ok((start, file_len - 1)));
    }

    let start: u64 = start_s.parse().ok()?;
    if start >= file_len {
        return Some(Err(()));
    }
    let end = if end_s.is_empty() {
        file_len - 1
    } else {
        let e: u64 = end_s.parse().ok()?;
        if e < start {
            return Some(Err(()));
        }
        e.min(file_len - 1)
    };
    Some(Ok((start, end)))
}

fn mime_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs" | "cjs") => "text/javascript; charset=utf-8",
        Some("json" | "map") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("gif") => "image/gif",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("wasm") => "application/wasm",
        Some("txt" | "md") => "text/plain; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        Some("pdf") => "application/pdf",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("toml") => "application/toml; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}
