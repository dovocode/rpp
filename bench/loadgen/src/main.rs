use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct Args {
    host: String,
    port: u16,
    method: String,
    path: String,
    body: Option<String>,
    content_type: Option<String>,
    headers: Vec<String>,
    connections: usize,
    duration_ms: u64,
    warmup_ms: u64,
    expect_status: u16,
}

fn parse_args() -> Args {
    let mut args = std::env::args().skip(1);
    let mut host = "127.0.0.1".to_string();
    let mut port = 3000u16;
    let mut method = "GET".to_string();
    let mut path = "/".to_string();
    let mut body = None;
    let mut content_type = None;
    let mut headers = Vec::new();
    let mut connections = 64usize;
    let mut duration_ms = 4000u64;
    let mut warmup_ms = 1000u64;
    let mut expect_status = 200u16;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--host" => host = args.next().unwrap(),
            "--port" => port = args.next().unwrap().parse().unwrap(),
            "--method" => method = args.next().unwrap(),
            "--path" => path = args.next().unwrap(),
            "--body" => body = Some(args.next().unwrap()),
            "--content-type" => content_type = Some(args.next().unwrap()),
            "--header" => headers.push(args.next().unwrap()),
            "--connections" => connections = args.next().unwrap().parse().unwrap(),
            "--duration-ms" => duration_ms = args.next().unwrap().parse().unwrap(),
            "--warmup-ms" => warmup_ms = args.next().unwrap().parse().unwrap(),
            "--expect-status" => expect_status = args.next().unwrap().parse().unwrap(),
            _ => {}
        }
    }

    Args {
        host,
        port,
        method,
        path,
        body,
        content_type,
        headers,
        connections,
        duration_ms,
        warmup_ms,
        expect_status,
    }
}

fn build_request_bytes(args: &Args) -> Vec<u8> {
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: keep-alive\r\n",
        args.method, args.path, args.host, args.port
    );
    if let Some(ref ct) = args.content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for h in &args.headers {
        req.push_str(h);
        req.push_str("\r\n");
    }
    if let Some(ref body) = args.body {
        req.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
    } else {
        req.push_str("\r\n");
    }
    req.into_bytes()
}

/// Reads one complete HTTP/1.1 response from `stream` into `buf` and returns status code.
async fn read_http_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<u16> {
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut status = 0u16;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        if header_end.is_none() {
            let mut hdrs = [httparse::EMPTY_HEADER; 32];
            let mut resp = httparse::Response::new(&mut hdrs);
            match resp.parse(buf) {
                Ok(httparse::Status::Complete(hlen)) => {
                    status = resp.code.unwrap_or(0);
                    for h in resp.headers.iter() {
                        if h.name.eq_ignore_ascii_case("content-length") {
                            if let Ok(s) = std::str::from_utf8(h.value) {
                                content_length = s.trim().parse().ok();
                            }
                        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                            if let Ok(s) = std::str::from_utf8(h.value) {
                                if s.to_ascii_lowercase().contains("chunked") {
                                    is_chunked = true;
                                }
                            }
                        }
                    }
                    header_end = Some(hlen);
                }
                Ok(httparse::Status::Partial) => {}
                Err(_) => return None,
            }
        }

        if let Some(hlen) = header_end {
            if let Some(cl) = content_length {
                if buf.len() >= hlen + cl {
                    buf.drain(..hlen + cl);
                    return Some(status);
                }
            } else if is_chunked {
                if let Some(end_pos) = buf[hlen..].windows(5).position(|w| w == b"0\r\n\r\n") {
                    buf.drain(..hlen + end_pos + 5);
                    return Some(status);
                }
            } else {
                buf.drain(..hlen);
                return Some(status);
            }
        }

        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args = parse_args();
    let req_bytes = Arc::new(build_request_bytes(&args));
    let addr = format!("{}:{}", args.host, args.port);
    let expect_status = args.expect_status;

    let measuring = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let ok_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(args.connections);
    for _ in 0..args.connections {
        let addr = addr.clone();
        let req_bytes = Arc::clone(&req_bytes);
        let measuring = Arc::clone(&measuring);
        let stopped = Arc::clone(&stopped);
        let ok_count = Arc::clone(&ok_count);
        let err_count = Arc::clone(&err_count);

        handles.push(tokio::spawn(async move {
            let mut latencies_us: Vec<u32> = Vec::with_capacity(8192);
            let mut buf: Vec<u8> = Vec::with_capacity(4096);
            let mut stream: Option<TcpStream> = None;
            let mut sample_ctr: u32 = 0;

            while !stopped.load(Ordering::Relaxed) {
                if stream.is_none() {
                    match TcpStream::connect(&addr).await {
                        Ok(s) => {
                            let _ = s.set_nodelay(true);
                            stream = Some(s);
                            buf.clear();
                        }
                        Err(_) => {
                            if measuring.load(Ordering::Relaxed) {
                                err_count.fetch_add(1, Ordering::Relaxed);
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        }
                    }
                }

                let is_meas = measuring.load(Ordering::Relaxed);
                sample_ctr = sample_ctr.wrapping_add(1);
                let record_lat = is_meas && (sample_ctr & 7 == 0);
                let t0 = if record_lat { Some(Instant::now()) } else { None };

                let s = stream.as_mut().unwrap();
                if s.write_all(&req_bytes).await.is_err() {
                    stream = None;
                    if is_meas {
                        err_count.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }

                match read_http_response(s, &mut buf).await {
                    Some(code) => {
                        if is_meas {
                            if code == expect_status {
                                ok_count.fetch_add(1, Ordering::Relaxed);
                            } else {
                                err_count.fetch_add(1, Ordering::Relaxed);
                            }
                            if let Some(start) = t0 {
                                latencies_us.push(start.elapsed().as_micros() as u32);
                            }
                        }
                    }
                    None => {
                        stream = None;
                        if is_meas {
                            err_count.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }

            latencies_us
        }));
    }

    tokio::time::sleep(Duration::from_millis(args.warmup_ms)).await;
    let start = Instant::now();
    measuring.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(args.duration_ms)).await;
    stopped.store(true, Ordering::Release);
    let elapsed_s = start.elapsed().as_secs_f64();

    let mut all_lats = Vec::new();
    for h in handles {
        if let Ok(lats) = h.await {
            all_lats.extend_from_slice(&lats);
        }
    }
    all_lats.sort_unstable();

    let ok = ok_count.load(Ordering::Relaxed);
    let err = err_count.load(Ordering::Relaxed);
    let rps = ok as f64 / elapsed_s;
    let pct = |p: f64| -> u32 {
        if all_lats.is_empty() {
            0
        } else {
            let idx = ((all_lats.len() as f64 * p) as usize).min(all_lats.len() - 1);
            all_lats[idx]
        }
    };

    println!(
        "{{\"rps\":{:.1},\"ok\":{},\"errors\":{},\"elapsed_s\":{:.3},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{}}}",
        rps,
        ok,
        err,
        elapsed_s,
        pct(0.50),
        pct(0.95),
        pct(0.99),
    );
}
