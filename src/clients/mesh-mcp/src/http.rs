//! Loopback-only MCP Streamable HTTP (`2025-03-26`) transport for `ncmesh-mcp`.
//!
//! Security hardening:
//! - Strictly refuses non-loopback bind addresses (`127.0.0.1` / `::1` only).
//! - Requires a per-run CSPRNG capability token (verified with constant-time comparison) via either:
//!   - Path token: `POST /mcp/<token>` (copyable as a single local URL for agents)
//!   - Bearer header: `POST /mcp` with `Authorization: Bearer <token>`
//! - DNS-rebinding protection: enforces a strict loopback `Host` header.
//! - Browser CSRF/CORS protection: rejects any request bearing an `Origin` header (`403`)
//!   and emits zero `Access-Control-*` headers.
//! - Bounded headers, bounded JSON-RPC bodies, bounded concurrency, and per-request I/O timeout.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};

use log::warn;
use ncmesh::random_bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::mcp::{McpBackend, handle_jsonrpc_message};
use crate::settings::McpSettings;

/// Loopback-only MCP Streamable HTTP server.
pub struct HttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    token: Arc<RwLock<String>>,
    settings: McpSettings,
}

impl HttpServer {
    /// Binds the loopback HTTP listener and generates a fresh 128-bit CSPRNG capability token.
    ///
    /// Fails fast if `bind_addr` is already in use (suitable for explicit `--bind`).
    pub async fn bind(bind_addr: SocketAddr, settings: McpSettings) -> Result<Self, String> {
        if !bind_addr.ip().is_loopback() {
            return Err(format!(
                "refusing to bind MCP HTTP server to non-loopback address {bind_addr}; only loopback (127.0.0.1 / ::1) is permitted"
            ));
        }
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|err| format!("failed to bind MCP HTTP server on {bind_addr}: {err}"))?;
        Self::from_listener(listener, settings)
    }

    /// Binds `preferred_addr` (loopback-only), automatically falling back to an ephemeral port on
    /// the same loopback IP (`<ip>:0`) when `preferred_addr` returns `AddrInUse`.
    pub async fn bind_with_fallback(
        preferred_addr: SocketAddr,
        settings: McpSettings,
    ) -> Result<Self, String> {
        if !preferred_addr.ip().is_loopback() {
            return Err(format!(
                "refusing to bind MCP HTTP server to non-loopback address {preferred_addr}; only loopback (127.0.0.1 / ::1) is permitted"
            ));
        }
        let listener = match TcpListener::bind(preferred_addr).await {
            Ok(listener) => listener,
            Err(err) if err.kind() == io::ErrorKind::AddrInUse && preferred_addr.port() != 0 => {
                let fallback_addr = SocketAddr::new(preferred_addr.ip(), 0);
                warn!(
                    "MCP HTTP preferred port {preferred_addr} is in use; falling back to {fallback_addr}"
                );
                TcpListener::bind(fallback_addr).await.map_err(|fb_err| {
                    format!(
                        "failed to bind MCP HTTP server on {preferred_addr} ({err}) or fallback {fallback_addr}: {fb_err}"
                    )
                })?
            }
            Err(err) => {
                return Err(format!(
                    "failed to bind MCP HTTP server on {preferred_addr}: {err}"
                ));
            }
        };
        Self::from_listener(listener, settings)
    }

    fn from_listener(listener: TcpListener, settings: McpSettings) -> Result<Self, String> {
        let local_addr = listener
            .local_addr()
            .map_err(|err| format!("failed to read bound MCP HTTP address: {err}"))?;
        let token = generate_hex_token(settings.http().token_byte_len())?;
        Ok(Self {
            listener,
            local_addr,
            token: Arc::new(RwLock::new(token)),
            settings,
        })
    }

    /// Actual bound loopback socket address (resolves port `0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Full local capability URL ready to copy into an MCP client.
    pub fn endpoint_url(&self) -> String {
        let token = self.current_token();
        let host = format_host_port(self.local_addr);
        format!(
            "http://{host}{}/{token}",
            self.settings.http().path_prefix()
        )
    }

    /// Redacted URL safe for logs and UI status displays.
    pub fn masked_url(&self) -> String {
        let host = format_host_port(self.local_addr);
        format!("http://{host}{}/••••", self.settings.http().path_prefix())
    }

    /// Generates a fresh capability token immediately invalidating the previous URL.
    pub fn rotate_token(&self) -> Result<String, String> {
        let next = generate_hex_token(self.settings.http().token_byte_len())?;
        let mut guard = self
            .token
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = next;
        drop(guard);
        Ok(self.endpoint_url())
    }

    fn current_token(&self) -> String {
        self.token
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Runs the accept loop until `shutdown` resolves.
    pub async fn run<F>(self, backend: Arc<dyn McpBackend>, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()>,
    {
        let limiter = Arc::new(Semaphore::new(
            self.settings.http().max_concurrent_connections(),
        ));
        let retry_delay = self.settings.http().accept_retry_delay();
        let bound_port = self.local_addr.port();
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((mut stream, _peer)) => {
                            let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
                                let _ = write_http_response(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    &[("Content-Type", "application/json; charset=utf-8")],
                                    br#"{"error":"too many concurrent MCP HTTP connections"}"#,
                                )
                                .await;
                                continue;
                            };
                            let backend = Arc::clone(&backend);
                            let token = Arc::clone(&self.token);
                            let settings = self.settings.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let timeout = settings.http().io_timeout();
                                let _ = tokio::time::timeout(
                                    timeout,
                                    handle_connection(stream, backend, token, bound_port, settings),
                                )
                                .await;
                            });
                        }
                        Err(err) => {
                            warn!("ncmesh-mcp http accept error: {err}");
                            tokio::time::sleep(retry_delay).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    backend: Arc<dyn McpBackend>,
    token_lock: Arc<RwLock<String>>,
    bound_port: u16,
    settings: McpSettings,
) {
    let req = match read_http_request(&mut stream, &settings).await {
        Ok(req) => req,
        Err((status, reason, msg)) => {
            let body = serde_json::json!({ "error": msg }).to_string();
            let _ = write_http_response(
                &mut stream,
                status,
                reason,
                &[("Content-Type", "application/json; charset=utf-8")],
                body.as_bytes(),
            )
            .await;
            return;
        }
    };

    // 1. Strict loopback Host header validation (DNS-rebinding defense).
    let Some(host_header) = req.headers.get("host") else {
        let _ = write_json_error(&mut stream, 400, "Bad Request", "missing Host header").await;
        return;
    };
    if !is_valid_loopback_host(host_header, bound_port) {
        let _ = write_json_error(
            &mut stream,
            403,
            "Forbidden",
            "Host header must target loopback",
        )
        .await;
        return;
    }

    // 2. Reject any browser Origin header (zero CORS, CSRF defense).
    if req.headers.contains_key("origin") {
        let _ = write_json_error(
            &mut stream,
            403,
            "Forbidden",
            "browser Origin headers are rejected by local MCP endpoint",
        )
        .await;
        return;
    }

    // 3. Validate path prefix and constant-time capability token.
    let path_only = req.target.split('?').next().unwrap_or(req.target.as_str());
    let prefix = settings.http().path_prefix();
    let expected_token = token_lock
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();

    let (is_mcp_route, authorized) = check_route_and_auth(
        path_only,
        prefix,
        req.headers.get("authorization").map(String::as_str),
        &expected_token,
    );

    if !is_mcp_route {
        let _ = write_json_error(&mut stream, 404, "Not Found", "unknown endpoint").await;
        return;
    }
    if !authorized {
        let body = br#"{"error":"invalid or missing capability token"}"#;
        let _ = write_http_response(
            &mut stream,
            401,
            "Unauthorized",
            &[
                ("Content-Type", "application/json; charset=utf-8"),
                ("WWW-Authenticate", r#"Bearer realm="ncmesh-mcp""#),
            ],
            body,
        )
        .await;
        return;
    }

    // 4. Method dispatch per MCP Streamable HTTP (2025-03-26).
    match req.method.as_str() {
        "DELETE" => {
            let _ = write_http_response(
                &mut stream,
                200,
                "OK",
                &[("Content-Type", "application/json; charset=utf-8")],
                br#"{"ok":true}"#,
            )
            .await;
        }
        "POST" => {
            let content_type = req
                .headers
                .get("content-type")
                .map(String::as_str)
                .unwrap_or("");
            if !is_json_content_type(content_type) {
                let _ = write_json_error(
                    &mut stream,
                    415,
                    "Unsupported Media Type",
                    "Content-Type must be application/json",
                )
                .await;
                return;
            }
            let Ok(body_str) = std::str::from_utf8(&req.body) else {
                let _ = write_json_error(
                    &mut stream,
                    400,
                    "Bad Request",
                    "request body must be valid UTF-8",
                )
                .await;
                return;
            };
            match handle_jsonrpc_message(body_str, backend.as_ref(), &settings).await {
                Some(resp) => {
                    let encoded = serde_json::to_vec(&resp).unwrap_or_else(|_| {
                        br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"encoding error"}}"#.to_vec()
                    });
                    let _ = write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        &[("Content-Type", "application/json; charset=utf-8")],
                        &encoded,
                    )
                    .await;
                }
                None => {
                    let _ = write_http_response(&mut stream, 202, "Accepted", &[], b"").await;
                }
            }
        }
        _ => {
            let body = br#"{"error":"method not allowed; use POST or DELETE"}"#;
            let _ = write_http_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("Allow", "POST, DELETE"),
                ],
                body,
            )
            .await;
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(
    stream: &mut TcpStream,
    settings: &McpSettings,
) -> Result<ParsedHttpRequest, (u16, &'static str, &'static str)> {
    let max_header_bytes = settings.http().max_header_bytes();
    let max_body_bytes = settings.http().max_body_bytes();

    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > max_header_bytes {
            return Err((
                431,
                "Request Header Fields Too Large",
                "HTTP header section exceeds limit",
            ));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| (400, "Bad Request", "failed to read HTTP request"))?;
        if n == 0 {
            return Err((400, "Bad Request", "incomplete HTTP request"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    if header_end > max_header_bytes {
        return Err((
            431,
            "Request Header Fields Too Large",
            "HTTP header section exceeds limit",
        ));
    }

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "Bad Request", "HTTP headers must be valid UTF-8"))?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or((400, "Bad Request", "missing HTTP request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or((400, "Bad Request", "missing HTTP method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or((400, "Bad Request", "missing HTTP target"))?
        .to_string();
    let version = parts
        .next()
        .ok_or((400, "Bad Request", "missing HTTP version"))?;
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err((400, "Bad Request", "unsupported or malformed HTTP version"));
    }

    let mut headers = HashMap::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err((400, "Bad Request", "malformed HTTP header line"));
        };
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim().to_string();
        if key == "transfer-encoding" {
            return Err((
                411,
                "Length Required",
                "Transfer-Encoding is not supported; send Content-Length",
            ));
        }
        if key == "content-length" {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| (400, "Bad Request", "invalid Content-Length header"))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err((400, "Bad Request", "conflicting Content-Length headers"));
            }
            content_length = Some(parsed);
        }
        headers.insert(key, val);
    }

    let expected_len = content_length.unwrap_or(0);
    if expected_len > max_body_bytes {
        return Err((
            413,
            "Payload Too Large",
            "HTTP request body exceeds size limit",
        ));
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(expected_len);
    if buf.len() > body_start {
        let already = &buf[body_start..];
        let take = already.len().min(expected_len);
        body.extend_from_slice(&already[..take]);
    }
    while body.len() < expected_len {
        let remaining = expected_len - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..to_read])
            .await
            .map_err(|_| (400, "Bad Request", "failed to read HTTP body"))?;
        if n == 0 {
            return Err((400, "Bad Request", "truncated HTTP body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn is_valid_loopback_host(host: &str, bound_port: u16) -> bool {
    let trimmed = host.trim().to_ascii_lowercase();
    let allowed = [
        "127.0.0.1".to_string(),
        format!("127.0.0.1:{bound_port}"),
        "localhost".to_string(),
        format!("localhost:{bound_port}"),
        "[::1]".to_string(),
        format!("[::1]:{bound_port}"),
    ];
    allowed.iter().any(|candidate| candidate == &trimmed)
}

fn check_route_and_auth(
    path: &str,
    prefix: &str,
    auth_header: Option<&str>,
    expected_token: &str,
) -> (bool, bool) {
    let prefix_slash = format!("{prefix}/");
    if path == prefix || path == prefix_slash {
        let bearer = auth_header.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
                Some(trimmed[7..].trim())
            } else {
                None
            }
        });
        let ok = bearer
            .map(|tok| constant_time_eq(tok.as_bytes(), expected_token.as_bytes()))
            .unwrap_or(false);
        return (true, ok);
    }

    if let Some(rest) = path.strip_prefix(&prefix_slash) {
        let candidate = rest.trim_end_matches('/');
        if !candidate.is_empty() && !candidate.contains('/') {
            let ok = constant_time_eq(candidate.as_bytes(), expected_token.as_bytes());
            return (true, ok);
        }
        return (true, false);
    }

    (false, false)
}

fn is_json_content_type(raw: &str) -> bool {
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ab = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= usize::from(ab ^ bb);
    }
    std::hint::black_box(diff) == 0
}

fn generate_hex_token(byte_len: usize) -> Result<String, String> {
    let mut raw = vec![0u8; byte_len];
    random_bytes(&mut raw)
        .map_err(|err| format!("failed to generate CSPRNG capability token: {err}"))?;
    let mut out = String::with_capacity(byte_len * 2);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn format_host_port(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => format!("{v4}:{}", addr.port()),
        IpAddr::V6(v6) => format!("[{v6}]:{}", addr.port()),
    }
}

async fn write_json_error(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    message: &str,
) -> io::Result<()> {
    let body = serde_json::json!({ "error": message }).to_string();
    write_http_response(
        stream,
        status,
        reason,
        &[("Content-Type", "application/json; charset=utf-8")],
        body.as_bytes(),
    )
    .await
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::{BoxFuture, ResourceContent, ResourceDescriptor};
    use serde_json::{Value, json};
    use std::net::Ipv4Addr;
    use tokio::sync::oneshot;

    struct DummyBackend;

    impl McpBackend for DummyBackend {
        fn call_tool<'a>(
            &'a self,
            name: &'a str,
            arguments: Value,
        ) -> BoxFuture<'a, Result<Value, String>> {
            Box::pin(async move {
                Ok(json!({
                    "tool": name,
                    "args": arguments,
                    "identities": []
                }))
            })
        }

        fn list_resources<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ResourceDescriptor>, String>> {
            Box::pin(async move { Ok(vec![]) })
        }

        fn read_resource<'a>(
            &'a self,
            _uri: &'a str,
        ) -> BoxFuture<'a, Result<ResourceContent, String>> {
            Box::pin(async move { Err("not found".to_string()) })
        }
    }

    async fn send_raw(addr: SocketAddr, req: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8(resp).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, body.to_string())
    }

    #[tokio::test]
    async fn refuses_non_loopback_bind_address() {
        let settings = McpSettings::default();
        let err = HttpServer::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            settings,
        )
        .await
        .err()
        .expect("non-loopback bind must be rejected");
        assert!(err.contains("non-loopback"));
    }

    #[tokio::test]
    async fn streamable_http_security_hardening_and_rpc_flow() {
        let settings = McpSettings::default();
        let server = HttpServer::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            settings,
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let endpoint = server.endpoint_url();
        let path_with_token = endpoint
            .strip_prefix(&format!("http://{addr}"))
            .unwrap()
            .to_string();
        assert!(server.masked_url().ends_with("/mcp/••••"));

        let token_handle = Arc::clone(&server.token);
        let (tx, rx) = oneshot::channel::<()>();
        let backend: Arc<dyn McpBackend> = Arc::new(DummyBackend);
        let task = tokio::spawn(async move {
            server
                .run(backend, async {
                    let _ = rx.await;
                })
                .await
                .unwrap();
        });

        let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#;

        // 1. Missing token -> 401
        let (status, _) = send_raw(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                addr.port(),
                init_body.len(),
                init_body
            ),
        )
        .await;
        assert_eq!(status, 401);

        // 2. Bad token -> 401
        let (status, _) = send_raw(
            addr,
            &format!(
                "POST /mcp/deadbeef HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                addr.port(),
                init_body.len(),
                init_body
            ),
        )
        .await;
        assert_eq!(status, 401);

        // 3. Browser Origin header -> 403
        let (status, _) = send_raw(
            addr,
            &format!(
                "POST {path_with_token} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                addr.port(),
                init_body.len(),
                init_body
            ),
        )
        .await;
        assert_eq!(status, 403);

        // 4. DNS-rebinding Host header -> 403
        let (status, _) = send_raw(
            addr,
            &format!(
                "POST {path_with_token} HTTP/1.1\r\nHost: evil.example:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                addr.port(),
                init_body.len(),
                init_body
            ),
        )
        .await;
        assert_eq!(status, 403);

        // 5. Wrong Content-Type -> 415
        let (status, _) = send_raw(
            addr,
            &format!(
                "POST {path_with_token} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                addr.port(),
                init_body.len(),
                init_body
            ),
        )
        .await;
        assert_eq!(status, 415);

        // 6. GET -> 405
        let (status, _) = send_raw(
            addr,
            &format!(
                "GET {path_with_token} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            ),
        )
        .await;
        assert_eq!(status, 405);

        // 7. Valid POST initialize -> 200
        let (status, body) = send_raw(
            addr,
            &format!(
                "POST {path_with_token} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
                addr.port(),
                init_body.len(),
                init_body
            ),
        )
        .await;
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(parsed["result"]["serverInfo"]["name"], "ncmesh-mcp");

        // 8. Notification -> 202 Accepted
        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let (status, body) = send_raw(
            addr,
            &format!(
                "POST {path_with_token} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                addr.port(),
                notif.len(),
                notif
            ),
        )
        .await;
        assert_eq!(status, 202);
        assert!(body.is_empty());

        // 9. tools/call via Authorization: Bearer <token> on /mcp -> 200
        let current_tok = token_handle.read().unwrap().clone();
        let call_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"identity_list","arguments":{}}}"#;
        let (status, body) = send_raw(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost:{}\r\nAuthorization: Bearer {current_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                addr.port(),
                call_body.len(),
                call_body
            ),
        )
        .await;
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["id"], 2);
        assert_eq!(parsed["result"]["isError"], false);

        // 10. DELETE session teardown -> 200
        let (status, _) = send_raw(
            addr,
            &format!(
                "DELETE {path_with_token} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            ),
        )
        .await;
        assert_eq!(status, 200);

        let _ = tx.send(());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn bind_with_fallback_recovers_from_occupied_port_while_explicit_bind_fails() {
        let occupant = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupant.local_addr().unwrap();
        let settings = McpSettings::default();

        // Explicit bind must fail fast on AddrInUse.
        let err = HttpServer::bind(occupied_addr, settings.clone())
            .await
            .err()
            .expect("explicit bind on occupied port must fail");
        assert!(err.contains("failed to bind"));

        // Default bind_with_fallback must bind an ephemeral loopback port instead.
        let server = HttpServer::bind_with_fallback(occupied_addr, settings)
            .await
            .expect("bind_with_fallback should recover from AddrInUse");
        assert_eq!(server.local_addr().ip(), occupied_addr.ip());
        assert_ne!(server.local_addr().port(), occupied_addr.port());
        assert_ne!(server.local_addr().port(), 0);
        drop(occupant);
    }
}
