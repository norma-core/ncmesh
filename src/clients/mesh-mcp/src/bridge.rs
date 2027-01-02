//! Stdio-to-loopback Streamable HTTP bridge (`ncmesh-mcp bridge`).
//!
//! Reads newline-delimited JSON-RPC 2.0 frames from `stdin`, forwards each frame via
//! HTTP/1.1 `POST` over plain `tokio::net::TcpStream` to a strictly validated loopback
//! MCP Streamable HTTP endpoint (`127.0.0.1` / `localhost` / `[::1]`), writes `200 OK`
//! JSON responses to `stdout` (flushing every line), and emits nothing on `202 Accepted`.
//!
//! Strictly never logs to stdout (stderr only).

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use log::warn;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::settings::McpSettings;

const MAX_ENDPOINT_FILE_BYTES: usize = 64 * 1024;

/// Parsed and strictly validated loopback HTTP endpoint for `ncmesh-mcp bridge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeEndpoint {
    connect_addr: SocketAddr,
    is_localhost_name: bool,
    host_header: String,
    path_and_query: String,
}

impl BridgeEndpoint {
    /// Parses and strictly validates that `raw` is a loopback `http://` URL targeting
    /// `127.0.0.1`, `localhost`, or `[::1]`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("bridge URL must not be empty".to_string());
        }
        if trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f || b == b' ') {
            return Err("bridge URL contains invalid whitespace or control characters".to_string());
        }

        let rest = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
            &trimmed[7..]
        } else {
            return Err(
                "bridge URL must use http:// targeting loopback (127.0.0.1 / localhost / [::1])"
                    .to_string(),
            );
        };

        // Strip any fragment (#...).
        let without_fragment = rest.split('#').next().unwrap_or(rest);
        let (authority, path_and_query) = match without_fragment.find(['/', '?']) {
            Some(idx) if without_fragment.as_bytes()[idx] == b'/' => (
                &without_fragment[..idx],
                without_fragment[idx..].to_string(),
            ),
            Some(idx) => (
                &without_fragment[..idx],
                format!("/{}", &without_fragment[idx..]),
            ),
            None => (without_fragment, "/".to_string()),
        };

        if authority.is_empty() {
            return Err("bridge URL is missing host".to_string());
        }
        if authority.contains('@') {
            return Err("bridge URL must not contain userinfo ('@')".to_string());
        }

        let (connect_addr, is_localhost_name, host_header) = parse_loopback_authority(authority)?;

        Ok(Self {
            connect_addr,
            is_localhost_name,
            host_header,
            path_and_query,
        })
    }

    /// Loopback socket address targeted by this bridge endpoint.
    pub fn connect_addr(&self) -> SocketAddr {
        self.connect_addr
    }

    /// Validated `Host` header value (`127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>`).
    pub fn host_header(&self) -> &str {
        &self.host_header
    }

    /// Request target path (and optional query string).
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }

    /// Redacted URL safe for stderr diagnostics (hides any capability token segment).
    pub fn redacted_url(&self) -> String {
        let prefix = self
            .path_and_query
            .split('?')
            .next()
            .unwrap_or(&self.path_and_query);
        let redacted_path = match prefix.rsplit_once('/') {
            Some((dir, seg)) if !dir.is_empty() && !seg.is_empty() => format!("{dir}/••••"),
            _ => prefix.to_string(),
        };
        format!("http://{}{redacted_path}", self.host_header)
    }

    /// Sends one JSON-RPC message via HTTP/1.1 `POST` over plain `TcpStream`.
    ///
    /// Returns:
    /// - `Ok(Some(compact_json))` on `200 OK`
    /// - `Ok(None)` on `202 Accepted` (or empty `200`/`204`)
    /// - `Err(msg)` on transport, timeout, framing, or non-2xx HTTP status errors
    pub async fn post_jsonrpc(
        &self,
        body: &[u8],
        settings: &McpSettings,
    ) -> Result<Option<String>, String> {
        let timeout = settings.http().io_timeout();
        tokio::time::timeout(timeout, self.post_jsonrpc_inner(body, settings))
            .await
            .map_err(|_| {
                format!(
                    "bridge HTTP POST to {} timed out after {}ms",
                    self.redacted_url(),
                    timeout.as_millis()
                )
            })?
    }

    async fn connect_loopback(&self) -> Result<TcpStream, String> {
        match TcpStream::connect(self.connect_addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            Err(first_err) if self.is_localhost_name => {
                let v6_addr =
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), self.connect_addr.port());
                match TcpStream::connect(v6_addr).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        Ok(stream)
                    }
                    Err(_) => Err(format!(
                        "failed to connect to loopback MCP endpoint {}: {first_err}",
                        self.redacted_url()
                    )),
                }
            }
            Err(err) => Err(format!(
                "failed to connect to loopback MCP endpoint {}: {err}",
                self.redacted_url()
            )),
        }
    }

    async fn post_jsonrpc_inner(
        &self,
        body: &[u8],
        settings: &McpSettings,
    ) -> Result<Option<String>, String> {
        let mut stream = self.connect_loopback().await?;

        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path_and_query,
            self.host_header,
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .map_err(|err| format!("failed to write HTTP request headers: {err}"))?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .await
                .map_err(|err| format!("failed to write HTTP request body: {err}"))?;
        }
        stream
            .flush()
            .await
            .map_err(|err| format!("failed to flush HTTP request: {err}"))?;

        let resp = read_http_response(&mut stream, settings).await?;
        match resp.status {
            200 => {
                let text = std::str::from_utf8(&resp.body)
                    .map_err(|_| "HTTP 200 response body is not valid UTF-8".to_string())?
                    .trim();
                if text.is_empty() {
                    return Ok(None);
                }
                let parsed: Value = serde_json::from_str(text)
                    .map_err(|err| format!("HTTP 200 response body is not valid JSON: {err}"))?;
                let compact = serde_json::to_string(&parsed)
                    .map_err(|err| format!("failed to encode JSON response line: {err}"))?;
                Ok(Some(compact))
            }
            202 | 204 => Ok(None),
            other => {
                let snippet = String::from_utf8_lossy(&resp.body);
                let trimmed = snippet.trim();
                if trimmed.is_empty() {
                    Err(format!(
                        "MCP HTTP endpoint {} returned HTTP {other}",
                        self.redacted_url()
                    ))
                } else {
                    let max_chars = 256;
                    let clipped: String = trimmed.chars().take(max_chars).collect();
                    Err(format!(
                        "MCP HTTP endpoint {} returned HTTP {other}: {clipped}",
                        self.redacted_url()
                    ))
                }
            }
        }
    }
}

/// Platform default endpoint discovery file written by `ncmesh` desktop apps:
/// - macOS: `~/Library/Application Support/ncmesh/local-mcp.json`
/// - Linux: `$XDG_DATA_HOME/ncmesh/local-mcp.json` (fallback `~/.local/share/ncmesh/local-mcp.json`)
/// - Windows: `%LOCALAPPDATA%\ncmesh\local-mcp.json`
pub fn default_endpoint_file() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("ncmesh")
                .join("local-mcp.json");
        }
        PathBuf::from("local-mcp.json")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(xdg).join("ncmesh").join("local-mcp.json");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("ncmesh")
                .join("local-mcp.json");
        }
        PathBuf::from("local-mcp.json")
    }
    #[cfg(windows)]
    {
        if let Some(app_data) = std::env::var_os("LOCALAPPDATA").filter(|s| !s.is_empty()) {
            return PathBuf::from(app_data)
                .join("ncmesh")
                .join("local-mcp.json");
        }
        PathBuf::from("local-mcp.json")
    }
}

/// Resolves and strictly validates the bridge target from either `--url` or `--endpoint-file`
/// (falling back to [`default_endpoint_file`] when both are omitted).
pub fn resolve_bridge_endpoint(
    url: Option<&str>,
    endpoint_file: Option<&Path>,
) -> Result<BridgeEndpoint, String> {
    if let Some(raw_url) = url {
        return BridgeEndpoint::parse(raw_url);
    }

    let path = endpoint_file
        .map(Path::to_path_buf)
        .unwrap_or_else(default_endpoint_file);
    let raw_bytes = read_regular_file_bounded(&path, MAX_ENDPOINT_FILE_BYTES)
        .map_err(|err| format!("failed to read MCP endpoint file {}: {err}", path.display()))?;
    let text = std::str::from_utf8(&raw_bytes)
        .map_err(|_| format!("MCP endpoint file {} is not valid UTF-8", path.display()))?;
    let parsed: Value = serde_json::from_str(text).map_err(|err| {
        format!(
            "MCP endpoint file {} is not valid JSON: {err}",
            path.display()
        )
    })?;
    let target_url = parsed.get("url").and_then(Value::as_str).ok_or_else(|| {
        format!(
            "MCP endpoint file {} is missing string field 'url'",
            path.display()
        )
    })?;
    BridgeEndpoint::parse(target_url)
}

/// Runs the stdio ↔ loopback Streamable HTTP bridge loop over arbitrary async streams.
///
/// Writes strictly newline-delimited JSON-RPC 2.0 responses to `writer` (flushing each line),
/// emits nothing for `202 Accepted` notifications, and never logs to stdout.
pub async fn serve_bridge<R, W>(
    mut reader: R,
    mut writer: W,
    endpoint: &BridgeEndpoint,
    settings: &McpSettings,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let max_line = settings.mcp().max_line_bytes();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = read_bounded_line(&mut reader, &mut buf, max_line).await?;
        if n == 0 {
            break;
        }
        if buf.len() > max_line {
            let resp = jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: JSON-RPC line exceeds maximum size",
            );
            write_json_line(&mut writer, &resp).await?;
            continue;
        }
        let line = match String::from_utf8(buf.clone()) {
            Ok(s) => s,
            Err(_) => {
                let resp = jsonrpc_error(Value::Null, -32700, "Parse error: invalid UTF-8");
                write_json_line(&mut writer, &resp).await?;
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req_id = serde_json::from_str::<Value>(trimmed)
            .ok()
            .and_then(|v| v.as_object().and_then(|o| o.get("id").cloned()));

        match endpoint.post_jsonrpc(trimmed.as_bytes(), settings).await {
            Ok(Some(json_line)) => {
                write_raw_line(&mut writer, &json_line).await?;
            }
            Ok(None) => {
                // 202 Accepted (notification) -> emit nothing on stdout.
            }
            Err(err) => {
                warn!("ncmesh-mcp bridge error: {err}");
                if let Some(id) = req_id {
                    let resp = jsonrpc_error(id, -32603, &err);
                    write_json_line(&mut writer, &resp).await?;
                }
            }
        }
    }
    Ok(())
}

fn parse_loopback_authority(authority: &str) -> Result<(SocketAddr, bool, String), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host_inside, after_bracket)) = rest.split_once(']') else {
            return Err("bridge URL has unterminated IPv6 bracket".to_string());
        };
        let v6: Ipv6Addr = host_inside
            .parse()
            .map_err(|_| "bridge URL IPv6 host is invalid".to_string())?;
        if !v6.is_loopback() {
            return Err(format!(
                "refusing non-loopback bridge target [{v6}]; only 127.0.0.1, localhost, or [::1] is permitted"
            ));
        }
        let port = parse_optional_port(after_bracket)?;
        let addr = SocketAddr::new(IpAddr::V6(v6), port);
        return Ok((addr, false, format!("[{v6}]:{port}")));
    }

    let (host, port_part) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err("bridge URL authority contains multiple colons".to_string());
            }
            (h, Some(p))
        }
        None => (authority, None),
    };
    let port = match port_part {
        Some(p) => parse_port_str(p)?,
        None => 80,
    };

    let host_lower = host.to_ascii_lowercase();
    if host_lower == "localhost" {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        return Ok((addr, true, format!("localhost:{port}")));
    }
    if host_lower == "127.0.0.1" {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        return Ok((addr, false, format!("127.0.0.1:{port}")));
    }

    Err(format!(
        "refusing non-loopback bridge target '{host}'; only 127.0.0.1, localhost, or [::1] is permitted"
    ))
}

fn parse_optional_port(after_bracket: &str) -> Result<u16, String> {
    if after_bracket.is_empty() {
        return Ok(80);
    }
    let Some(port_str) = after_bracket.strip_prefix(':') else {
        return Err("bridge URL has invalid suffix after IPv6 host".to_string());
    };
    parse_port_str(port_str)
}

fn parse_port_str(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port '{raw}' in bridge URL"));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| format!("port '{raw}' out of range in bridge URL"))?;
    if port == 0 {
        return Err("bridge URL port must be non-zero".to_string());
    }
    Ok(port)
}

struct ParsedHttpResponse {
    status: u16,
    body: Vec<u8>,
}

async fn read_http_response(
    stream: &mut TcpStream,
    settings: &McpSettings,
) -> Result<ParsedHttpResponse, String> {
    let max_header_bytes = settings.http().max_header_bytes();
    let max_body_bytes = settings.daemon().max_ipc_response_bytes();

    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > max_header_bytes {
            return Err("HTTP response headers exceed maximum size".to_string());
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|err| format!("failed to read HTTP response headers: {err}"))?;
        if n == 0 {
            return Err("unexpected EOF while reading HTTP response headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    if header_end > max_header_bytes {
        return Err("HTTP response headers exceed maximum size".to_string());
    }

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "HTTP response headers are not valid UTF-8".to_string())?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP response status line".to_string())?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts
        .next()
        .ok_or_else(|| "missing HTTP version in response".to_string())?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("unsupported HTTP response version '{version}'"));
    }
    let status_str = status_parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_string())?;
    let status = status_str
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status code '{status_str}'"))?;

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err("malformed HTTP response header line".to_string());
        };
        let key = name.trim().to_ascii_lowercase();
        let value = val.trim().to_string();
        if key == "transfer-encoding" {
            for token in value.split(',') {
                if token.trim().eq_ignore_ascii_case("chunked") {
                    is_chunked = true;
                }
            }
        } else if key == "content-length" {
            let parsed = value
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length in HTTP response".to_string())?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err("conflicting Content-Length headers in HTTP response".to_string());
            }
            content_length = Some(parsed);
        }
        headers.insert(key, value);
    }
    let _ = headers;

    if status == 202 || status == 204 {
        return Ok(ParsedHttpResponse {
            status,
            body: Vec::new(),
        });
    }

    let initial_body = buf[header_end + 4..].to_vec();
    let body = if is_chunked {
        read_chunked_body(stream, initial_body, max_body_bytes).await?
    } else if let Some(expected_len) = content_length {
        if expected_len > max_body_bytes {
            return Err(format!(
                "HTTP response body ({expected_len} bytes) exceeds limit ({max_body_bytes} bytes)"
            ));
        }
        read_fixed_body(stream, initial_body, expected_len).await?
    } else {
        read_eof_body(stream, initial_body, max_body_bytes).await?
    };

    Ok(ParsedHttpResponse { status, body })
}

async fn read_fixed_body(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    expected_len: usize,
) -> Result<Vec<u8>, String> {
    if buf.len() > expected_len {
        buf.truncate(expected_len);
        return Ok(buf);
    }
    let mut chunk = [0u8; 4096];
    while buf.len() < expected_len {
        let remaining = expected_len - buf.len();
        let to_read = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..to_read])
            .await
            .map_err(|err| format!("failed to read HTTP response body: {err}"))?;
        if n == 0 {
            return Err("truncated HTTP response body".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

async fn read_eof_body(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, String> {
    if buf.len() > max_body_bytes {
        return Err("HTTP response body exceeds maximum size".to_string());
    }
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|err| format!("failed to read HTTP response body: {err}"))?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > max_body_bytes {
            return Err("HTTP response body exceeds maximum size".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    mut raw: Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut cursor = 0usize;
    let mut decoded = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        // 1. Read chunk-size line ending in \r\n.
        let line_end = loop {
            if let Some(pos) = find_crlf(&raw[cursor..]) {
                break cursor + pos;
            }
            if raw.len().saturating_sub(cursor) > 1024 {
                return Err("chunked HTTP size line exceeds limit".to_string());
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|err| format!("failed to read chunked HTTP response: {err}"))?;
            if n == 0 {
                return Err("unexpected EOF while reading chunked HTTP size line".to_string());
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&raw[cursor..line_end])
            .map_err(|_| "chunked HTTP size line is not valid UTF-8".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or(size_line).trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid hex chunk size '{hex_part}'"))?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            // Final chunk reached; stop decoding.
            break;
        }
        if decoded.len().saturating_add(chunk_size) > max_body_bytes {
            return Err("chunked HTTP response body exceeds maximum size".to_string());
        }

        // 2. Ensure chunk payload + trailing \r\n are buffered.
        let needed = chunk_size
            .checked_add(2)
            .ok_or_else(|| "chunk size overflow".to_string())?;
        while raw.len().saturating_sub(cursor) < needed {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|err| format!("failed to read chunked HTTP payload: {err}"))?;
            if n == 0 {
                return Err("unexpected EOF inside chunked HTTP payload".to_string());
            }
            raw.extend_from_slice(&tmp[..n]);
        }

        decoded.extend_from_slice(&raw[cursor..cursor + chunk_size]);
        if &raw[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err("missing CRLF terminator after HTTP chunk".to_string());
        }
        cursor += needed;

        // Compact already-consumed prefix periodically to keep buffer bounded.
        if cursor > 8192 {
            raw.drain(..cursor);
            cursor = 0;
        }
    }

    Ok(decoded)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing symlink or non-regular file",
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds max byte limit",
        ));
    }
    let f = fs::File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file grew beyond max byte limit",
        ));
    }
    Ok(buf)
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() <= max_bytes {
                let copy_len = take.min(max_bytes.saturating_add(1).saturating_sub(out.len()));
                out.extend_from_slice(&available[..copy_len]);
            }
            reader.consume(take);
            total = total.saturating_add(take);
            return Ok(total);
        }
        let len = available.len();
        if out.len() <= max_bytes {
            let copy_len = len.min(max_bytes.saturating_add(1).saturating_sub(out.len()));
            out.extend_from_slice(&available[..copy_len]);
        }
        reader.consume(len);
        total = total.saturating_add(len);
    }
}

async fn write_raw_line<W: AsyncWrite + Unpin>(writer: &mut W, line: &str) -> io::Result<()> {
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, value: &Value) -> io::Result<()> {
    let encoded = serde_json::to_string(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    write_raw_line(writer, &encoded).await
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn validates_strict_loopback_urls_only() {
        let ep1 = BridgeEndpoint::parse("http://127.0.0.1:47629/mcp/deadbeef").unwrap();
        assert_eq!(ep1.connect_addr(), "127.0.0.1:47629".parse().unwrap());
        assert_eq!(ep1.host_header(), "127.0.0.1:47629");
        assert_eq!(ep1.path_and_query(), "/mcp/deadbeef");
        assert_eq!(ep1.redacted_url(), "http://127.0.0.1:47629/mcp/••••");

        let ep2 = BridgeEndpoint::parse("http://localhost:8080/mcp/abc").unwrap();
        assert_eq!(ep2.host_header(), "localhost:8080");
        assert_eq!(ep2.path_and_query(), "/mcp/abc");

        let ep3 = BridgeEndpoint::parse("http://[::1]:47629/mcp/abc").unwrap();
        assert_eq!(ep3.connect_addr(), "[::1]:47629".parse().unwrap());
        assert_eq!(ep3.host_header(), "[::1]:47629");

        // Reject non-loopback, https, userinfo, CRLF injection, port 0.
        for bad in [
            "",
            "https://127.0.0.1:47629/mcp/abc",
            "http://192.168.1.10:47629/mcp/abc",
            "http://0.0.0.0:47629/mcp/abc",
            "http://example.com:47629/mcp/abc",
            "http://localhost.evil.com:47629/mcp/abc",
            "http://127.0.0.1@evil.com:47629/mcp/abc",
            "http://[::ffff:127.0.0.1]:47629/mcp/abc",
            "http://127.0.0.1:0/mcp/abc",
            "http://127.0.0.1:47629/mcp/abc\r\nX-Injected: 1",
        ] {
            assert!(
                BridgeEndpoint::parse(bad).is_err(),
                "expected rejection for '{bad}'"
            );
        }
    }

    #[test]
    fn resolves_endpoint_from_json_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("local-mcp.json");
        fs::write(
            &file,
            r#"{"url":"http://127.0.0.1:47629/mcp/0123456789abcdef"}"#,
        )
        .unwrap();

        let ep = resolve_bridge_endpoint(None, Some(&file)).unwrap();
        assert_eq!(ep.connect_addr(), "127.0.0.1:47629".parse().unwrap());
        assert_eq!(ep.path_and_query(), "/mcp/0123456789abcdef");

        // Non-loopback URL in endpoint file is also rejected.
        let bad_file = dir.path().join("bad.json");
        fs::write(&bad_file, r#"{"url":"http://10.0.0.1:47629/mcp/abc"}"#).unwrap();
        assert!(resolve_bridge_endpoint(None, Some(&bad_file)).is_err());
    }

    #[tokio::test]
    async fn supports_chunked_responses_and_silent_202() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Request 1 -> 200 OK with Transfer-Encoding: chunked (split into two chunks)
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = s1.read(&mut req_buf).await.unwrap();
            let part1 = r#"{"jsonrpc":"2.0","id":1,"#;
            let part2 = r#""result":{"ok":true}}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                part1.len(),
                part1,
                part2.len(),
                part2
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();
            s1.shutdown().await.unwrap();

            // Request 2 -> 202 Accepted (notification)
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = s2.read(&mut req_buf).await.unwrap();
            s2.write_all(
                b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            s2.shutdown().await.unwrap();
        });

        let ep = BridgeEndpoint::parse(&format!("http://{addr}/mcp/tok")).unwrap();
        let settings = McpSettings::default();
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n"
        );
        let mut out = Vec::new();
        serve_bridge(
            tokio::io::BufReader::new(input.as_bytes()),
            &mut out,
            &ep,
            &settings,
        )
        .await
        .unwrap();
        server.await.unwrap();

        let text = String::from_utf8(out).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["ok"], true);
    }
}
