import Darwin
import Foundation
import Security
import os

/// Result of a single MCP tool execution dispatched by `LocalMcpServer`.
public struct LocalMcpToolResult: Sendable {
    public let text: String
    public let isError: Bool

    public init(text: String, isError: Bool = false) {
        self.text = text
        self.isError = isError
    }

    public static func json(_ value: Any, isError: Bool = false) -> LocalMcpToolResult {
        if JSONSerialization.isValidJSONObject(value),
           let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]),
           let str = String(data: data, encoding: .utf8) {
            return LocalMcpToolResult(text: str, isError: isError)
        }
        return LocalMcpToolResult(text: "{}", isError: isError)
    }
}

/// Resource descriptor returned by MCP `resources/list`.
public struct LocalMcpResource: Sendable {
    public let uri: String
    public let name: String
    public let description: String
    public let mimeType: String

    public init(uri: String, name: String, description: String, mimeType: String) {
        self.uri = uri
        self.name = name
        self.description = description
        self.mimeType = mimeType
    }
}

/// Content returned by MCP `resources/read`.
public struct LocalMcpResourceContent: Sendable {
    public let uri: String
    public let mimeType: String
    public let text: String

    public init(uri: String, mimeType: String, text: String) {
        self.uri = uri
        self.mimeType = mimeType
        self.text = text
    }
}

/// Handler bridging `LocalMcpServer` HTTP JSON-RPC calls to `VpnStore`.
public protocol LocalMcpRequestHandling: Sendable {
    func callTool(name: String, arguments: [String: Any]) async -> LocalMcpToolResult
    func listResources() async -> [LocalMcpResource]
    func readResource(uri: String) async -> LocalMcpResourceContent?
}

/// Hardened loopback-only MCP Streamable HTTP server (`127.0.0.1:<port>/mcp/<token>`).
///
/// Security invariants:
/// - Binds strictly to `127.0.0.1` (`INADDR_LOOPBACK`) only.
/// - Requires a 128-bit CSPRNG capability token via URL path (`/mcp/<token>`) or
///   `Authorization: Bearer <token>` on `/mcp`, compared in constant time.
/// - Rejects any non-loopback `Host` header (anti-DNS-rebinding).
/// - Rejects any request carrying an `Origin` header and sends zero CORS headers (anti-CSRF).
/// - Requires `Content-Type: application/json` for `POST` requests and bounds payload size.
public final class LocalMcpServer: @unchecked Sendable {
    private struct ServerState {
        var listenFd: Int32 = -1
        var port: UInt16 = 0
        var token: String = ""
        var activeConnections: Int = 0
        var isRunning: Bool = false
    }

    private let settings: NcmeshSettings
    private let handler: any LocalMcpRequestHandling
    private let stateLock = OSAllocatedUnfairLock(initialState: ServerState())
    private let acceptQueue = DispatchQueue(label: "net.normacore.ncmesh.local-mcp.accept", qos: .userInitiated)
    private let workerQueue = DispatchQueue(
        label: "net.normacore.ncmesh.local-mcp.worker",
        qos: .userInitiated,
        attributes: .concurrent
    )

    public init(settings: NcmeshSettings = .standard, handler: any LocalMcpRequestHandling) {
        self.settings = settings
        self.handler = handler
    }

    deinit {
        stop()
    }

    public var isRunning: Bool {
        stateLock.withLock { $0.isRunning }
    }

    public var listeningPort: UInt16 {
        stateLock.withLock { $0.port }
    }

    public var currentToken: String {
        stateLock.withLock { $0.token }
    }

    /// Full local URL to copy and hand to a local AI agent (`http://127.0.0.1:<port>/mcp/<token>`).
    public var endpointURLString: String? {
        stateLock.withLock { state in
            guard state.isRunning, state.port > 0, !state.token.isEmpty else { return nil }
            return "http://127.0.0.1:\(state.port)\(settings.localMcp.pathPrefix)/\(state.token)"
        }
    }

    /// Redacted preview URL safe for display on screen without exposing the capability token.
    public var maskedEndpointDisplay: String? {
        stateLock.withLock { state in
            guard state.isRunning, state.port > 0 else { return nil }
            return "127.0.0.1:\(state.port)\(settings.localMcp.pathPrefix)/••••"
        }
    }

    /// Starts listening on `127.0.0.1:<preferredPort>` (falling back to `:0` if busy).
    @discardableResult
    public func start(preferredPort: UInt16? = nil) throws -> UInt16 {
        let alreadyPort: UInt16? = stateLock.withLock { $0.isRunning ? $0.port : nil }
        if let alreadyPort {
            return alreadyPort
        }

        let targetPort = preferredPort ?? settings.localMcp.defaultPort
        let (fd, boundPort) = try Self.openLoopbackListener(preferredPort: targetPort)
        let token = Self.generateToken(byteLength: settings.localMcp.tokenByteLength)

        stateLock.withLock { state in
            state.listenFd = fd
            state.port = boundPort
            state.token = token
            state.isRunning = true
        }

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFd: fd)
        }
        return boundPort
    }

    /// Stops listening and invalidates the current session token.
    public func stop() {
        let fdToClose: Int32 = stateLock.withLock { state in
            let fd = state.listenFd
            state.listenFd = -1
            state.port = 0
            state.token = ""
            state.isRunning = false
            return fd
        }
        if fdToClose >= 0 {
            _ = Darwin.shutdown(fdToClose, SHUT_RDWR)
            _ = Darwin.close(fdToClose)
        }
    }

    /// Immediately rotates the 128-bit capability token without restarting the listening socket.
    @discardableResult
    public func rotateToken() -> String {
        let fresh = Self.generateToken(byteLength: settings.localMcp.tokenByteLength)
        stateLock.withLock { state in
            if state.isRunning {
                state.token = fresh
            }
        }
        return fresh
    }

    // MARK: - Socket Lifecycle

    private static func openLoopbackListener(preferredPort: UInt16) throws -> (Int32, UInt16) {
        if preferredPort > 0, let bound = tryBindLoopback(port: preferredPort) {
            return bound
        }
        if let ephemeral = tryBindLoopback(port: 0) {
            return ephemeral
        }
        throw NSError(
            domain: "net.normacore.ncmesh.local-mcp",
            code: Int(errno),
            userInfo: [NSLocalizedDescriptionKey: "Failed to bind 127.0.0.1 loopback MCP listener (errno \(errno))."]
        )
    }

    private static func tryBindLoopback(port: UInt16) -> (Int32, UInt16)? {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }

        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

        let bindRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.bind(fd, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRc == 0 else {
            _ = Darwin.close(fd)
            return nil
        }
        guard Darwin.listen(fd, 16) == 0 else {
            _ = Darwin.close(fd)
            return nil
        }

        var actual = sockaddr_in()
        var actualLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRc = withUnsafeMutablePointer(to: &actual) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.getsockname(fd, saPtr, &actualLen)
            }
        }
        guard nameRc == 0 else {
            _ = Darwin.close(fd)
            return nil
        }
        return (fd, UInt16(bigEndian: actual.sin_port))
    }

    private func acceptLoop(listenFd: Int32) {
        while true {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFd = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.accept(listenFd, saPtr, &clientLen)
                }
            }
            if clientFd < 0 {
                let err = errno
                if err == EINTR { continue }
                let stillRunning = stateLock.withLock { $0.isRunning && $0.listenFd == listenFd }
                if !stillRunning {
                    break
                }
                usleep(20_000)
                continue
            }

            var one: Int32 = 1
            _ = Darwin.setsockopt(clientFd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 10, tv_usec: 0)
            _ = Darwin.setsockopt(clientFd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            _ = Darwin.setsockopt(clientFd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            let maxConn = settings.localMcp.maxConcurrentConnections
            let admitted = stateLock.withLock { state -> Bool in
                guard state.isRunning, state.activeConnections < maxConn else { return false }
                state.activeConnections += 1
                return true
            }
            if !admitted {
                Self.writeHttpResponse(
                    fd: clientFd,
                    status: 503,
                    reason: "Service Unavailable",
                    body: Data(#"{"error":"Too many concurrent MCP connections"}"#.utf8)
                )
                _ = Darwin.close(clientFd)
                continue
            }

            workerQueue.async { [weak self] in
                guard let self else {
                    _ = Darwin.close(clientFd)
                    return
                }
                self.handleConnection(clientFd: clientFd)
            }
        }
    }

    private func handleConnection(clientFd: Int32) {
        defer {
            _ = Darwin.close(clientFd)
            stateLock.withLock { state in
                state.activeConnections = max(0, state.activeConnections - 1)
            }
        }

        let maxBody = settings.localMcp.maxRequestBytes
        guard let req = Self.readHttpRequest(fd: clientFd, maxBodyBytes: maxBody) else {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 400,
                reason: "Bad Request",
                body: Data(#"{"error":"Malformed or oversized HTTP request"}"#.utf8)
            )
            return
        }

        let snapshot: (port: UInt16, token: String, running: Bool) = stateLock.withLock {
            ($0.port, $0.token, $0.isRunning)
        }
        guard snapshot.running, !snapshot.token.isEmpty else {
            Self.writeHttpResponse(fd: clientFd, status: 503, reason: "Service Unavailable", body: Data())
            return
        }

        // 1. Anti-DNS-rebinding: enforce strict loopback Host header.
        guard let hostHeader = req.headers["host"],
              Self.isAllowedLoopbackHost(hostHeader, port: snapshot.port) else {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 403,
                reason: "Forbidden",
                body: Data(#"{"error":"Forbidden Host header"}"#.utf8)
            )
            return
        }

        // 2. Anti-CSRF: reject any browser request with an Origin header.
        if req.headers["origin"] != nil {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 403,
                reason: "Forbidden",
                body: Data(#"{"error":"Browser Origin requests are rejected"}"#.utf8)
            )
            return
        }

        // 3. Validate path & 128-bit capability token (path token OR Authorization: Bearer).
        let prefix = settings.localMcp.pathPrefix
        let cleanPath = req.path.split(separator: "?", maxSplits: 1).first.map(String.init) ?? req.path
        guard Self.isAuthorizedRequest(
            path: cleanPath,
            prefix: prefix,
            authHeader: req.headers["authorization"],
            expectedToken: snapshot.token
        ) else {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 401,
                reason: "Unauthorized",
                body: Data(#"{"error":"Invalid or missing MCP capability token"}"#.utf8)
            )
            return
        }

        switch req.method {
        case "DELETE":
            Self.writeHttpResponse(fd: clientFd, status: 200, reason: "OK", body: Data())
            return
        case "GET":
            Self.writeHttpResponse(
                fd: clientFd,
                status: 405,
                reason: "Method Not Allowed",
                extraHeaders: ["Allow": "POST, DELETE"],
                body: Data(#"{"error":"Use HTTP POST for MCP JSON-RPC requests"}"#.utf8)
            )
            return
        case "POST":
            break
        default:
            Self.writeHttpResponse(
                fd: clientFd,
                status: 405,
                reason: "Method Not Allowed",
                extraHeaders: ["Allow": "POST, DELETE"],
                body: Data()
            )
            return
        }

        // 4. Enforce application/json Content-Type.
        guard let contentType = req.headers["content-type"]?.lowercased(),
              contentType.hasPrefix("application/json") else {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 415,
                reason: "Unsupported Media Type",
                body: Data(#"{"error":"Content-Type must be application/json"}"#.utf8)
            )
            return
        }

        // 5. Dispatch JSON-RPC 2.0 request asynchronously and bridge back to this connection thread.
        let semaphore = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable {
            var response: (status: Int, reason: String, body: Data) = (200, "OK", Data())
        }
        let resultBox = Box()
        let bodyData = req.body
        Task {
            resultBox.response = await self.handleJsonRpc(bodyData)
            semaphore.signal()
        }
        semaphore.wait()

        Self.writeHttpResponse(
            fd: clientFd,
            status: resultBox.response.status,
            reason: resultBox.response.reason,
            body: resultBox.response.body
        )
    }

    // MARK: - MCP JSON-RPC 2.0 Dispatch

    private func handleJsonRpc(_ body: Data) async -> (status: Int, reason: String, body: Data) {
        guard let rawObj = try? JSONSerialization.jsonObject(with: body),
              let req = rawObj as? [String: Any],
              (req["jsonrpc"] as? String) == "2.0",
              let method = req["method"] as? String else {
            let err = Self.jsonRpcError(id: NSNull(), code: -32600, message: "Invalid JSON-RPC 2.0 request")
            return (400, "Bad Request", err)
        }

        let id = req["id"]
        let params = (req["params"] as? [String: Any]) ?? [:]

        // Notifications carry no id -> HTTP 202 Accepted per MCP Streamable HTTP spec.
        if id == nil {
            return (202, "Accepted", Data())
        }
        let reqId = id!

        switch method {
        case "initialize":
            let requested = (params["protocolVersion"] as? String) ?? settings.localMcp.protocolVersion
            let negotiated = (requested == "2024-11-05" || requested == "2025-03-26")
                ? requested
                : settings.localMcp.protocolVersion
            let result: [String: Any] = [
                "protocolVersion": negotiated,
                "capabilities": [
                    "tools": [:],
                    "resources": [:]
                ],
                "serverInfo": [
                    "name": settings.localMcp.serverName,
                    "version": settings.bundle.versionString
                ]
            ]
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: result))

        case "ping":
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: [:]))

        case "tools/list":
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: ["tools": Self.toolDefinitions()]))

        case "tools/call":
            guard let toolName = params["name"] as? String, !toolName.isEmpty else {
                return (200, "OK", Self.jsonRpcError(id: reqId, code: -32602, message: "Missing tool name"))
            }
            let arguments = (params["arguments"] as? [String: Any]) ?? [:]
            let outcome = await handler.callTool(name: toolName, arguments: arguments)
            let result: [String: Any] = [
                "content": [
                    ["type": "text", "text": outcome.text]
                ],
                "isError": outcome.isError
            ]
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: result))

        case "resources/list":
            let resources = await handler.listResources().map { r -> [String: Any] in
                [
                    "uri": r.uri,
                    "name": r.name,
                    "description": r.description,
                    "mimeType": r.mimeType
                ]
            }
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: ["resources": resources]))

        case "resources/read":
            guard let uri = params["uri"] as? String, !uri.isEmpty else {
                return (200, "OK", Self.jsonRpcError(id: reqId, code: -32602, message: "Missing resource uri"))
            }
            guard let content = await handler.readResource(uri: uri) else {
                return (200, "OK", Self.jsonRpcError(id: reqId, code: -32002, message: "Resource not found: \(uri)"))
            }
            let result: [String: Any] = [
                "contents": [
                    [
                        "uri": content.uri,
                        "mimeType": content.mimeType,
                        "text": content.text
                    ]
                ]
            ]
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: result))

        default:
            return (200, "OK", Self.jsonRpcError(id: reqId, code: -32601, message: "Method not found: \(method)"))
        }
    }

    // MARK: - Tool Schema Catalog

    public static func toolDefinitions() -> [[String: Any]] {
        [
            [
                "name": "identity_list",
                "description": "List all local ncmesh identities (default + derived + imported) with simultaneous running state, NodeId, overlay IPv6/IPv4, peer counts, and DNS binding counts.",
                "inputSchema": [
                    "type": "object",
                    "properties": [:],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "identity_create",
                "description": "Create a new simultaneous local identity derived from the single macOS Keychain master key (adds zero extra Keychain entries).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "name": ["type": "string", "description": "Lowercase DNS-safe identity name (e.g. 'work', 'agent-ci')."],
                        "ephemeral": ["type": "boolean", "default": false],
                        "auto_start": ["type": "boolean", "default": true]
                    ],
                    "required": ["name"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "identity_start",
                "description": "Start a local identity simultaneously on the active ncmesh hub / single utun interface.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "required": ["identity"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "identity_stop",
                "description": "Stop a running local identity without affecting sibling active identities.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "required": ["identity"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "identity_delete",
                "description": "Stop and permanently delete a non-default local identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "required": ["identity"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_status",
                "description": "Return live status snapshot for an identity (defaults to the focused identity): local NodeId, overlay IPs, peers, relays, DNS bindings, and counters.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_diagnostics",
                "description": "Return the redacted diagnostics bundle for an identity (never includes seeds or ?query secrets).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_pair_uri",
                "description": "Pair a peer using an ncmesh:// URI on the specified identity (defaults to focused identity).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "uri": ["type": "string"]
                    ],
                    "required": ["uri"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_share_uri",
                "description": "Generate a shareable ncmesh:// URI for an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "permanent_private": ["type": "boolean", "default": true],
                        "include_relays": ["type": "boolean", "default": true],
                        "include_direct": ["type": "boolean", "default": false]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_unpair",
                "description": "Remove a paired peer (preserving anti-replay .seq/.floor counters).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string", "description": "Peer NodeId, short_id, or name."]
                    ],
                    "required": ["peer"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_rename_peer",
                "description": "Rename a paired peer (updates *.mesh split DNS without restarting).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string"],
                        "new_name": ["type": "string"]
                    ],
                    "required": ["peer", "new_name"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_ping_peer",
                "description": "Send an authenticated E2E diagnostic ping to a connected peer.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string"]
                    ],
                    "required": ["peer"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_reprobe_peer",
                "description": "Trigger manual path re-probe / reconnect for a peer.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string"]
                    ],
                    "required": ["peer"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_add_relay",
                "description": "Add a UDP or TCP/443 relay endpoint to an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "address": ["type": "string"],
                        "is_tcp": ["type": "boolean", "default": false]
                    ],
                    "required": ["address"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_remove_relay",
                "description": "Remove a configured relay endpoint from an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "address": ["type": "string"],
                        "is_tcp": ["type": "boolean", "default": false]
                    ],
                    "required": ["address"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_set_relay_only",
                "description": "Enable or disable relay-only privacy mode on an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "enabled": ["type": "boolean"]
                    ],
                    "required": ["enabled"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_set_exit_node",
                "description": "Set or clear (omit peer / pass empty string) the active Exit Node for an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string"]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "dns_list",
                "description": "List custom *.mesh DNS name bindings on an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "dns_bind",
                "description": "Bind a custom *.mesh DNS alias (e.g. 'api' or 'db.staging') to a paired peer.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "label": ["type": "string"],
                        "peer": ["type": "string"]
                    ],
                    "required": ["label", "peer"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "dns_unbind",
                "description": "Remove a custom *.mesh DNS alias binding from an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "label": ["type": "string"]
                    ],
                    "required": ["label"],
                    "additionalProperties": false
                ]
            ]
        ]
    }

    // MARK: - HTTP & Security Helpers

    private struct ParsedHttpRequest {
        let method: String
        let path: String
        let headers: [String: String]
        let body: Data
    }

    static func isAllowedLoopbackHost(_ rawHost: String, port: UInt16) -> Bool {
        let lower = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let allowed: Set<String> = [
            "127.0.0.1",
            "127.0.0.1:\(port)",
            "localhost",
            "localhost:\(port)"
        ]
        return allowed.contains(lower)
    }

    static func isAuthorizedRequest(
        path: String,
        prefix: String,
        authHeader: String?,
        expectedToken: String
    ) -> Bool {
        guard !expectedToken.isEmpty else { return false }
        let pathPrefixWithSlash = prefix + "/"
        if path.hasPrefix(pathPrefixWithSlash) {
            let candidate = String(path.dropFirst(pathPrefixWithSlash.count))
            return constantTimeEquals(candidate, expectedToken)
        }
        if path == prefix, let authHeader {
            let trimmed = authHeader.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().hasPrefix("bearer ") {
                let candidate = String(trimmed.dropFirst(7)).trimmingCharacters(in: .whitespacesAndNewlines)
                return constantTimeEquals(candidate, expectedToken)
            }
        }
        return false
    }

    static func constantTimeEquals(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        guard a.count == b.count, !a.isEmpty else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }

    private static func generateToken(byteLength: Int) -> String {
        let len = max(16, byteLength)
        var bytes = [UInt8](repeating: 0, count: len)
        let rc = SecRandomCopyBytes(kSecRandomDefault, len, &bytes)
        if rc != errSecSuccess {
            for i in 0..<len {
                bytes[i] = UInt8.random(in: 0...255)
            }
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func readHttpRequest(fd: Int32, maxBodyBytes: Int) -> ParsedHttpRequest? {
        let maxHeaderBytes = 16_384
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        let delimiter = Data([0x0d, 0x0a, 0x0d, 0x0a])
        var headerEndRange: Range<Data.Index>? = nil

        while headerEndRange == nil {
            let n = Darwin.recv(fd, &chunk, chunk.count, 0)
            if n <= 0 { return nil }
            buffer.append(contentsOf: chunk[0..<n])
            if let range = buffer.range(of: delimiter) {
                headerEndRange = range
                break
            }
            if buffer.count > maxHeaderBytes {
                return nil
            }
        }

        guard let headerRange = headerEndRange else { return nil }
        let headerData = buffer.subdata(in: buffer.startIndex..<headerRange.lowerBound)
        guard let headerText = String(data: headerData, encoding: .utf8) else { return nil }
        let lines = headerText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let parts = requestLine.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let path = String(parts[1])

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if !key.isEmpty {
                headers[key] = val
            }
        }

        let contentLength = Int(headers["content-length"] ?? "0") ?? -1
        guard contentLength >= 0, contentLength <= maxBodyBytes else { return nil }

        var body = Data(buffer[headerRange.upperBound...])
        while body.count < contentLength {
            let remaining = contentLength - body.count
            let toRead = min(chunk.count, remaining)
            let n = Darwin.recv(fd, &chunk, toRead, 0)
            if n <= 0 { return nil }
            body.append(contentsOf: chunk[0..<n])
        }
        if body.count > contentLength {
            body = body.subdata(in: 0..<contentLength)
        }

        return ParsedHttpRequest(method: method, path: path, headers: headers, body: body)
    }

    private static func writeHttpResponse(
        fd: Int32,
        status: Int,
        reason: String,
        extraHeaders: [String: String] = [:],
        body: Data
    ) {
        var headerLines = [
            "HTTP/1.1 \(status) \(reason)",
            "Content-Type: application/json; charset=utf-8",
            "Content-Length: \(body.count)",
            "Cache-Control: no-store",
            "Connection: close"
        ]
        for (k, v) in extraHeaders {
            headerLines.append("\(k): \(v)")
        }
        let headerString = headerLines.joined(separator: "\r\n") + "\r\n\r\n"
        var full = Data(headerString.utf8)
        full.append(body)

        full.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let n = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }
    }

    private static func jsonRpcResult(id: Any, result: [String: Any]) -> Data {
        let payload: [String: Any] = [
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        ]
        return (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
    }

    private static func jsonRpcError(id: Any, code: Int, message: String) -> Data {
        let payload: [String: Any] = [
            "jsonrpc": "2.0",
            "id": id,
            "error": [
                "code": code,
                "message": message
            ]
        ]
        return (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
    }
}
