import Foundation
import os

/// Batched snapshot, diagnostics, and optional share URI fetched off `@MainActor`.
public struct LivePollBundle: Sendable {
    public let snapshotJson: String
    public let diagnosticsText: String?
    public let shareUri: String?

    public init(snapshotJson: String, diagnosticsText: String?, shareUri: String?) {
        self.snapshotJson = snapshotJson
        self.diagnosticsText = diagnosticsText
        self.shareUri = shareUri
    }
}

/// Dedicated Swift `actor` wrapping `VpnEngineBackend` so every blocking Rust FFI call
/// runs off `@MainActor` and serializes lifecycle mutations cleanly.
public actor LiveEngineActor {
    private let settings: NcmeshSettings
    private let backendFactory: @Sendable (NcmeshSettings) throws -> any VpnEngineBackend
    private var backend: (any VpnEngineBackend)?
    private let emergencyBackendLock = OSAllocatedUnfairLock<(any VpnEngineBackend)?>(initialState: nil)

    public init(
        settings: NcmeshSettings = .standard,
        backendFactory: @escaping @Sendable (NcmeshSettings) throws -> any VpnEngineBackend = { cfg in
            try VpnFFIBridge(settings: cfg)
        }
    ) {
        self.settings = settings
        self.backendFactory = backendFactory
    }

    public var isLoaded: Bool {
        backend != nil
    }

    private func ensureBackend() throws -> any VpnEngineBackend {
        if let existing = backend {
            return existing
        }
        let created = try backendFactory(settings)
        backend = created
        emergencyBackendLock.withLock { $0 = created }
        return created
    }

    // MARK: - Lifecycle

    public func start() throws {
        let engine = try ensureBackend()
        try engine.start()
    }

    public func stop() throws {
        guard let engine = backend else { return }
        try engine.stop()
    }

    public func shutdown() {
        let engine = backend
        backend = nil
        let lockedEngine = emergencyBackendLock.withLock { state -> (any VpnEngineBackend)? in
            let current = state
            state = nil
            return current
        }
        guard let target = engine ?? lockedEngine else { return }
        try? target.stop()
        target.shutdown()
    }

    /// Non-isolated emergency shutdown hook for `NSApplication.willTerminateNotification`
    /// that bypasses a potentially blocked actor mailbox and relies on `VpnFFIBridge`'s internal locking.
    public nonisolated func shutdownImmediately() {
        let target = emergencyBackendLock.withLock { state -> (any VpnEngineBackend)? in
            let current = state
            state = nil
            return current
        }
        target?.shutdown()
    }

    // MARK: - Queries

    public func snapshotJson() throws -> String {
        let engine = try ensureBackend()
        return try engine.snapshotJson()
    }

    public func diagnosticsText() throws -> String {
        let engine = try ensureBackend()
        return try engine.diagnosticsText()
    }

    public func shareUri(options: ShareUriOptions) throws -> String {
        let engine = try ensureBackend()
        return try engine.shareUri(options: options)
    }

    public func parseUriPreview(_ uri: String) throws -> VpnUriPreviewPayload {
        if let engine = backend {
            return try engine.parseUriPreview(uri)
        }
        return try VpnFFIBridge.parseUriPreview(uri)
    }

    /// Fetches snapshot JSON, diagnostics text, and (when requested) share URI in a single actor hop.
    public func fetchPollBundle(
        shareOptions: ShareUriOptions,
        includeShareUri: Bool
    ) throws -> LivePollBundle {
        guard let engine = backend else {
            throw VpnBridgeError.engineUnavailable("Live VPN engine has not been initialized.")
        }
        let share = includeShareUri ? (try? engine.shareUri(options: shareOptions)) : nil
        let snapshot = try engine.snapshotJson()
        let diagnostics = try? engine.diagnosticsText()
        return LivePollBundle(snapshotJson: snapshot, diagnosticsText: diagnostics, shareUri: share)
    }

    // MARK: - Mutations

    public func pairUri(_ uri: String) throws {
        let engine = try ensureBackend()
        try engine.pairUri(uri)
    }

    public func addRelay(address: String, proto: RelayProtocol) throws {
        let engine = try ensureBackend()
        try engine.addRelay(address: address, proto: proto)
    }

    public func removeRelay(address: String, proto: RelayProtocol) throws {
        let engine = try ensureBackend()
        try engine.removeRelay(address: address, proto: proto)
    }

    public func restoreDefaultRelays() throws {
        let engine = try ensureBackend()
        try engine.restoreDefaultRelays()
    }

    public func setRelayOnly(_ enabled: Bool) throws {
        let engine = try ensureBackend()
        try engine.setRelayOnly(enabled)
    }

    public func setExitNode(_ peerNodeIdHex: String?) throws {
        let engine = try ensureBackend()
        try engine.setExitNode(peerNodeIdHex)
    }

    public func setPeerExitAllowed(peerNodeIdHex: String, allowed: Bool) throws {
        let engine = try ensureBackend()
        try engine.setPeerExitAllowed(peerNodeIdHex: peerNodeIdHex, allowed: allowed)
    }

    public func setSplitDns(_ enabled: Bool) throws {
        let engine = try ensureBackend()
        try engine.setSplitDns(enabled)
    }

    public func setCgnatIpv4(_ enabled: Bool) throws {
        let engine = try ensureBackend()
        try engine.setCgnatIpv4(enabled)
    }

    public func reprobePeer(peerNodeIdHex: String) throws {
        let engine = try ensureBackend()
        try engine.reprobePeer(peerNodeIdHex: peerNodeIdHex)
    }

    public func renamePeer(peerNodeIdHex: String, newName: String) throws {
        let engine = try ensureBackend()
        try engine.renamePeer(peerNodeIdHex: peerNodeIdHex, newName: newName)
    }

    public func bindDnsName(label: String, peerNodeIdHex: String) throws {
        let engine = try ensureBackend()
        try engine.bindDnsName(label: label, peerNodeIdHex: peerNodeIdHex)
    }

    public func unbindDnsName(label: String) throws {
        let engine = try ensureBackend()
        try engine.unbindDnsName(label: label)
    }

    public func removePeer(peerNodeIdHex: String) throws {
        let engine = try ensureBackend()
        try engine.removePeer(peerNodeIdHex: peerNodeIdHex)
    }

    public func pingPeer(peerNodeIdHex: String) throws {
        let engine = try ensureBackend()
        try engine.pingPeer(peerNodeIdHex: peerNodeIdHex)
    }

    public func notifyWake() throws {
        let engine = try ensureBackend()
        try engine.notifyWake()
    }
}
