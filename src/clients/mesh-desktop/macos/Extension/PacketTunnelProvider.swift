import Foundation
import NcmeshCore
import Network
import NetworkExtension
import os

/// NetworkExtension Packet Tunnel Provider for `ncmesh` on macOS.
///
/// Configures `NEPacketTunnelNetworkSettings` via `TunnelRouteBuilder` using `vpn-core`'s
/// dynamically selected conflict-free IPv6 & IPv4 overlay prefixes, `MTU 1280`, `*.mesh` split DNS,
/// and optional full-tunnel `0.0.0.0/0` + `::/0` exit node with dynamic `/32` & `/128` underlay
/// `excludedRoutes` loop guard; bridges `NEPacketTunnelFlow` packets <-> `VpnFFIBridge` without
/// blocking outbound reads behind control IPC, and handles host app IPC.
private struct UncheckedSendable<Value>: @unchecked Sendable {
    let value: Value
}

private struct PacketPlaneState {
    var bridge: VpnFFIBridge?
    var isStopping: Bool = false
}

private struct AppliedRouteState: Equatable {
    var localOverlayIpv6: String
    var localCgnatIpv4: String
    var overlayIpv6Prefix: String
    var cgnatIpv4Prefix: String
    var dnsServerIpv6: String?
    var dnsServerIpv4: String?
    var splitDnsEnabled: Bool
    var cgnatIpv4Enabled: Bool
    var exitNodeId: String?
    var underlayExcludedIps: [String]

    init(settings: NcmeshSettings) {
        self.localOverlayIpv6 = settings.tunnel.defaultLocalOverlayIpv6
        self.localCgnatIpv4 = settings.tunnel.defaultLocalCgnatIpv4
        self.overlayIpv6Prefix = settings.defaultOverlayIpv6Cidr()
        self.cgnatIpv4Prefix = settings.defaultCgnatIpv4Cidr()
        self.dnsServerIpv6 = nil
        self.dnsServerIpv4 = nil
        self.splitDnsEnabled = true
        self.cgnatIpv4Enabled = true
        self.exitNodeId = nil
        self.underlayExcludedIps = []
    }
}

private struct QueuedSettingsApply {
    let candidate: AppliedRouteState
    let completion: (@Sendable (Error?) -> Void)?
}

public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: "net.normacore.ncmesh.desktop.tunnel", category: "PacketTunnel")
    private let settings = NcmeshSettings.standard
    private let controlQueue = DispatchQueue(label: "net.normacore.ncmesh.tunnel.control")
    private let dataPlaneLock = OSAllocatedUnfairLock(initialState: PacketPlaneState())

    private var bridge: VpnFFIBridge?
    private var pendingBridge: VpnFFIBridge?
    private var pathMonitor: NWPathMonitor?
    private var routeSyncTimer: DispatchSourceTimer?
    private var isRouteSyncTimerSuspended = false
    private var lastPathSummary: String = ""
    private var isStopping = false
    private var activeInterfaceName: String?
    private var activeStateDirPath: String?
    private var activeSeedDirPath: String?
    private var activeNodeName: String?
    private var activeRelayOnly: Bool = false
    private var activeHostOccupiedCidrs: String?
    private var usedAppGroup: Bool = false

    private var appliedRouteState = AppliedRouteState(settings: .standard)
    private var inFlightRouteState: AppliedRouteState?
    private var isApplyingNetworkSettings = false
    private var pendingSettingsQueue: [QueuedSettingsApply] = []
    private var pendingBackgroundCandidate: AppliedRouteState?

    // MARK: - Tunnel Lifecycle

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let relayOnly = (options?["relay_only"] as? NSNumber)?.boolValue ?? false
        let splitDns = (options?["split_dns"] as? NSNumber)?.boolValue ?? true
        let cgnatIpv4 = (options?["cgnat_ipv4"] as? NSNumber)?.boolValue ?? true
        let requestedExit: String? = (options?["exit_node_id"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let requestedNodeName: String? = (options?["node_name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let optionsHostCidrs: String? = (options?["host_occupied_cidrs"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let profileHostCidrs: String? = ((protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["host_occupied_cidrs"] as? String)
            .flatMap { $0.isEmpty ? nil : $0 }
        let hostOccupiedCidrs = optionsHostCidrs ?? profileHostCidrs
        let finishBox = UncheckedSendable(value: completionHandler)

        controlQueue.async { [weak self] in
            guard let self else {
                finishBox.value(nil)
                return
            }
            self.isStopping = false
            self.dataPlaneLock.withLock { state in
                state.isStopping = false
                state.bridge = nil
            }
            self.appliedRouteState = AppliedRouteState(settings: self.settings)
            self.appliedRouteState.splitDnsEnabled = splitDns
            self.appliedRouteState.cgnatIpv4Enabled = cgnatIpv4
            self.appliedRouteState.exitNodeId = requestedExit
            self.pendingSettingsQueue.removeAll()
            self.pendingBackgroundCandidate = nil
            self.inFlightRouteState = nil

            do {
                let storage = try AppGroupStorage.prepareDirectories(settings: self.settings)
                self.activeStateDirPath = storage.stateDir.path
                self.activeSeedDirPath = storage.seedDir.path
                self.activeNodeName = requestedNodeName
                self.activeRelayOnly = relayOnly
                self.activeHostOccupiedCidrs = hostOccupiedCidrs
                self.usedAppGroup = storage.usedAppGroup
                let ffi = try VpnFFIBridge(
                    settings: self.settings,
                    stateDir: storage.stateDir,
                    seedDir: storage.seedDir,
                    nodeName: requestedNodeName,
                    useDefaultRelays: true,
                    relayOnly: relayOnly,
                    extraOccupiedCidrs: hostOccupiedCidrs
                )
                try ffi.setSplitDns(splitDns)
                try ffi.setCgnatIpv4(cgnatIpv4)
                if let exit = requestedExit {
                    try? ffi.setExitNode(exit)
                }

                // Wire inbound packets from Rust vpn-core -> macOS utun NEPacketTunnelFlow.
                // Data plane remains closed (`dataPlaneLock.bridge == nil`) until `setTunnelNetworkSettings` completes.
                try ffi.setInboundCallback { [weak self] packetData, af in
                    guard let self else { return }
                    let active = self.dataPlaneLock.withLock { !$0.isStopping && $0.bridge != nil }
                    guard active else { return }
                    let protocolNumber = NSNumber(value: af == 4 ? AF_INET : AF_INET6)
                    self.packetFlow.writePackets([packetData], withProtocols: [protocolNumber])
                }

                try ffi.start()
                let snapshotJson = try ffi.snapshotJson()
                let snapshot = try VpnSnapshotDecoder.decode(snapshotJson)
                let initialCandidate = self.routeState(from: snapshot)
                let probeSource = snapshot.addressSpaceProbeSource ?? "unknown"
                let conflictsSummary = snapshot.addressSpaceConflicts.isEmpty
                    ? "none"
                    : snapshot.addressSpaceConflicts.joined(separator: "; ")

                // Keep `ffi` unpublished until `setTunnelNetworkSettings` succeeds.
                self.pendingBridge = ffi
                self.isApplyingNetworkSettings = true
                self.inFlightRouteState = initialCandidate

                let networkSettings = self.buildNetworkSettings(for: initialCandidate)
                self.setTunnelNetworkSettings(networkSettings) { [weak self] error in
                    guard let self else {
                        finishBox.value(error)
                        return
                    }
                    self.controlQueue.async {
                        self.isApplyingNetworkSettings = false
                        self.inFlightRouteState = nil

                        if self.isStopping {
                            self.pendingBridge = nil
                            ffi.shutdown()
                            let cancelledError = NSError(
                                domain: self.settings.bundle.tunnelExtensionBundleIdentifier,
                                code: Int(ECANCELED),
                                userInfo: [NSLocalizedDescriptionKey: "Tunnel startup was cancelled because stopTunnel was requested."]
                            )
                            finishBox.value(cancelledError)
                            return
                        }

                        if let error {
                            self.logger.error("Failed to apply NEPacketTunnelNetworkSettings: \(error.localizedDescription, privacy: .public)")
                            self.teardownEngine()
                            finishBox.value(error)
                            return
                        }

                        // Publish engine and open dataplane only after `setTunnelNetworkSettings` completes.
                        self.appliedRouteState = initialCandidate
                        self.activeInterfaceName = UtunInterfaceDetector.findInterfaceName(
                            matchingIpv6: self.appliedRouteState.localOverlayIpv6,
                            matchingIpv4: self.appliedRouteState.cgnatIpv4Enabled ? self.appliedRouteState.localCgnatIpv4 : nil
                        )
                        self.pendingBridge = nil
                        self.bridge = ffi
                        self.dataPlaneLock.withLock { state in
                            state.bridge = ffi
                            state.isStopping = false
                        }

                        self.startUnderlayPathMonitor()
                        self.startUnderlayRouteSyncTimer()
                        self.beginOutboundPacketReadLoop()
                        let resolvedIface = self.activeInterfaceName ?? self.settings.tunnel.defaultInterfaceName
                        self.logger.info(
                            "MeshTunnelExtension online: utun=\(resolvedIface, privacy: .public) ipv6=\(self.appliedRouteState.localOverlayIpv6, privacy: .public) v6Prefix=\(self.appliedRouteState.overlayIpv6Prefix, privacy: .public) v4Prefix=\(self.appliedRouteState.cgnatIpv4Prefix, privacy: .public) probeSource=\(probeSource, privacy: .public) conflicts=\(conflictsSummary, privacy: .public) mtu=\(self.settings.tunnelMtuBytes()) appGroup=\(storage.usedAppGroup)"
                        )
                        finishBox.value(nil)
                        self.drainNextNetworkSettingsApplyIfNeeded()
                    }
                }
            } catch {
                self.logger.error("Failed to start ncmesh-vpn-core: \(error.localizedDescription, privacy: .public)")
                self.teardownEngine()
                finishBox.value(error)
            }
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        let finishBox = UncheckedSendable(value: completionHandler)
        dataPlaneLock.withLock { state in
            state.isStopping = true
            state.bridge = nil
        }
        controlQueue.async { [weak self] in
            guard let self else {
                finishBox.value()
                return
            }
            self.logger.info("Stopping MeshTunnelExtension (reason=\(reason.rawValue))")
            self.teardownEngine()
            finishBox.value()
        }
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        let finishBox = UncheckedSendable(value: completionHandler)
        controlQueue.async { [weak self] in
            guard let self else {
                finishBox.value()
                return
            }
            self.logger.info("macOS sleep event received by MeshTunnelExtension — pausing route sync timer")
            self.pauseUnderlayRouteSyncTimer()
            finishBox.value()
        }
    }

    public override func wake() {
        controlQueue.async { [weak self] in
            guard let self else { return }
            self.logger.info("macOS wake event — resuming route sync timer and notifying vpn-core to re-probe paths")
            self.resumeUnderlayRouteSyncTimer()
            try? self.bridge?.notifyWake()
            self.syncUnderlayRoutesIfNeeded()
        }
    }

    // MARK: - Host App IPC

    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let replyBox = UncheckedSendable(value: completionHandler)
        controlQueue.async { [weak self] in
            let reply = replyBox.value
            guard let self, let ffi = self.bridge else {
                reply?(Self.encodeJson(["ok": false, "error": "Tunnel engine not running"]))
                return
            }

            guard let obj = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any],
                  let action = obj["action"] as? String else {
                reply?(Self.encodeJson(["ok": false, "error": "Invalid IPC request"]))
                return
            }

            do {
                switch action {
                case "get_snapshot":
                    let json = try ffi.snapshotJson()
                    if let snap = try? VpnSnapshotDecoder.decode(json) {
                        self.syncRouteStateFromSnapshot(snap)
                    }
                    reply?(json.data(using: .utf8))

                case "get_diagnostics":
                    let text = try ffi.diagnosticsText()
                    reply?(text.data(using: .utf8))

                case "get_tunnel_info":
                    if self.activeInterfaceName == nil {
                        self.activeInterfaceName = UtunInterfaceDetector.findInterfaceName(
                            matchingIpv6: self.appliedRouteState.localOverlayIpv6,
                            matchingIpv4: self.appliedRouteState.cgnatIpv4Enabled ? self.appliedRouteState.localCgnatIpv4 : nil
                        )
                    }
                    var info: [String: Any] = [
                        "ok": true,
                        "app_group_used": self.usedAppGroup
                    ]
                    if let iface = self.activeInterfaceName, !iface.isEmpty {
                        info["interface_name"] = iface
                    }
                    if let stateDir = self.activeStateDirPath, !stateDir.isEmpty {
                        info["state_dir"] = stateDir
                    }
                    if let shortVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
                       !shortVersion.isEmpty {
                        info["short_version"] = shortVersion
                    }
                    if let bundleVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
                       !bundleVersion.isEmpty {
                        info["bundle_version"] = bundleVersion
                    }
                    reply?(Self.encodeJson(info))

                case "set_relay_only":
                    let enabled = (obj["enabled"] as? Bool) ?? false
                    try ffi.setRelayOnly(enabled)
                    self.activeRelayOnly = enabled
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "set_exit_node":
                    let peerId = (obj["peer_id"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                    try ffi.setExitNode(peerId)
                    let candidate = self.candidateRouteState(from: ffi) { state in
                        state.exitNodeId = peerId
                    }
                    self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                        if let error {
                            replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                        } else {
                            replyBox.value?(Self.encodeJson(["ok": true]))
                        }
                    }

                case "set_peer_exit_allowed":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    let allowed = (obj["allowed"] as? Bool) ?? false
                    try ffi.setPeerExitAllowed(peerNodeIdHex: peerId, allowed: allowed)
                    let activeExit = self.latestEffectiveRouteState().exitNodeId
                    if !allowed && activeExit != nil {
                        let candidate = self.candidateRouteState(from: ffi) { _ in }
                        if candidate != self.latestEffectiveRouteState() {
                            self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                                if let error {
                                    replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                                } else {
                                    replyBox.value?(Self.encodeJson(["ok": true]))
                                }
                            }
                            return
                        }
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "set_split_dns":
                    let enabled = (obj["enabled"] as? Bool) ?? true
                    try ffi.setSplitDns(enabled)
                    let candidate = self.candidateRouteState(from: ffi) { state in
                        state.splitDnsEnabled = enabled
                    }
                    self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                        if let error {
                            replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                        } else {
                            replyBox.value?(Self.encodeJson(["ok": true]))
                        }
                    }

                case "set_cgnat_ipv4":
                    let enabled = (obj["enabled"] as? Bool) ?? true
                    try ffi.setCgnatIpv4(enabled)
                    let candidate = self.candidateRouteState(from: ffi) { state in
                        state.cgnatIpv4Enabled = enabled
                    }
                    self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                        if let error {
                            replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                        } else {
                            replyBox.value?(Self.encodeJson(["ok": true]))
                        }
                    }

                case "pair_uri":
                    let uri = (obj["uri"] as? String) ?? ""
                    try ffi.pairUri(uri)
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "share_uri":
                    let options = ShareUriOptions(
                        permanentPrivate: (obj["permanent_private"] as? Bool) ?? true,
                        embedOperatorRelays: (obj["include_relays"] as? Bool) ?? true,
                        includeDirectLanHint: (obj["include_direct"] as? Bool) ?? false
                    )
                    let uri = try ffi.shareUri(options: options)
                    reply?(Self.encodeJson(["ok": true, "uri": uri]))

                case "add_relay":
                    let address = (obj["address"] as? String) ?? ""
                    let isTcp = (obj["is_tcp"] as? Bool) ?? false
                    try ffi.addRelay(address: address, proto: isTcp ? .tcp : .udp)
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "remove_relay":
                    let address = (obj["address"] as? String) ?? ""
                    let isTcp = (obj["is_tcp"] as? Bool) ?? false
                    try ffi.removeRelay(address: address, proto: isTcp ? .tcp : .udp)
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "restore_default_relays":
                    try ffi.restoreDefaultRelays()
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                case "reprobe_peer":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    try ffi.reprobePeer(peerNodeIdHex: peerId)
                    reply?(Self.encodeJson(["ok": true]))

                case "rename_peer":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    let newName = (obj["new_name"] as? String) ?? ""
                    try ffi.renamePeer(peerNodeIdHex: peerId, newName: newName)
                    reply?(Self.encodeJson(["ok": true]))

                case "remove_peer":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    try ffi.removePeer(peerNodeIdHex: peerId)
                    if self.latestEffectiveRouteState().exitNodeId != nil {
                        self.syncUnderlayRoutesIfNeeded()
                    }
                    reply?(Self.encodeJson(["ok": true]))

                case "export_identity_backup":
                    guard let stateDirPath = self.activeStateDirPath else {
                        reply?(Self.encodeJson(["ok": false, "error": "Tunnel state directory is unavailable"]))
                        return
                    }
                    let passphrase = (obj["passphrase"] as? String) ?? ""
                    let seedURL = self.activeSeedDirPath.map { URL(fileURLWithPath: $0, isDirectory: true) }
                    let json = try VpnFFIBridge.exportIdentityBackupJson(
                        stateDir: URL(fileURLWithPath: stateDirPath, isDirectory: true),
                        seedDir: seedURL,
                        passphrase: passphrase
                    )
                    reply?(json.data(using: .utf8))

                case "import_identity_backup":
                    guard let stateDirPath = self.activeStateDirPath else {
                        reply?(Self.encodeJson(["ok": false, "error": "Tunnel state directory is unavailable"]))
                        return
                    }
                    let armoredBackup = (obj["armored_backup"] as? String) ?? ""
                    let passphrase = (obj["passphrase"] as? String) ?? ""
                    let stateURL = URL(fileURLWithPath: stateDirPath, isDirectory: true)
                    let seedURL = self.activeSeedDirPath.map { URL(fileURLWithPath: $0, isDirectory: true) }

                    // Release DurableStore .store.lock before mutating durable identity state.
                    self.dataPlaneLock.withLock { $0.bridge = nil }
                    self.bridge = nil
                    ffi.shutdown()

                    let importJson: String
                    do {
                        importJson = try VpnFFIBridge.importIdentityBackupJson(
                            stateDir: stateURL,
                            seedDir: seedURL,
                            armoredBackup: armoredBackup,
                            passphrase: passphrase
                        )
                    } catch {
                        // Best-effort restart with existing identity if FFI call itself failed.
                        _ = try? self.restartBridgeAfterIdentitySwap(stateDir: stateURL, seedDir: seedURL)
                        throw error
                    }

                    let parsedImport = try? VpnSnapshotDecoder.decodeIdentityImport(importJson)
                    let restartedCandidate = try self.restartBridgeAfterIdentitySwap(
                        stateDir: stateURL,
                        seedDir: seedURL
                    )
                    if parsedImport?.ok == true, let candidate = restartedCandidate {
                        self.enqueueNetworkSettingsApply(candidate: candidate) { error in
                            if let error {
                                replyBox.value?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
                            } else {
                                replyBox.value?(importJson.data(using: .utf8))
                            }
                        }
                    } else {
                        reply?(importJson.data(using: .utf8))
                    }

                case "ping_peer":
                    let peerId = (obj["peer_id"] as? String) ?? ""
                    try ffi.pingPeer(peerNodeIdHex: peerId)
                    reply?(Self.encodeJson(["ok": true]))

                case "notify_wake":
                    try ffi.notifyWake()
                    self.syncUnderlayRoutesIfNeeded()
                    reply?(Self.encodeJson(["ok": true]))

                default:
                    reply?(Self.encodeJson(["ok": false, "error": "Unknown IPC action: \(action)"]))
                }
            } catch {
                reply?(Self.encodeJson(["ok": false, "error": error.localizedDescription]))
            }
        }
    }

    // MARK: - Packet Flow & Serialized Network Settings

    private func beginOutboundPacketReadLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            let activeBridge: VpnFFIBridge? = self.dataPlaneLock.withLock { state in
                state.isStopping ? nil : state.bridge
            }
            guard let activeBridge else { return }

            for packet in packets where !packet.isEmpty {
                // Non-blocking drop-at-edge backpressure inside vpn-core.
                _ = try? activeBridge.injectOutboundPacket(packet)
            }
            self.beginOutboundPacketReadLoop()
        }
    }

    private func buildNetworkSettings(for state: AppliedRouteState) -> NEPacketTunnelNetworkSettings {
        TunnelRouteBuilder.buildNetworkSettings(
            settings: settings,
            localOverlayIpv6: state.localOverlayIpv6,
            localCgnatIpv4: state.localCgnatIpv4,
            splitDnsEnabled: state.splitDnsEnabled,
            cgnatIpv4Enabled: state.cgnatIpv4Enabled,
            exitNodeId: state.exitNodeId,
            underlayExcludedIps: state.underlayExcludedIps,
            overlayIpv6PrefixCidr: state.overlayIpv6Prefix,
            ipv4OverlayPrefixCidr: state.cgnatIpv4Prefix,
            dnsServerIpv6: state.dnsServerIpv6,
            dnsServerIpv4: state.dnsServerIpv4
        )
    }

    private func latestEffectiveRouteState() -> AppliedRouteState {
        pendingSettingsQueue.last?.candidate
            ?? pendingBackgroundCandidate
            ?? inFlightRouteState
            ?? appliedRouteState
    }

    private func candidateRouteState(
        from ffi: VpnFFIBridge,
        fallbackMutate: (inout AppliedRouteState) -> Void
    ) -> AppliedRouteState {
        if let json = try? ffi.snapshotJson(),
           let snap = try? VpnSnapshotDecoder.decode(json) {
            return routeState(from: snap)
        }
        var fallback = latestEffectiveRouteState()
        fallbackMutate(&fallback)
        return fallback
    }

    private func enqueueNetworkSettingsApply(
        candidate: AppliedRouteState,
        completion: (@Sendable (Error?) -> Void)?
    ) {
        guard !isStopping else {
            let err = NSError(
                domain: settings.bundle.tunnelExtensionBundleIdentifier,
                code: Int(ECANCELED),
                userInfo: [NSLocalizedDescriptionKey: "Tunnel is stopping."]
            )
            completion?(err)
            return
        }

        if isApplyingNetworkSettings {
            if let completion {
                pendingSettingsQueue.append(QueuedSettingsApply(candidate: candidate, completion: completion))
            } else {
                // Coalesce background re-applies to a single pending state.
                pendingBackgroundCandidate = candidate
            }
            return
        }

        applyNetworkSettingsNow(QueuedSettingsApply(candidate: candidate, completion: completion))
    }

    private func applyNetworkSettingsNow(_ request: QueuedSettingsApply) {
        guard !isStopping else {
            let err = NSError(
                domain: settings.bundle.tunnelExtensionBundleIdentifier,
                code: Int(ECANCELED),
                userInfo: [NSLocalizedDescriptionKey: "Tunnel is stopping."]
            )
            request.completion?(err)
            return
        }

        isApplyingNetworkSettings = true
        inFlightRouteState = request.candidate
        let updated = buildNetworkSettings(for: request.candidate)
        setTunnelNetworkSettings(updated) { [weak self] error in
            guard let self else {
                request.completion?(error)
                return
            }
            self.controlQueue.async {
                self.isApplyingNetworkSettings = false
                self.inFlightRouteState = nil

                if let error {
                    self.logger.error("Failed to re-apply tunnel settings: \(error.localizedDescription, privacy: .public)")
                    request.completion?(error)
                } else if self.isStopping {
                    let cancelledError = NSError(
                        domain: self.settings.bundle.tunnelExtensionBundleIdentifier,
                        code: Int(ECANCELED),
                        userInfo: [NSLocalizedDescriptionKey: "Tunnel stopped while applying settings."]
                    )
                    request.completion?(cancelledError)
                } else {
                    self.appliedRouteState = request.candidate
                    if let detected = UtunInterfaceDetector.findInterfaceName(
                        matchingIpv6: self.appliedRouteState.localOverlayIpv6,
                        matchingIpv4: self.appliedRouteState.cgnatIpv4Enabled ? self.appliedRouteState.localCgnatIpv4 : nil
                    ) {
                        self.activeInterfaceName = detected
                    }
                    request.completion?(nil)
                }

                self.drainNextNetworkSettingsApplyIfNeeded()
            }
        }
    }

    private func drainNextNetworkSettingsApplyIfNeeded() {
        guard !isStopping, !isApplyingNetworkSettings else { return }
        if !pendingSettingsQueue.isEmpty {
            let next = pendingSettingsQueue.removeFirst()
            applyNetworkSettingsNow(next)
            return
        }
        if let backgroundCandidate = pendingBackgroundCandidate {
            pendingBackgroundCandidate = nil
            if backgroundCandidate != appliedRouteState {
                applyNetworkSettingsNow(QueuedSettingsApply(candidate: backgroundCandidate, completion: nil))
            }
        }
    }

    private func syncUnderlayRoutesIfNeeded() {
        guard !isStopping, let ffi = bridge else { return }
        guard let json = try? ffi.snapshotJson(),
              let snap = try? VpnSnapshotDecoder.decode(json) else {
            return
        }
        syncRouteStateFromSnapshot(snap)
    }

    private func restartBridgeAfterIdentitySwap(
        stateDir: URL,
        seedDir: URL?
    ) throws -> AppliedRouteState? {
        let currentRoute = latestEffectiveRouteState()
        let reopened = try VpnFFIBridge(
            settings: settings,
            stateDir: stateDir,
            seedDir: seedDir,
            nodeName: activeNodeName,
            useDefaultRelays: true,
            relayOnly: activeRelayOnly,
            extraOccupiedCidrs: activeHostOccupiedCidrs
        )
        try reopened.setSplitDns(currentRoute.splitDnsEnabled)
        try reopened.setCgnatIpv4(currentRoute.cgnatIpv4Enabled)
        try reopened.setInboundCallback { [weak self] packetData, af in
            guard let self else { return }
            let active = self.dataPlaneLock.withLock { !$0.isStopping && $0.bridge != nil }
            guard active else { return }
            let protocolNumber = NSNumber(value: af == 4 ? AF_INET : AF_INET6)
            self.packetFlow.writePackets([packetData], withProtocols: [protocolNumber])
        }
        try reopened.start()
        self.bridge = reopened
        self.dataPlaneLock.withLock { state in
            if !state.isStopping {
                state.bridge = reopened
            }
        }
        if let json = try? reopened.snapshotJson(),
           let snap = try? VpnSnapshotDecoder.decode(json) {
            return routeState(from: snap)
        }
        return nil
    }

    private func routeState(from snap: VpnCoreSnapshot) -> AppliedRouteState {
        var state = AppliedRouteState(settings: settings)
        state.localOverlayIpv6 = snap.local.overlayIpv6
        state.localCgnatIpv4 = snap.local.cgnatIpv4
        state.overlayIpv6Prefix = snap.overlayIpv6Prefix
        state.cgnatIpv4Prefix = snap.cgnatIpv4Prefix
        state.dnsServerIpv6 = snap.overlayIpv6Dns
        state.dnsServerIpv4 = snap.cgnatIpv4Dns
        state.splitDnsEnabled = snap.splitDnsEnabled
        state.cgnatIpv4Enabled = snap.cgnatIpv4Enabled
        state.exitNodeId = snap.exitNodeId.flatMap { $0.isEmpty ? nil : $0 }
        state.underlayExcludedIps = Self.canonicalUnderlayList(
            snap.underlayExcludedIps,
            overlayIpv6PrefixCidr: state.overlayIpv6Prefix,
            ipv4OverlayPrefixCidr: state.cgnatIpv4Prefix
        )
        return state
    }

    private func syncRouteStateFromSnapshot(_ snap: VpnCoreSnapshot) {
        guard !isStopping else { return }
        let candidate = routeState(from: snap)
        let current = latestEffectiveRouteState()

        let exitChanged = (candidate.exitNodeId != current.exitNodeId)
        let prefixOrDnsChanged =
            candidate.overlayIpv6Prefix != current.overlayIpv6Prefix
            || candidate.cgnatIpv4Prefix != current.cgnatIpv4Prefix
            || candidate.dnsServerIpv6 != current.dnsServerIpv6
            || candidate.dnsServerIpv4 != current.dnsServerIpv4
            || candidate.localOverlayIpv6 != current.localOverlayIpv6
            || candidate.localCgnatIpv4 != current.localCgnatIpv4
            || candidate.cgnatIpv4Enabled != current.cgnatIpv4Enabled
            || candidate.splitDnsEnabled != current.splitDnsEnabled
        let exclusionsChanged = (candidate.exitNodeId != nil && candidate.underlayExcludedIps != current.underlayExcludedIps)

        if prefixOrDnsChanged || exitChanged {
            logger.info(
                "Synced route/address-space state from engine (v6=\(candidate.overlayIpv6Prefix, privacy: .public) v4=\(candidate.cgnatIpv4Prefix, privacy: .public) exitActive=\(candidate.exitNodeId != nil)) — reapplying tunnel routes"
            )
            enqueueNetworkSettingsApply(candidate: candidate, completion: nil)
        } else if exclusionsChanged {
            logger.info("Updating full-tunnel underlay excluded routes (\(candidate.underlayExcludedIps.count) IPs)")
            enqueueNetworkSettingsApply(candidate: candidate, completion: nil)
        }
    }

    private static func canonicalUnderlayList(
        _ rawIps: [String],
        overlayIpv6PrefixCidr: String? = nil,
        ipv4OverlayPrefixCidr: String? = nil
    ) -> [String] {
        let (v4, v6) = TunnelRouteBuilder.partitionCanonicalUnderlayIps(
            rawIps,
            overlayIpv6PrefixCidr: overlayIpv6PrefixCidr,
            ipv4OverlayPrefixCidr: ipv4OverlayPrefixCidr
        )
        return v4 + v6
    }

    // MARK: - Underlay Path Monitor & Periodic Exclusion Sync

    private func startUnderlayPathMonitor() {
        pathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let interfaces = path.availableInterfaces
                .filter { $0.type != .other }
                .map { "\($0.name):\($0.index)" }
                .sorted()
                .joined(separator: ",")
            let gateways = path.gateways
                .map(\.debugDescription)
                .sorted()
                .joined(separator: ",")
            let summary = "\(path.status)|if=\(interfaces)|gw=\(gateways)|exp=\(path.isExpensive)|con=\(path.isConstrained)"
            if !self.lastPathSummary.isEmpty && self.lastPathSummary != summary {
                self.logger.info("Underlay path changed (\(summary, privacy: .public)) — triggering notify_wake")
                try? self.bridge?.notifyWake()
                self.syncUnderlayRoutesIfNeeded()
            }
            self.lastPathSummary = summary
        }
        monitor.start(queue: controlQueue)
        pathMonitor = monitor
    }

    private func startUnderlayRouteSyncTimer() {
        cancelUnderlayRouteSyncTimer()
        let interval = settings.routeSyncIntervalSeconds()
        let timer = DispatchSource.makeTimerSource(queue: controlQueue)
        timer.schedule(deadline: .now() + .seconds(interval), repeating: .seconds(interval))
        timer.setEventHandler { [weak self] in
            self?.syncUnderlayRoutesIfNeeded()
        }
        timer.resume()
        isRouteSyncTimerSuspended = false
        routeSyncTimer = timer
    }

    private func pauseUnderlayRouteSyncTimer() {
        guard let timer = routeSyncTimer, !isRouteSyncTimerSuspended else { return }
        timer.suspend()
        isRouteSyncTimerSuspended = true
    }

    private func resumeUnderlayRouteSyncTimer() {
        guard let timer = routeSyncTimer, isRouteSyncTimerSuspended else { return }
        timer.resume()
        isRouteSyncTimerSuspended = false
    }

    private func cancelUnderlayRouteSyncTimer() {
        guard let timer = routeSyncTimer else { return }
        if isRouteSyncTimerSuspended {
            timer.resume()
            isRouteSyncTimerSuspended = false
        }
        timer.cancel()
        routeSyncTimer = nil
    }

    // MARK: - Teardown

    private func teardownEngine() {
        isStopping = true
        dataPlaneLock.withLock { state in
            state.isStopping = true
            state.bridge = nil
        }
        cancelUnderlayRouteSyncTimer()
        pathMonitor?.cancel()
        pathMonitor = nil

        let queued = pendingSettingsQueue
        pendingSettingsQueue.removeAll()
        pendingBackgroundCandidate = nil
        let cancelledError = NSError(
            domain: settings.bundle.tunnelExtensionBundleIdentifier,
            code: Int(ECANCELED),
            userInfo: [NSLocalizedDescriptionKey: "Tunnel stopped before settings could be applied."]
        )
        for item in queued {
            item.completion?(cancelledError)
        }

        pendingBridge?.shutdown()
        pendingBridge = nil
        bridge?.shutdown()
        bridge = nil
        activeInterfaceName = nil
        activeStateDirPath = nil
        usedAppGroup = false
    }

    private static func encodeJson(_ object: [String: Any]) -> Data? {
        try? JSONSerialization.data(withJSONObject: object)
    }
}
