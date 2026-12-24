import NcmeshCore
import SwiftUI

struct PeersView: View {
    @Bindable var store: VpnStore
    @State private var peerToRename: PeerItem?
    @State private var peerToRemove: PeerItem?

    var body: some View {
        VStack(alignment: .leading, spacing: DS.space32) {
            masterPeersSection

            if let selected = store.selectedPeer {
                HairlineDivider()
                peerInspectorSection(for: selected)
            }
        }
        .sheet(item: $peerToRename) { peer in
            RenamePeerSheet(
                peer: peer,
                maxNameLength: store.settings.maxNodeNameLength(),
                onRename: { newName in
                    store.renamePeer(peerId: peer.id, newName: newName)
                    peerToRename = nil
                },
                onCancel: {
                    peerToRename = nil
                }
            )
        }
        .removePeerConfirmation(peer: $peerToRemove) { peer in
            store.removePeer(peerId: peer.id)
        }
    }

    // MARK: - Master Peers Table

    private var masterPeersSection: some View {
        VStack(alignment: .leading, spacing: DS.space16) {
            HStack(spacing: DS.space16) {
                HStack(alignment: .firstTextBaseline, spacing: DS.space12) {
                    Text("Peers")
                        .font(DS.Typography.sectionTitle)
                        .tracking(-0.45)
                        .foregroundStyle(DS.Colors.primaryText)

                    SemanticPill(
                        text: "Identity: \(store.focusedIdentityId)",
                        tone: store.focusedIdentityId == "default" ? .neutral : .primary,
                        isMonospaced: true,
                        horizontalPadding: 8,
                        verticalPadding: 3
                    )
                }

                Spacer()

                if !store.peers.isEmpty {
                    HStack(spacing: DS.space8) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 13))
                            .foregroundStyle(DS.Colors.secondaryText)

                        TextField("Filter peers…", text: $store.peerSearchQuery)
                            .textFieldStyle(.plain)
                            .font(DS.Typography.uiBody)
                            .frame(width: 170)

                        if !store.peerSearchQuery.isEmpty {
                            Button {
                                store.peerSearchQuery = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 12))
                                    .foregroundStyle(DS.Colors.secondaryText)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, DS.space12)
                    .padding(.vertical, 7)
                    .background(
                        RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                            .fill(DS.Colors.inputBackground)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                            .strokeBorder(DS.Colors.border, lineWidth: 1)
                    )
                }

                Button("+ Pair") {
                    store.selectedTab = .pair
                }
                .buttonStyle(PrimaryActionButtonStyle())
            }

            if store.peers.isEmpty {
                emptyPeersStateView
            } else {
                VStack(spacing: 0) {
                    peerTableHeader
                    HairlineDivider()

                    if store.filteredPeers.isEmpty {
                        Text("No peers match \"\(store.peerSearchQuery)\".")
                            .font(DS.Typography.uiBody)
                            .foregroundStyle(DS.Colors.secondaryText)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, DS.space24)
                    } else {
                        ForEach(Array(store.filteredPeers.enumerated()), id: \.element.id) { index, peer in
                            if index > 0 {
                                HairlineDivider(subtle: true)
                            }
                            peerTableRow(peer)
                        }
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                        .strokeBorder(DS.Colors.border, lineWidth: 1)
                )
            }
        }
    }

    private var emptyPeersStateView: some View {
        VStack(alignment: .leading, spacing: DS.space24) {
            HStack(alignment: .top, spacing: DS.space16) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: DS.space8) {
                        StatusDotView(
                            tone: store.connectionStatusTone,
                            isPulsing: store.vpnEnabled,
                            size: 8
                        )
                        Text(store.vpnEnabled ? "This Mac is Online" : "Local Mesh Offline")
                            .font(DS.Typography.bodyRowSemibold)
                            .foregroundStyle(DS.Colors.primaryText)
                    }

                    Text("No peers paired yet. Copy this Mac's pairing URI to share with another node, or paste a peer's ncmesh:// URI to connect.")
                        .font(DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: DS.space12)

                SemanticPill(
                    text: store.engineMode.shortLabel,
                    tone: store.vpnEnabled ? .ok : .neutral,
                    horizontalPadding: 10,
                    verticalPadding: 4
                )
            }

            VStack(spacing: 0) {
                HairlineDivider(subtle: true)

                HStack(spacing: 0) {
                    emptyIdentityCell(label: "Node FQDN", value: store.localIdentity.hostname)
                        .padding(.trailing, DS.space20)

                    HairlineDivider(axis: .vertical, subtle: true)
                        .frame(height: 40)

                    emptyIdentityCell(label: "Short ID", value: store.localIdentity.shortId)
                        .padding(.horizontal, DS.space20)

                    HairlineDivider(axis: .vertical, subtle: true)
                        .frame(height: 40)

                    emptyIdentityCell(label: "Overlay IPv6", value: store.localIdentity.ipv6)
                        .padding(.horizontal, DS.space20)

                    HairlineDivider(axis: .vertical, subtle: true)
                        .frame(height: 40)

                    emptyIdentityCell(
                        label: "UDP Listen",
                        value: store.localListenAddress.isEmpty ? "—" : store.localListenAddress
                    )
                    .padding(.leading, DS.space20)
                }
                .padding(.vertical, DS.space16)

                HairlineDivider(subtle: true)
            }

            HStack(spacing: DS.space12) {
                CopyButton(
                    label: "Copy My Pairing URI",
                    textToCopy: store.generatedShareUri,
                    prominent: false,
                    concealed: true
                )
                .disabled(store.generatedShareUri.isEmpty)

                Button("+ Pair a Peer") {
                    store.selectedTab = .pair
                }
                .buttonStyle(PrimaryActionButtonStyle())
            }
        }
        .padding(DS.space24)
        .background(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .fill(DS.Colors.background.opacity(0.45))
        )
        .overlay(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .strokeBorder(DS.Colors.border, lineWidth: 1)
        )
    }

    private func emptyIdentityCell(label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            EyebrowLabel(label)
            Text(value)
                .font(DS.Typography.uiMonoMedium)
                .monospacedDigit()
                .foregroundStyle(DS.Colors.primaryText)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var peerTableHeader: some View {
        HStack(spacing: DS.space12) {
            EyebrowLabel("Peer")
                .frame(maxWidth: .infinity, alignment: .leading)
            EyebrowLabel("Transport")
                .frame(width: 156, alignment: .leading)
            EyebrowLabel("RTT")
                .frame(width: 76, alignment: .trailing)
            EyebrowLabel("Loss")
                .frame(width: 68, alignment: .trailing)
            EyebrowLabel("Throughput")
                .frame(width: 148, alignment: .trailing)
        }
        .padding(.horizontal, DS.space16)
        .padding(.vertical, DS.space12)
        .background(DS.Colors.sidebar.opacity(0.6))
    }

    private func peerTableRow(_ peer: PeerItem) -> some View {
        let isSelected = store.selectedPeer?.id == peer.id
        return Button {
            store.selectPeer(peer.id)
        } label: {
            HStack(spacing: DS.space12) {
                HStack(spacing: DS.space12) {
                    StatusDotView(tone: store.dotTone(for: peer), size: 8)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: DS.space8) {
                            Text(peer.name)
                                .font(DS.Typography.bodyRowMedium)
                                .foregroundStyle(DS.Colors.primaryText)
                                .lineLimit(1)

                            if store.exitNodeId == peer.id {
                                SemanticPill(
                                    text: store.systemExitRouteState.owningIdentityId == store.focusedIdentityId
                                        ? "System Exit"
                                        : "Exit",
                                    tone: store.systemExitRouteState.owningIdentityId == store.focusedIdentityId
                                        ? .ok
                                        : .warn,
                                    showDot: true,
                                    horizontalPadding: 7,
                                    verticalPadding: 1
                                )
                            } else if peer.canExit {
                                SemanticPill(
                                    text: "Exit Ready",
                                    tone: .neutral,
                                    horizontalPadding: 7,
                                    verticalPadding: 1
                                )
                            }
                        }
                        Text(peer.shortId)
                            .font(DS.Typography.metaMono)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.secondaryText)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                HStack {
                    SemanticPill(
                        text: store.vpnEnabled ? peer.transport : "Offline",
                        tone: store.tone(for: peer)
                    )
                }
                .frame(width: 156, alignment: .leading)

                Text(store.vpnEnabled && peer.rttMs != nil ? "\(Int((peer.rttMs ?? 0).rounded())) ms" : "—")
                    .font(DS.Typography.uiMonoMedium)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.primaryText)
                    .frame(width: 76, alignment: .trailing)

                Text(store.vpnEnabled && peer.lossPct != nil ? String(format: "%.1f%%", peer.lossPct ?? 0) : "—")
                    .font(DS.Typography.uiMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
                    .frame(width: 68, alignment: .trailing)

                VStack(alignment: .trailing, spacing: 2) {
                    Text(
                        store.vpnEnabled && peer.isOnline
                            ? String(format: "↓%.1f / ↑%.1fM", peer.rxMbps, peer.txMbps)
                            : "—"
                    )
                    .font(DS.Typography.uiMono)
                    .monospacedDigit()
                    .foregroundStyle(store.vpnEnabled && peer.isOnline ? DS.Colors.primaryText : DS.Colors.secondaryText)
                    .lineLimit(1)

                    if peer.totalTransferredBytes > 0 || (store.vpnEnabled && peer.isOnline) {
                        Text(PeerStatsFormatter.bytes(peer.totalTransferredBytes))
                            .font(DS.Typography.metaMono)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.secondaryText)
                            .lineLimit(1)
                    }
                }
                .frame(width: 148, alignment: .trailing)
            }
            .padding(.horizontal, DS.space16)
            .padding(.vertical, 13)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .hairlineRowHighlight(isSelected: isSelected)
    }

    // MARK: - Selected Peer Inspector

    private func peerInspectorSection(for peer: PeerItem) -> some View {
        VStack(alignment: .leading, spacing: DS.space28) {
            // Inspector Header
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: DS.space16) {
                    peerInspectorIdentity(for: peer)
                    Spacer(minLength: DS.space12)
                    peerInspectorActions(for: peer)
                }

                VStack(alignment: .leading, spacing: DS.space12) {
                    peerInspectorIdentity(for: peer)
                    peerInspectorActions(for: peer)
                }
            }

            // Architectural 2-Row × 4-Column Hairline Peer Stats & Counters Grid
            peerStatsGrid(for: peer)

            // Animated Hop-Trace Schematic
            VStack(alignment: .leading, spacing: DS.space12) {
                HStack(alignment: .firstTextBaseline) {
                    EyebrowLabel("Active Route Trace")
                    Spacer()
                    Text(routeSummaryText(for: peer))
                        .font(DS.Typography.metaMono)
                        .monospacedDigit()
                        .foregroundStyle(DS.Colors.secondaryText)
                }

                HopTopologyView(
                    peer: peer,
                    vpnEnabled: store.vpnEnabled,
                    selectedHopIndex: store.selectedHopIndex,
                    onSelectHop: { idx in store.selectHop(idx) }
                )
            }

            // 2-Column Live Telemetry + Path Score Comparison
            VStack(spacing: 0) {
                HairlineDivider(subtle: true)

                HStack(alignment: .top, spacing: DS.space32) {
                    // Left: Live Dual-Series Telemetry Chart
                    VStack(alignment: .leading, spacing: DS.space12) {
                        HStack(alignment: .firstTextBaseline) {
                            EyebrowLabel("Live Telemetry")
                            Spacer()
                            HStack(spacing: 14) {
                                HStack(spacing: 5) {
                                    Circle()
                                        .fill(DS.Colors.relayed)
                                        .frame(width: 7, height: 7)
                                    Text(store.vpnEnabled && peer.rttMs != nil ? "\(Int((peer.rttMs ?? 0).rounded())) ms" : "0 ms")
                                        .font(DS.Typography.metaMono)
                                        .monospacedDigit()
                                        .foregroundStyle(DS.Colors.relayed)
                                }

                                HStack(spacing: 5) {
                                    Circle()
                                        .fill(DS.Colors.ok)
                                        .frame(width: 7, height: 7)
                                    Text(
                                        String(
                                            format: "↓%.1f / ↑%.1f Mbps",
                                            store.vpnEnabled ? peer.rxMbps : 0.0,
                                            store.vpnEnabled ? peer.txMbps : 0.0
                                        )
                                    )
                                    .font(DS.Typography.metaMono)
                                    .monospacedDigit()
                                    .foregroundStyle(DS.Colors.ok)
                                }
                            }
                        }

                        TelemetryChartView(
                            historyRtt: store.vpnEnabled ? peer.historyRtt : Array(repeating: 0, count: max(2, peer.historyRtt.count)),
                            historyMbps: store.vpnEnabled ? peer.historyMbps : Array(repeating: 0, count: max(2, peer.historyMbps.count))
                        )
                        .frame(height: 152)
                    }
                    .frame(maxWidth: .infinity)

                    // Right: Active Path Score / Comparison Table
                    VStack(alignment: .leading, spacing: DS.space12) {
                        HStack(alignment: .firstTextBaseline) {
                            EyebrowLabel(
                                peer.candidates.count <= 1
                                    ? "Active Path Score"
                                    : "Path Score Comparison"
                            )
                            Spacer()
                            Text("RTT + 5ms/loss%")
                                .font(DS.Typography.metaMono)
                                .foregroundStyle(DS.Colors.secondaryText)
                        }

                        pathScoreTable(for: peer)
                    }
                    .frame(maxWidth: .infinity)
                }
                .padding(.top, DS.space20)
            }

            // Hairline 3-Column Footer
            VStack(spacing: 0) {
                HairlineDivider(subtle: true)

                HStack(alignment: .center, spacing: 0) {
                    VStack(alignment: .leading, spacing: 4) {
                        EyebrowLabel("Overlay IPv6")
                        Text(peer.ipv6)
                            .font(DS.Typography.uiMonoMedium)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.primaryText)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.trailing, DS.space20)

                    HairlineDivider(axis: .vertical, subtle: true)
                        .frame(height: 40)

                    VStack(alignment: .leading, spacing: 4) {
                        EyebrowLabel("CGNAT IPv4 · DNS")
                        Text("\(peer.ipv4) · \(peer.name)")
                            .font(DS.Typography.uiMonoMedium)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.primaryText)
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .textSelection(.enabled)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, DS.space20)

                    HairlineDivider(axis: .vertical, subtle: true)
                        .frame(height: 40)

                    let isActiveExit = store.exitNodeId == peer.id
                    let isSystemExitOwner = isActiveExit && store.systemExitRouteState.owningIdentityId == store.focusedIdentityId
                    HStack(spacing: DS.space8) {
                        VStack(alignment: .leading, spacing: 4) {
                            EyebrowLabel("Exit Node (\(store.focusedIdentityId))")
                            Text(
                                isSystemExitOwner
                                    ? "Active System Exit (0/0)"
                                    : (isActiveExit
                                        ? "Active Exit · check conflict"
                                        : (peer.canExit ? "Authorized · standby" : "Strict · src_ip == peer"))
                            )
                            .font(DS.Typography.uiBodyMedium)
                            .foregroundStyle(
                                isSystemExitOwner
                                    ? DS.Colors.ok
                                    : (isActiveExit ? DS.Colors.warn : DS.Colors.primaryText)
                            )
                            .lineLimit(1)
                        }

                        Spacer(minLength: 4)

                        if isActiveExit {
                            Button("Stop Exit") {
                                store.setExitNode(nil)
                            }
                            .buttonStyle(SecondaryActionButtonStyle(compact: true))
                            .help("Stop routing internet traffic through \(peer.name)")
                        } else {
                            Button("Use as Exit") {
                                store.activatePeerAsSystemExit(peerId: peer.id)
                            }
                            .buttonStyle(PrimaryActionButtonStyle(compact: true))
                            .help("Authorize \(peer.name) if needed and make '\(store.focusedIdentityId)' → \(peer.name) the Mac's single active exit node")
                        }

                        Button {
                            store.togglePeerExitPermission(peerId: peer.id)
                        } label: {
                            SemanticPill(
                                text: peer.canExit ? "Allowed" : "Strict",
                                tone: peer.canExit ? .ok : .neutral,
                                horizontalPadding: 10,
                                verticalPadding: 4
                            )
                        }
                        .buttonStyle(.plain)
                        .help(peer.canExit ? "Revoke exit-node permission for \(peer.name)" : "Allow \(peer.name) to act as an exit node")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.leading, DS.space20)
                }
                .padding(.top, DS.space20)
            }
        }
    }

    private func peerInspectorIdentity(for peer: PeerItem) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: DS.space12) {
                StatusDotView(
                    tone: store.dotTone(for: peer),
                    isPulsing: store.vpnEnabled && peer.status == .connected,
                    size: 8
                )

                Text(peer.name)
                    .font(DS.Typography.sectionTitle)
                    .tracking(-0.45)
                    .foregroundStyle(DS.Colors.primaryText)
                    .lineLimit(1)

                SemanticPill(
                    text: store.vpnEnabled ? peer.transport : "Offline",
                    tone: store.tone(for: peer)
                )

                Text("\(peer.role) · floor #\(peer.floor)")
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
                    .lineLimit(1)
            }

            Text(peer.note)
                .font(DS.Typography.uiBody)
                .foregroundStyle(DS.Colors.secondaryText)
        }
    }

    private func peerInspectorActions(for peer: PeerItem) -> some View {
        HStack(spacing: DS.space8) {
            CopyButton(
                label: "Copy IPv6",
                textToCopy: peer.ipv6,
                isMonospaced: true,
                compact: true
            )

            Button("Ping") {
                store.pingPeer(peerId: peer.id)
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))
            .disabled(!store.vpnEnabled)
            .help("Send an authenticated end-to-end diagnostic ping")

            Button("Re-Probe") {
                store.forceReprobe(peerId: peer.id)
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))
            .disabled(!store.vpnEnabled)

            Button("Disconnect") {
                store.disconnectPeer(peerId: peer.id)
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))
            .disabled(!store.vpnEnabled || (peer.status != .connected && peer.status != .reconnecting))
            .help("Disconnect this peer immediately without removing or revoking it")

            Button("Rename") {
                peerToRename = peer
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))

            Button("Remove") {
                peerToRemove = peer
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))
            .help("Unpair and remove this peer")
        }
        .fixedSize(horizontal: true, vertical: false)
    }

    // MARK: - Peer Stats & Counters Grid (2-Row × 4-Column Swiss Hairline Grid)

    private func peerStatsGrid(for peer: PeerItem) -> some View {
        let isActive = store.vpnEnabled && peer.isOnline

        let transferredPrimary = "↓ \(PeerStatsFormatter.bytes(peer.effectiveRxBytes)) / ↑ \(PeerStatsFormatter.bytes(peer.txBytes))"
        let transferredSub = "\(PeerStatsFormatter.compactCount(peer.rxPackets)) rx · \(PeerStatsFormatter.compactCount(peer.txPackets)) tx pkts"

        let ratePrimary = String(
            format: "↓ %.1f / ↑ %.1f Mbps",
            store.vpnEnabled ? peer.rxMbps : 0.0,
            store.vpnEnabled ? peer.txMbps : 0.0
        )
        let rateSub = "Last RX \(PeerStatsFormatter.relativeAge(peer.lastRxAgeSec)) · TX \(PeerStatsFormatter.relativeAge(peer.lastTxAgeSec))"

        let rttPrimary = (store.vpnEnabled && peer.rttMs != nil)
            ? "\(Int((peer.rttMs ?? 0).rounded())) ms"
            : "—"
        let rttSub = rttSummarySubline(for: peer)

        let lossPrimary = (store.vpnEnabled && peer.lossPct != nil)
            ? String(format: "%.1f%%", peer.lossPct ?? 0)
            : "—"
        let bpText = (store.vpnEnabled ? peer.lossBp.map(String.init) : nil) ?? "—"
        let scoreText = (store.vpnEnabled ? peer.activeScoreMs.map { String(format: "%.1f", $0) } : nil) ?? "—"
        let lossSub = "\(bpText) bp · score \(scoreText)"

        let sessionPrimary = isActive
            ? PeerStatsFormatter.uptime(peer.sessionUptimeSec)
            : "Offline"
        let sessionSub = "floor #\(peer.floor) · \(PeerStatsFormatter.compactCount(peer.rekeysTotal)) rekeys · \(PeerStatsFormatter.compactCount(peer.reconnectsTotal)) conn"

        let hopUnit = peer.hopCount == 1 ? "hop" : "hops"
        let transportToken = store.vpnEnabled ? peer.displayClientTransport : "Offline"
        let pathPrimary = "\(peer.hopCount) \(hopUnit) · \(transportToken)"
        let endpointText = peer.endpoint ?? "—"
        let pathSub = "\(PeerStatsFormatter.compactCount(peer.migrationsTotal)) migrations · \(endpointText)"

        let recordsPrimary: String
        if peer.lastRecordSeq != nil || peer.lastRecordNum != nil {
            let seqText = peer.lastRecordSeq.map(PeerStatsFormatter.compactCount) ?? "—"
            let numText = peer.lastRecordNum.map(PeerStatsFormatter.compactCount) ?? "—"
            recordsPrimary = "seq #\(seqText) · rec #\(numText)"
        } else {
            recordsPrimary = "Idle"
        }
        let recordsSub = "\(PeerStatsFormatter.compactCount(peer.rxMessages)) authenticated msgs"

        let filterPrimary = "\(PeerStatsFormatter.compactCount(peer.spoofDrops)) spoof"
        let filterColor = peer.spoofDrops == 0 ? DS.Colors.ok : DS.Colors.error
        let filterSub = "\(PeerStatsFormatter.compactCount(peer.txDrops)) tx · \(PeerStatsFormatter.compactCount(peer.nonIpDrops)) non-IP"

        return VStack(alignment: .leading, spacing: DS.space12) {
            HStack(alignment: .firstTextBaseline) {
                EyebrowLabel("Peer Stats & Counters")
                Spacer()
                Text(isActive ? "Live · \(peer.shortId)" : "Idle · \(peer.shortId)")
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
            }

            VStack(spacing: 0) {
                // Row 1: Traffic & Latency
                HStack(spacing: 0) {
                    peerStatCell(
                        eyebrow: "Transferred",
                        primary: transferredPrimary,
                        subline: transferredSub
                    )
                    HairlineDivider(axis: .vertical, subtle: true)
                    peerStatCell(
                        eyebrow: "Rate & Activity",
                        primary: ratePrimary,
                        subline: rateSub
                    )
                    HairlineDivider(axis: .vertical, subtle: true)
                    peerStatCell(
                        eyebrow: "RTT & Jitter",
                        primary: rttPrimary,
                        subline: rttSub
                    )
                    HairlineDivider(axis: .vertical, subtle: true)
                    peerStatCell(
                        eyebrow: "Loss & Score",
                        primary: lossPrimary,
                        subline: lossSub
                    )
                }
                .fixedSize(horizontal: false, vertical: true)

                HairlineDivider(subtle: true)

                // Row 2: Session, Path & Filter
                HStack(spacing: 0) {
                    peerStatCell(
                        eyebrow: "Session",
                        primary: sessionPrimary,
                        subline: sessionSub
                    )
                    HairlineDivider(axis: .vertical, subtle: true)
                    peerStatCell(
                        eyebrow: "Path & Endpoint",
                        primary: pathPrimary,
                        subline: pathSub,
                        sublineTruncation: .middle
                    )
                    HairlineDivider(axis: .vertical, subtle: true)
                    peerStatCell(
                        eyebrow: "Mesh Records",
                        primary: recordsPrimary,
                        subline: recordsSub
                    )
                    HairlineDivider(axis: .vertical, subtle: true)
                    peerStatCell(
                        eyebrow: "L3 Filter",
                        primary: filterPrimary,
                        primaryColor: filterColor,
                        subline: filterSub
                    )
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            .background(DS.Colors.background.opacity(0.45))
            .clipShape(RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                    .strokeBorder(DS.Colors.border, lineWidth: 1)
            )
        }
    }

    private func peerStatCell(
        eyebrow: String,
        primary: String,
        primaryColor: Color = DS.Colors.primaryText,
        subline: String,
        sublineTruncation: Text.TruncationMode = .tail
    ) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            EyebrowLabel(eyebrow)

            Text(primary)
                .font(DS.Typography.bodyRowMonoSemibold)
                .monospacedDigit()
                .foregroundStyle(primaryColor)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                .padding(.top, DS.space8)

            Text(subline)
                .font(DS.Typography.metaMono)
                .monospacedDigit()
                .foregroundStyle(DS.Colors.secondaryText)
                .lineLimit(1)
                .truncationMode(sublineTruncation)
                .padding(.top, DS.space4)
        }
        .padding(.horizontal, DS.space16)
        .padding(.vertical, DS.space16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .help("\(eyebrow): \(primary)\n\(subline)")
    }

    private func rttSummarySubline(for peer: PeerItem) -> String {
        guard store.vpnEnabled else {
            return "— · ±— ms"
        }
        let hasStats = peer.rttMinMs != nil || peer.rttAvgMs != nil || peer.rttMaxMs != nil
        let rangePart: String
        if hasStats {
            let minText = peer.rttMinMs.map(String.init) ?? "—"
            let avgText = peer.rttAvgMs.map { String(format: "%.1f", $0) } ?? "—"
            let maxText = peer.rttMaxMs.map(String.init) ?? "—"
            rangePart = "\(minText)/\(avgText)/\(maxText)"
        } else {
            rangePart = "—"
        }
        let jitterText = peer.jitterMs.map { String(format: "%.1f", $0) } ?? "—"
        if let pingMs = peer.lastPingRttMs {
            if hasStats {
                return "ping \(pingMs) ms · \(rangePart) · ±\(jitterText)"
            }
            return "ping \(pingMs) ms · ±\(jitterText) ms"
        }
        return "\(rangePart) · ±\(jitterText) ms"
    }

    private func routeSummaryText(for peer: PeerItem) -> String {
        guard store.vpnEnabled, let rtt = peer.rttMs, let loss = peer.lossPct else {
            return "Idle"
        }
        return String(format: "RTT %d ms · Loss %.1f%%", Int(rtt.rounded()), loss)
    }

    private func pathScoreTable(for peer: PeerItem) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: DS.space8) {
                Text("Candidate")
                    .font(DS.Typography.metaMedium)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text("RTT")
                    .font(DS.Typography.metaMedium)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .frame(width: 56, alignment: .trailing)
                Text("Loss")
                    .font(DS.Typography.metaMedium)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .frame(width: 52, alignment: .trailing)
                Text("Score")
                    .font(DS.Typography.metaMedium)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .frame(width: 68, alignment: .trailing)
            }
            .padding(.bottom, DS.space8)

            if peer.candidates.isEmpty {
                HairlineDivider(subtle: true)
                Text("No candidate paths while offline.")
                    .font(DS.Typography.uiBody)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, DS.space16)
            } else {
                ForEach(peer.candidates) { candidate in
                    HairlineDivider(subtle: true)
                    HStack(spacing: DS.space8) {
                        HStack(spacing: DS.space8) {
                            if candidate.isActive {
                                StatusDotView(tone: .ok, size: 7)
                            } else {
                                Color.clear.frame(width: 7, height: 7)
                            }
                            Text(candidate.path)
                                .font(candidate.isActive ? DS.Typography.uiBodyMedium : DS.Typography.uiBody)
                                .foregroundStyle(candidate.isActive ? DS.Colors.primaryText : DS.Colors.secondaryText)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        Text(candidate.rttMs.map { "\(Int($0.rounded())) ms" } ?? "—")
                            .font(DS.Typography.metaMono)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.primaryText)
                            .frame(width: 56, alignment: .trailing)

                        Text(candidate.lossPct.map { String(format: "%.1f%%", $0) } ?? "—")
                            .font(DS.Typography.metaMono)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.secondaryText)
                            .frame(width: 52, alignment: .trailing)

                        Text(candidate.scoreMs.map { String(format: "%.1f ms", $0) } ?? "Blocked")
                            .font(DS.Typography.metaMonoSemibold)
                            .monospacedDigit()
                            .foregroundStyle(candidate.scoreMs == nil ? DS.Colors.secondaryText : DS.Colors.primaryText)
                            .frame(width: 68, alignment: .trailing)
                    }
                    .padding(.vertical, 10)
                }
            }
        }
    }
}
