import AppKit
import NcmeshCore
import SwiftUI

struct MenuBarPopoverView: View {
    @Bindable var store: VpnStore
    let appDelegate: NcmeshAppDelegate
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            connectionHeaderSection
            HairlineDivider()
            localIdentitySection
            HairlineDivider()
            localAgentMcpSection
            HairlineDivider()
            routingPolicySection
            HairlineDivider()
            peersSection
            HairlineDivider()
            footerSection
        }
        .frame(width: DS.popoverWidth)
        .background(DS.Colors.card)
        .onAppear {
            appDelegate.openDashboardWindow = {
                openWindow(id: "dashboard")
            }
        }
    }

    // MARK: - 1. Connection Header & Telemetry Strip

    private var connectionHeaderSection: some View {
        VStack(spacing: DS.space20) {
            HStack(alignment: .center, spacing: DS.space12) {
                HStack(alignment: .center, spacing: DS.space12) {
                    StatusDotView(
                        tone: store.connectionStatusTone,
                        isPulsing: store.vpnEnabled,
                        size: 8
                    )

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: DS.space8) {
                            Text(store.menuBarTitle)
                                .font(DS.Typography.sectionTitle)
                                .tracking(-0.45)
                                .foregroundStyle(DS.Colors.primaryText)

                            SemanticPill(
                                text: store.menuBarModeLabel,
                                tone: .primary,
                                horizontalPadding: 9,
                                verticalPadding: 2
                            )
                        }

                        Text(store.menuBarSubtitle)
                            .font(DS.Typography.metaMono)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.secondaryText)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                }

                Spacer(minLength: DS.space8)

                Toggle("Toggle ncmesh", isOn: vpnBinding)
                    .toggleStyle(.switch)
                    .labelsHidden()
                    .accessibilityLabel("Toggle ncmesh")
            }

            VStack(spacing: 0) {
                HairlineDivider(subtle: true)

                HStack(spacing: 0) {
                    telemetryCell(
                        label: "Down / Up",
                        value: store.formattedThroughputShort,
                        isMonospaced: true,
                        alignment: .leading
                    )
                    .padding(.trailing, DS.space12)

                    HairlineDivider(axis: .vertical, subtle: true)
                        .frame(height: 36)

                    telemetryCell(
                        label: "Underlay",
                        value: store.underlayLabel,
                        isMonospaced: false,
                        alignment: .leading
                    )
                    .padding(.horizontal, DS.space12)

                    HairlineDivider(axis: .vertical, subtle: true)
                        .frame(height: 36)

                    telemetryCell(
                        label: "Session",
                        value: store.posture.sessionCipherSummary,
                        isMonospaced: true,
                        alignment: .leading
                    )
                    .padding(.leading, DS.space12)
                }
                .padding(.top, DS.space16)
            }
        }
        .padding(DS.space20)
    }

    private func telemetryCell(
        label: String,
        value: String,
        isMonospaced: Bool,
        alignment: HorizontalAlignment
    ) -> some View {
        VStack(alignment: alignment, spacing: 4) {
            Text(label)
                .font(DS.Typography.meta)
                .foregroundStyle(DS.Colors.secondaryText)
                .lineLimit(1)

            Text(value)
                .font(isMonospaced ? DS.Typography.uiMonoSemibold : DS.Typography.uiBodyMedium)
                .monospacedDigit()
                .foregroundStyle(DS.Colors.primaryText)
                .lineLimit(1)
                .truncationMode(.tail)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: - 2. Local Identity Row

    private var localIdentitySection: some View {
        VStack(alignment: .leading, spacing: DS.space8) {
            HStack(alignment: .firstTextBaseline, spacing: DS.space8) {
                Text(store.localIdentity.hostname)
                    .font(DS.Typography.uiBodySemibold)
                    .foregroundStyle(DS.Colors.primaryText)
                    .lineLimit(1)

                Spacer()

                Text(store.localIdentity.shortId)
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
            }

            HStack(alignment: .center, spacing: DS.space8) {
                Text(store.localIdentity.ipv6)
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: DS.space4)

                HStack(spacing: 6) {
                    CopyButton(
                        label: "IPv6",
                        textToCopy: store.localIdentity.ipv6,
                        isMonospaced: true,
                        compact: true
                    )
                    CopyButton(
                        label: "URI",
                        textToCopy: store.generatedShareUri,
                        isMonospaced: false,
                        compact: true,
                        concealed: true
                    )
                    .disabled(store.generatedShareUri.isEmpty)
                }
            }

            HStack(spacing: DS.space8) {
                Menu {
                    Section("Focused Identity") {
                        if store.identities.isEmpty {
                            Button("default") {
                                store.selectFocusedIdentity("default")
                            }
                        } else {
                            ForEach(store.identities) { identity in
                                let isFocused = store.focusedIdentityId == identity.id
                                let exitTag = identity.hasActiveExitNode
                                    ? " · Exit: \(identity.exitDisplayName ?? "active")"
                                    : ""
                                Button {
                                    store.selectFocusedIdentity(identity.id)
                                } label: {
                                    HStack {
                                        Text("\(identity.id)\(identity.running ? "" : " (Stopped)")\(exitTag)")
                                        if isFocused {
                                            Image(systemName: "checkmark")
                                        }
                                    }
                                }
                            }
                        }
                    }

                    Divider()

                    Button("+ New Identity…") {
                        openNewIdentitySheet()
                    }

                    Button("Manage Identities…") {
                        openDashboard(tab: .identities)
                    }
                } label: {
                    HStack(spacing: 5) {
                        StatusDotView(tone: .ok, size: 6)
                        Text("\(store.focusedIdentityId) (\(max(1, store.runningIdentitiesCount)) active)")
                            .font(DS.Typography.metaMono)
                            .foregroundStyle(DS.Colors.primaryText)
                        Image(systemName: "chevron.down")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(DS.Colors.secondaryText)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(
                        RoundedRectangle(cornerRadius: DS.radiusSmall, style: .continuous)
                            .fill(DS.Colors.card)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: DS.radiusSmall, style: .continuous)
                            .strokeBorder(DS.Colors.border, lineWidth: 1)
                    )
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)

                Spacer(minLength: DS.space4)

                Button("+ Identity") {
                    openNewIdentitySheet()
                }
                .buttonStyle(SecondaryActionButtonStyle(compact: true))
                .help("Create a new simultaneous local identity")
            }
            .padding(.top, 2)
        }
        .padding(.horizontal, DS.space20)
        .padding(.vertical, DS.space16)
        .background(DS.Colors.sidebar.opacity(0.55))
    }

    // MARK: - 2b. Local Agent MCP URL Row

    private var localAgentMcpSection: some View {
        HStack(alignment: .center, spacing: DS.space8) {
            StatusDotView(tone: store.localMcpEnabled ? .ok : .neutral, size: 7)

            VStack(alignment: .leading, spacing: 2) {
                Text("Agent MCP")
                    .font(DS.Typography.uiBodyMedium)
                    .foregroundStyle(DS.Colors.primaryText)

                Text(store.localMcpMaskedEndpoint ?? "Loopback MCP disabled")
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: DS.space4)

            if let endpointUrl = store.localMcpEndpointURL, store.localMcpEnabled {
                CopyButton(
                    label: "Copy MCP URL",
                    textToCopy: endpointUrl,
                    isMonospaced: false,
                    compact: true,
                    concealed: true
                )
                .help("Copy local MCP Streamable HTTP URL to give to an AI agent")
            } else {
                Button("Enable") {
                    store.setLocalMcpEnabled(true)
                }
                .buttonStyle(SecondaryActionButtonStyle(compact: true))
            }
        }
        .padding(.horizontal, DS.space20)
        .padding(.vertical, 11)
        .background(DS.Colors.sidebar.opacity(0.32))
    }

    // MARK: - 3. Routing Policy Controls

    private var routingPolicySection: some View {
        VStack(spacing: DS.space16) {
            HStack(alignment: .center, spacing: DS.space12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Relay-Only Mode")
                        .font(DS.Typography.uiBodyMedium)
                        .foregroundStyle(DS.Colors.primaryText)
                    Text("For '\(store.focusedIdentityId)' · hide local IP")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .lineLimit(1)
                }

                Spacer(minLength: DS.space8)

                Toggle("Relay-Only Mode", isOn: relayOnlyBinding)
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .labelsHidden()
            }

            HStack(alignment: .center, spacing: DS.space12) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("Exit Node")
                            .font(DS.Typography.uiBodyMedium)
                            .foregroundStyle(DS.Colors.primaryText)

                        if case .ambiguous = store.systemExitRouteState {
                            SemanticPill(
                                text: "Conflict",
                                tone: .error,
                                horizontalPadding: 6,
                                verticalPadding: 1
                            )
                        } else if let owner = store.systemExitRouteState.owningIdentityId,
                                  owner != store.focusedIdentityId {
                            SemanticPill(
                                text: "via \(owner)",
                                tone: .ok,
                                horizontalPadding: 6,
                                verticalPadding: 1
                            )
                        }
                    }

                    Text(store.exitNodeHint)
                        .font(DS.Typography.meta)
                        .foregroundStyle(
                            store.systemExitRouteState.isConflictOrOverlap
                                ? DS.Colors.warn
                                : DS.Colors.secondaryText
                        )
                        .lineLimit(1)
                        .truncationMode(.tail)
                }

                Spacer(minLength: DS.space8)

                if case .ambiguous = store.systemExitRouteState {
                    Button("Resolve") {
                        openDashboard(tab: .identities)
                    }
                    .buttonStyle(SecondaryActionButtonStyle(compact: true))
                } else if let owner = store.systemExitRouteState.owningIdentityId,
                          owner != store.focusedIdentityId {
                    Button("Off") {
                        store.clearAllSystemExits()
                    }
                    .buttonStyle(SecondaryActionButtonStyle(compact: true))
                    .help("Turn off active system exit on '\(owner)'")
                } else {
                    Picker("Exit Node", selection: safeExitNodeSelection) {
                        Text("Off").tag("")
                        ForEach(store.eligibleExitPeers) { peer in
                            Text(exitPickerLabel(for: peer))
                                .tag(peer.id)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                    .frame(maxWidth: 156, alignment: .trailing)
                }
            }
        }
        .padding(.horizontal, DS.space20)
        .padding(.vertical, DS.space16)
    }

    // MARK: - 4. Compact Peers List

    private var peersSection: some View {
        VStack(spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                EyebrowLabel("Peers")
                Spacer()
                Text(store.peerOnlineSummary)
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
            }
            .padding(.horizontal, DS.space20)
            .padding(.top, DS.space12)
            .padding(.bottom, DS.space8)

            if store.peers.isEmpty {
                HStack(spacing: DS.space12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("No peers paired yet")
                            .font(DS.Typography.uiBodyMedium)
                            .foregroundStyle(DS.Colors.primaryText)
                        Text("Share your URI or paste a peer URI to connect")
                            .font(DS.Typography.meta)
                            .foregroundStyle(DS.Colors.secondaryText)
                            .lineLimit(1)
                    }

                    Spacer(minLength: DS.space8)

                    Button("Pair") {
                        openDashboard(tab: .pair)
                    }
                    .buttonStyle(SecondaryActionButtonStyle(compact: true))
                }
                .padding(.horizontal, DS.space20)
                .padding(.vertical, DS.space12)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(store.peers.enumerated()), id: \.element.id) { index, peer in
                            if index > 0 {
                                HairlineDivider(subtle: true)
                                    .padding(.horizontal, DS.space20)
                            }
                            peerRow(peer)
                        }
                    }
                }
                .frame(maxHeight: 248)
            }
        }
        .padding(.bottom, DS.space8)
    }

    private func peerRow(_ peer: PeerItem) -> some View {
        let isSelected = store.selectedPeerId == peer.id
        return HStack(spacing: DS.space12) {
            Button {
                store.selectPeer(peer.id)
                openDashboard(tab: .peers)
            } label: {
                HStack(spacing: DS.space12) {
                    StatusDotView(tone: store.dotTone(for: peer), size: 8)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(peer.name)
                            .font(DS.Typography.uiBodyMedium)
                            .foregroundStyle(DS.Colors.primaryText)
                            .lineLimit(1)
                            .truncationMode(.tail)

                        HStack(spacing: 4) {
                            Text(store.vpnEnabled ? peer.transport : "Offline")
                                .font(DS.Typography.meta)
                                .foregroundStyle(DS.Colors.secondaryText)
                                .lineLimit(1)

                            if store.vpnEnabled, let rtt = peer.rttMs {
                                Text("·")
                                    .font(DS.Typography.meta)
                                    .foregroundStyle(DS.Colors.secondaryText)
                                Text("\(Int(rtt.rounded())) ms")
                                    .font(DS.Typography.metaMono)
                                    .monospacedDigit()
                                    .foregroundStyle(DS.Colors.secondaryText)
                                    .lineLimit(1)
                            }

                            if peer.totalTransferredBytes > 0 {
                                Text("·")
                                    .font(DS.Typography.meta)
                                    .foregroundStyle(DS.Colors.secondaryText)
                                Text(PeerStatsFormatter.bytes(peer.totalTransferredBytes))
                                    .font(DS.Typography.metaMono)
                                    .monospacedDigit()
                                    .foregroundStyle(DS.Colors.secondaryText)
                                    .lineLimit(1)
                            }
                        }
                    }

                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            CopyButton(
                label: "IPv6",
                textToCopy: peer.ipv6,
                isMonospaced: true,
                compact: true
            )
        }
        .padding(.horizontal, DS.space20)
        .padding(.vertical, 11)
        .hairlineRowHighlight(isSelected: isSelected)
    }

    // MARK: - 5. Footer

    private var footerSection: some View {
        HStack(spacing: DS.space8) {
            Button("+ Pair") {
                openDashboard(tab: .pair)
            }
            .buttonStyle(PrimaryActionButtonStyle(compact: true))
            .help("Pair a new peer")

            Spacer()

            Button("Log") {
                openDashboard(tab: .events)
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))

            Button("Dashboard") {
                openDashboard(tab: .peers)
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))

            Button("Quit") {
                dismiss()
                NSApp.terminate(nil)
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))
            .help("Quit ncmesh")
        }
        .padding(.horizontal, DS.space20)
        .padding(.vertical, 14)
        .background(DS.Colors.sidebar)
    }

    // MARK: - Helpers

    private var vpnBinding: Binding<Bool> {
        Binding(
            get: { store.vpnEnabled },
            set: { store.setVpnEnabled($0) }
        )
    }

    private var relayOnlyBinding: Binding<Bool> {
        Binding(
            get: { store.relayOnly },
            set: { store.setRelayOnly($0) }
        )
    }

    private var safeExitNodeSelection: Binding<String> {
        Binding(
            get: {
                let current = store.exitNodeSelection
                guard !current.isEmpty,
                      store.eligibleExitPeers.contains(where: { $0.id == current })
                else {
                    return ""
                }
                return current
            },
            set: { newValue in
                if newValue.isEmpty {
                    store.setExitNode(nil)
                } else {
                    store.activatePeerAsSystemExit(peerId: newValue)
                }
            }
        )
    }

    private func exitPickerLabel(for peer: PeerItem) -> String {
        peer.displayLabel
    }

    private func openDashboard(tab: MainTab) {
        store.selectedTab = tab
        NSApp.setActivationPolicy(.regular)
        openWindow(id: "dashboard")
        NSApp.activate(ignoringOtherApps: true)
        dismiss()
    }

    private func openNewIdentitySheet() {
        store.selectedTab = .identities
        store.presentNewIdentitySheet()
        NSApp.setActivationPolicy(.regular)
        openWindow(id: "dashboard")
        NSApp.activate(ignoringOtherApps: true)
        dismiss()
    }
}
