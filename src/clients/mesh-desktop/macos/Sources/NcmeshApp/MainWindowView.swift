import NcmeshCore
import SwiftUI

struct MainWindowView: View {
    @Bindable var store: VpnStore

    var body: some View {
        NavigationSplitView {
            sidebarView
                .navigationSplitViewColumnWidth(
                    min: DS.sidebarWidth,
                    ideal: DS.sidebarWidth,
                    max: DS.sidebarWidth
                )
        } detail: {
            detailWorkspace
        }
        .navigationTitle("ncmesh")
        .navigationSubtitle(store.localIdentity.hostname)
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                identityContextMenu
                modeAndScenarioMenu
                connectDisconnectButton
                SemanticPill(
                    text: store.windowStatusLabel,
                    tone: store.connectionStatusTone,
                    showDot: true,
                    isPulsing: store.vpnEnabled,
                    horizontalPadding: 12,
                    verticalPadding: 5
                )
            }
        }
        .sheet(isPresented: $store.onboarding.isSheetPresented) {
            OnboardingSheet(store: store)
        }
        .sheet(isPresented: $store.isNewIdentitySheetPresented) {
            NewIdentitySheet(
                existingIds: Set(store.identities.map(\.id)),
                maxNameLength: min(32, store.settings.maxNodeNameLength()),
                onCreate: { name, ephemeral, autoStart in
                    store.createLocalIdentity(name: name, ephemeral: ephemeral, autoStart: autoStart)
                    store.isNewIdentitySheetPresented = false
                },
                onCancel: {
                    store.isNewIdentitySheetPresented = false
                }
            )
        }
    }

    // MARK: - Sidebar (232pt)

    private var sidebarView: some View {
        VStack(alignment: .leading, spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    EyebrowLabel("Network")
                        .padding(.horizontal, DS.space12)
                        .padding(.top, DS.space4)
                        .padding(.bottom, DS.space4)

                    sidebarButton(tab: .peers, badgeCount: store.peers.count)
                    sidebarButton(tab: .relays, badgeCount: store.relays.count)
                    sidebarButton(tab: .pair, badgeCount: nil)
                    sidebarButton(tab: .identities, badgeCount: store.runningIdentitiesCount)

                    EyebrowLabel("System")
                        .padding(.horizontal, DS.space12)
                        .padding(.top, DS.space20)
                        .padding(.bottom, DS.space4)

                    sidebarButton(tab: .events, badgeCount: store.events.count)
                    sidebarButton(tab: .settings, badgeCount: nil)

                    activeIdentitiesSidebarStrip
                        .padding(.top, DS.space20)
                }
                .padding(DS.space16)
            }

            Spacer(minLength: 0)

            HairlineDivider()

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: store.connectionStatusTone, size: 8)
                    Text(store.extensionStatusLabel)
                        .font(DS.Typography.uiBodyMedium)
                        .foregroundStyle(DS.Colors.primaryText)
                        .lineLimit(1)
                }

                if store.engineMode == .liveLocal, let listenSummary = store.localListenSummary {
                    Text(listenSummary)
                        .font(DS.Typography.metaMono)
                        .monospacedDigit()
                        .foregroundStyle(DS.Colors.secondaryText)
                }

                Text("MTU \(store.posture.mtuBytes) · \(store.posture.overlayIpv6PrefixCidr)")
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)

                Text(store.posture.hubCapacitySummary)
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
            }
            .padding(.horizontal, DS.space20)
            .padding(.vertical, DS.space16)
        }
        .frame(maxHeight: .infinity)
        .background(DS.Colors.sidebar)
    }

    private func sidebarButton(tab: MainTab, badgeCount: Int?) -> some View {
        let isActive = store.selectedTab == tab
        return Button {
            store.selectedTab = tab
        } label: {
            HStack(spacing: 10) {
                Image(systemName: tab.systemImage)
                    .font(.system(size: 14, weight: .medium))
                    .frame(width: 18, alignment: .center)

                Text(tab.title)
                    .font(DS.Typography.uiBodyMedium)
                    .lineLimit(1)

                Spacer(minLength: 4)

                if let count = badgeCount {
                    Text("\(count)")
                        .font(DS.Typography.metaMono)
                        .monospacedDigit()
                        .opacity(isActive ? 0.9 : 0.75)
                }
            }
            .foregroundStyle(isActive ? Color.white : DS.Colors.primaryText)
            .padding(.horizontal, DS.space12)
            .padding(.vertical, 9)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(isActive ? DS.Colors.accent : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .hairlineRowHighlight(isSelected: false)
        .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
    }

    @ViewBuilder
    private var activeIdentitiesSidebarStrip: some View {
        let allIdentities = store.identities
        let running = allIdentities.filter(\.running)
        let exitState = store.systemExitRouteState

        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: DS.space8) {
                EyebrowLabel("Identities")
                Text("\(running.count)/\(max(1, allIdentities.count))")
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
                Spacer(minLength: 4)
                Button {
                    store.presentNewIdentitySheet()
                } label: {
                    Image(systemName: "plus")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(DS.Colors.primaryText)
                        .frame(width: 20, height: 20)
                        .background(
                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                .fill(DS.Colors.card)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                .strokeBorder(DS.Colors.border, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)
                .help("Create a new simultaneous local identity")
                .accessibilityLabel("New Identity")
            }
            .padding(.horizontal, DS.space12)
            .padding(.bottom, 2)

            ForEach(running) { identity in
                let isFocused = store.focusedIdentityId == identity.id
                let isSystemExit = exitState.owningIdentityId == identity.id
                let hasExit = identity.hasActiveExitNode || (isFocused && store.exitNodeId != nil)
                Button {
                    store.selectFocusedIdentity(identity.id)
                } label: {
                    HStack(spacing: DS.space8) {
                        StatusDotView(tone: .ok, size: 6)

                        Text(identity.id)
                            .font(isFocused ? DS.Typography.metaSemibold : DS.Typography.metaMedium)
                            .foregroundStyle(DS.Colors.primaryText)
                            .lineLimit(1)
                            .truncationMode(.tail)

                        Spacer(minLength: 4)

                        if isSystemExit {
                            SemanticPill(
                                text: "Exit",
                                tone: .ok,
                                horizontalPadding: 6,
                                verticalPadding: 1
                            )
                        } else if hasExit {
                            SemanticPill(
                                text: "Exit",
                                tone: .warn,
                                horizontalPadding: 6,
                                verticalPadding: 1
                            )
                        } else if isFocused {
                            Text("Focused")
                                .font(DS.Typography.metaMono)
                                .foregroundStyle(DS.Colors.accent)
                        } else if !identity.shortId.isEmpty {
                            Text(identity.shortId)
                                .font(DS.Typography.metaMono)
                                .monospacedDigit()
                                .foregroundStyle(DS.Colors.secondaryText)
                        }
                    }
                    .padding(.horizontal, DS.space12)
                    .padding(.vertical, 6)
                    .background(
                        RoundedRectangle(cornerRadius: DS.radiusSmall, style: .continuous)
                            .fill(isFocused ? DS.Colors.rowSelected : Color.clear)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .hairlineRowHighlight(isSelected: isFocused)
                .clipShape(RoundedRectangle(cornerRadius: DS.radiusSmall, style: .continuous))
                .help("Inspect peers, relays, exit node, share URI, and DNS bindings for '\(identity.id)'")
            }
        }
    }

    // MARK: - Toolbar Controls

    private var identityContextMenu: some View {
        let exitState = store.systemExitRouteState
        let dotTone: SemanticTone = {
            if case .ambiguous = exitState {
                return .warn
            }
            if store.focusedIdentitySummary?.running == true || store.vpnEnabled {
                return .ok
            }
            return .neutral
        }()

        return Menu {
            Section("Inspecting Identity (Peers, Relays, Exit & DNS)") {
                if store.identities.isEmpty {
                    Button {
                        store.selectFocusedIdentity("default")
                    } label: {
                        HStack {
                            Text("default")
                            Image(systemName: "checkmark")
                        }
                    }
                } else {
                    ForEach(store.identities) { identity in
                        let isFocused = store.focusedIdentityId == identity.id
                        let exitSuffix: String = {
                            if exitState.owningIdentityId == identity.id, let peer = identity.exitDisplayName {
                                return " · System Exit: \(peer)"
                            }
                            if identity.hasActiveExitNode, let peer = identity.exitDisplayName {
                                return " · Exit: \(peer)"
                            }
                            return ""
                        }()
                        let statusSuffix = identity.running ? "" : " (Stopped)"
                        Button {
                            store.selectFocusedIdentity(identity.id)
                        } label: {
                            HStack {
                                Text("\(identity.id)\(statusSuffix)\(exitSuffix)")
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
                store.presentNewIdentitySheet()
            }

            Button("Manage Identities & Exit Ownership…") {
                store.selectedTab = .identities
            }
        } label: {
            HStack(spacing: 6) {
                StatusDotView(tone: dotTone, size: 6)
                Text("Identity: \(store.focusedIdentityId)")
                    .font(DS.Typography.metaMonoSemibold)
                Image(systemName: "chevron.down")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(DS.Colors.secondaryText)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(
                RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                    .fill(store.focusedIdentityId == "default" ? DS.Colors.card : DS.Colors.accent.opacity(0.14))
            )
            .overlay(
                RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                    .strokeBorder(
                        store.focusedIdentityId == "default" ? DS.Colors.border : DS.Colors.accent.opacity(0.45),
                        lineWidth: 1
                    )
            )
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .help("Switch which simultaneous identity is shown in Peers, Relays, Pair & Share, and DNS — or create a new identity")
    }

    @ViewBuilder
    private var connectDisconnectButton: some View {
        if store.vpnEnabled {
            Button {
                store.toggleVpn()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "stop.circle")
                        .font(.system(size: 13, weight: .semibold))
                    Text("Disconnect")
                }
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))
            .help("Disconnect ncmesh")
        } else {
            Button {
                store.toggleVpn()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "play.circle.fill")
                        .font(.system(size: 13, weight: .semibold))
                    Text("Connect")
                }
            }
            .buttonStyle(PrimaryActionButtonStyle(compact: true))
            .help("Connect ncmesh")
        }
    }

    private var modeAndScenarioMenu: some View {
        Menu {
            Section("Engine") {
                ForEach([EngineMode.liveLocal, EngineMode.systemExtension]) { mode in
                    Button {
                        store.setEngineMode(mode)
                    } label: {
                        HStack {
                            Text(mode.title)
                            if store.engineMode == mode {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
            }

            Divider()

            Section("Demo Scenarios (Mock)") {
                ForEach(DemoScenario.allCases) { scenario in
                    Button {
                        store.applyScenario(scenario)
                    } label: {
                        HStack {
                            Text(scenario.title)
                            if store.engineMode == .preview && store.scenario == scenario {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
            }

            Divider()

            Button("Extension Setup…") {
                store.presentOnboarding(true)
            }
        } label: {
            HStack(spacing: 6) {
                StatusDotView(
                    tone: store.engineMode == .preview ? .warn : (store.vpnEnabled ? .ok : .neutral),
                    size: 6
                )
                Text(modeMenuTitle)
                    .font(DS.Typography.metaMedium)
                Image(systemName: "chevron.down")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(DS.Colors.secondaryText)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(
                RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                    .fill(DS.Colors.card)
            )
            .overlay(
                RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                    .strokeBorder(DS.Colors.border, lineWidth: 1)
            )
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
    }

    private var modeMenuTitle: String {
        if store.engineMode == .preview {
            return "\(store.engineMode.shortLabel) · \(store.scenario.title)"
        }
        return store.engineMode.shortLabel
    }

    // MARK: - Detail Workspace

    private var detailWorkspace: some View {
        VStack(spacing: 0) {
            if let errorMessage = store.lastEngineError, !errorMessage.isEmpty {
                engineNoticeBanner(message: errorMessage)
                HairlineDivider()
            } else if store.engineMode == .preview {
                scenarioBanner
                HairlineDivider()
            }

            if store.engineMode == .liveLocal && store.backgroundExtensionStatus == .connected {
                backgroundExtensionBanner
                HairlineDivider()
            } else if store.engineMode == .systemExtension, let notice = store.staleExtensionNotice {
                staleExtensionBanner(notice)
                HairlineDivider()
            }

            kpiStrip
            HairlineDivider()

            ScrollView {
                Group {
                    switch store.selectedTab {
                    case .peers:
                        PeersView(store: store)
                    case .relays:
                        RelaysView(store: store)
                    case .pair:
                        PairShareView(store: store)
                    case .identities:
                        IdentitiesView(store: store)
                    case .events:
                        LiveEventsView(store: store)
                    case .settings:
                        TunnelSecurityView(store: store)
                    }
                }
                .padding(DS.space28)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(DS.Colors.card)
        }
        .background(DS.Colors.card)
    }

    private var scenarioBanner: some View {
        HStack(spacing: DS.space12) {
            EyebrowLabel("Demo Scenarios (Mock)")
            Text(store.scenario.caption)
                .font(DS.Typography.meta)
                .foregroundStyle(DS.Colors.secondaryText)
                .lineLimit(1)
                .truncationMode(.tail)
            Spacer()
            if store.scenario != .healthy {
                Button("Reset Normal") {
                    store.applyScenario(.healthy)
                }
                .buttonStyle(SecondaryActionButtonStyle(compact: true))
            }
            Button("Return to Local Mesh") {
                store.setEngineMode(.liveLocal)
            }
            .buttonStyle(PrimaryActionButtonStyle(compact: true))
        }
        .padding(.horizontal, DS.space24)
        .padding(.vertical, 10)
        .background(DS.Colors.sidebar.opacity(0.65))
    }

    private var backgroundExtensionBanner: some View {
        HStack(spacing: DS.space12) {
            StatusDotView(tone: .ok, size: 8)
            Text("System Extension (utun) is connected in the background while Dashboard is viewing Local Mesh.")
                .font(DS.Typography.meta)
                .foregroundStyle(DS.Colors.primaryText)
                .lineLimit(2)
            Spacer()
            Button("Switch to System Extension") {
                store.setEngineMode(.systemExtension)
            }
            .buttonStyle(PrimaryActionButtonStyle(compact: true))
        }
        .padding(.horizontal, DS.space24)
        .padding(.vertical, 10)
        .background(SemanticTone.ok.pillFill)
    }

    private func staleExtensionBanner(_ notice: StaleExtensionNotice) -> some View {
        HStack(spacing: DS.space12) {
            StatusDotView(tone: .warn, size: 8)
            Text(notice.summary)
                .font(DS.Typography.meta)
                .foregroundStyle(DS.Colors.primaryText)
                .lineLimit(2)
            Spacer()
            Button(store.onboarding.isApprovalRequestInFlight ? "Upgrading…" : "Upgrade Extension") {
                store.upgradeStaleSystemExtension()
            }
            .buttonStyle(PrimaryActionButtonStyle(compact: true))
            .disabled(store.onboarding.isApprovalRequestInFlight)
        }
        .padding(.horizontal, DS.space24)
        .padding(.vertical, 10)
        .background(SemanticTone.warn.pillFill)
    }

    private func engineNoticeBanner(message: String) -> some View {
        HStack(spacing: DS.space12) {
            StatusDotView(tone: .warn, size: 8)
            Text(message)
                .font(DS.Typography.meta)
                .foregroundStyle(DS.Colors.primaryText)
                .lineLimit(2)
            Spacer()
            Button("Dismiss") {
                store.lastEngineError = nil
            }
            .buttonStyle(SecondaryActionButtonStyle(compact: true))
        }
        .padding(.horizontal, DS.space24)
        .padding(.vertical, 10)
        .background(SemanticTone.warn.pillFill)
    }

    // MARK: - Top 4-Column Architectural KPI Strip

    private var kpiStrip: some View {
        HStack(spacing: 0) {
            kpiCell(
                eyebrow: "Throughput",
                primary: store.vpnEnabled ? String(format: "%.1f", store.downMbps) : "0.0",
                unit: "Mbps",
                unitMonospaced: true,
                primaryMonospaced: false,
                subline: String(format: "↑ %.1f Mbps", store.vpnEnabled ? store.upMbps : 0.0),
                sublineMonospaced: true
            )

            HairlineDivider(axis: .vertical, subtle: true)

            kpiCell(
                eyebrow: "Paths",
                primary: "\(store.onlinePeers.count)",
                unit: "online",
                unitMonospaced: false,
                primaryMonospaced: false,
                subline: "\(store.directPeerCount) direct · \(store.relayedPeerCount) relayed",
                sublineMonospaced: false
            )

            HairlineDivider(axis: .vertical, subtle: true)

            kpiCell(
                eyebrow: "L3 Filter",
                primary: "\(store.spoofDrops)",
                unit: "drops",
                unitMonospaced: false,
                primaryMonospaced: false,
                subline: "src_ip verified",
                sublineMonospaced: true
            )

            HairlineDivider(axis: .vertical, subtle: true)

            if store.rekeySecondsRemaining != nil {
                kpiCell(
                    eyebrow: "PQ Rekey",
                    primary: store.formattedRekeyCountdown,
                    unit: nil,
                    unitMonospaced: true,
                    primaryMonospaced: true,
                    subline: store.posture.pqSuiteSummary,
                    sublineMonospaced: true
                )
            } else {
                kpiCell(
                    eyebrow: "PQ Rekey",
                    primary: "\(store.totalRekeys)",
                    unit: "rekeys",
                    unitMonospaced: false,
                    primaryMonospaced: false,
                    subline: "\(store.posture.pqSuiteSummary) · active floors",
                    sublineMonospaced: true
                )
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .background(DS.Colors.background.opacity(0.45))
    }

    private func kpiCell(
        eyebrow: String,
        primary: String,
        unit: String?,
        unitMonospaced: Bool,
        primaryMonospaced: Bool,
        subline: String,
        sublineMonospaced: Bool
    ) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            EyebrowLabel(eyebrow)

            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(primary)
                    .font(primaryMonospaced ? DS.Typography.heroMetricMono : DS.Typography.heroMetric)
                    .tracking(-0.84)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.primaryText)

                if let unit {
                    Text(unit)
                        .font(unitMonospaced ? DS.Typography.uiMono : DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)
                }
            }
            .padding(.top, DS.space8)

            Text(subline)
                .font(sublineMonospaced ? DS.Typography.metaMono : DS.Typography.meta)
                .monospacedDigit()
                .foregroundStyle(DS.Colors.secondaryText)
                .padding(.top, 4)
                .lineLimit(1)
        }
        .padding(.horizontal, DS.space24)
        .padding(.vertical, DS.space20)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
