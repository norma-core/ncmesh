import AppKit
import NcmeshCore
import SwiftUI
import UniformTypeIdentifiers

struct IdentitiesView: View {
    @Bindable var store: VpnStore

    @State private var identityToDelete: LocalIdentitySummary? = nil

    // Import into Identity backup sheet state
    @State private var isImportSheetPresented = false
    @State private var pendingImportArmored: String = ""
    @State private var pendingImportFilename: String = ""
    @State private var importTargetMode: ImportTargetMode = .existing
    @State private var importExistingTargetId: String = "default"
    @State private var importNewTargetName: String = ""
    @State private var importPassphrase: String = ""
    @State private var importSheetError: String? = nil

    // Inline *.mesh DNS binding bar state
    @State private var dnsLabelInput: String = ""
    @State private var selectedDnsPeerId: String = ""

    private enum ImportTargetMode: String, CaseIterable, Identifiable {
        case existing
        case newSlot

        var id: String { rawValue }

        var title: String {
            switch self {
            case .existing: return "Existing Identity"
            case .newSlot: return "New Identity Slot"
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.space32) {
            simultaneousIdentitiesSection
            HairlineDivider()
            dnsBindingsSection
        }
        .onAppear {
            syncSelectedDnsPeer()
        }
        .onChange(of: store.peers) { _, _ in
            syncSelectedDnsPeer()
        }
        .onChange(of: store.focusedIdentityId) { _, _ in
            syncSelectedDnsPeer()
        }
        .sheet(isPresented: $isImportSheetPresented) {
            importIntoIdentitySheet
        }
        .confirmationDialog(
            "Delete Identity '\(identityToDelete?.id ?? "")'?",
            isPresented: deleteConfirmationPresented,
            titleVisibility: .visible,
            presenting: identityToDelete
        ) { identity in
            Button("Delete Identity", role: .destructive) {
                let targetId = identity.id
                identityToDelete = nil
                store.deleteLocalIdentity(targetId)
            }
            Button("Cancel", role: .cancel) {
                identityToDelete = nil
            }
        } message: { identity in
            Text(
                "Deleting '\(identity.id)' (\(identity.shortId)) stops this identity if running and removes its local slot. Other active identities and your single master key are unaffected."
            )
        }
    }

    // MARK: - 1. Simultaneous Active Identities Section

    private var simultaneousIdentitiesSection: some View {
        let totalCount = store.identities.count
        let activeCount = store.runningIdentitiesCount
        let summaryText = "\(activeCount) of \(totalCount) \(totalCount == 1 ? "identity" : "identities") active simultaneously · single utun · single master key"

        return VStack(alignment: .leading, spacing: DS.space16) {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline, spacing: DS.space16) {
                    identitiesHeaderCopy(summary: summaryText)
                    Spacer(minLength: DS.space12)
                    identitiesHeaderActions
                }

                VStack(alignment: .leading, spacing: DS.space12) {
                    identitiesHeaderCopy(summary: summaryText)
                    identitiesHeaderActions
                }
            }

            systemExitOwnershipBanner

            if store.identities.isEmpty {
                emptyIdentitiesCard
            } else {
                VStack(spacing: 0) {
                    identitiesTableHeader
                    HairlineDivider()

                    ForEach(Array(store.identities.enumerated()), id: \.element.id) { index, identity in
                        if index > 0 {
                            HairlineDivider(subtle: true)
                        }
                        identityTableRow(identity)
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                        .strokeBorder(DS.Colors.border, lineWidth: 1)
                )
            }

            if let status = store.lastIdentityBackupStatus, !status.isEmpty {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .ok, size: 7)
                    Text(status)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.ok)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let err = store.lastIdentityBackupError, !err.isEmpty {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .error, size: 7)
                    Text(err)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.error)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private func identitiesHeaderCopy(summary: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Identities")
                .font(DS.Typography.sectionTitle)
                .tracking(-0.45)
                .foregroundStyle(DS.Colors.primaryText)

            Text(summary)
                .font(DS.Typography.uiBody)
                .foregroundStyle(DS.Colors.secondaryText)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var identitiesHeaderActions: some View {
        HStack(spacing: DS.space8) {
            Button("Import into Identity…") {
                beginImportFilePicker()
            }
            .buttonStyle(SecondaryActionButtonStyle())
            .disabled(
                store.engineMode == .preview
                    || store.isIdentityBackupInFlight
                    || (store.engineMode == .systemExtension && store.extensionConnectionStatus != .connected)
            )
            .help("Import an encrypted .ncmesh-id backup into an existing or new local identity slot")

            Button("+ New Identity") {
                store.presentNewIdentitySheet()
            }
            .buttonStyle(PrimaryActionButtonStyle())
            .help("Derive a new local identity from your single master key")
        }
        .fixedSize(horizontal: true, vertical: false)
    }

    private var systemExitOwnershipBanner: some View {
        let state = store.systemExitRouteState
        let tone: SemanticTone
        let headline: String
        let detail: String

        switch state {
        case .none:
            tone = .neutral
            headline = "System Exit Route (0.0.0.0/0, ::/0): Off"
            detail = "Mesh overlay only — internet traffic uses your Mac's normal gateway. Authorize a peer in Peers & Paths to route default internet traffic through any active identity."
        case .active(let identityId, _, let peerName):
            tone = .ok
            headline = "System Exit Route: '\(identityId)' → \(peerName)"
            detail = "All unbound macOS internet traffic (0.0.0.0/0 & ::/0) is routed through identity '\(identityId)' via \(peerName)."
        case .defaultPrecedence(_, let defaultPeerName, let others):
            tone = .warn
            headline = "System Exit Precedence: 'default' → \(defaultPeerName) wins unbound traffic"
            detail = "Sibling \(others.count == 1 ? "identity" : "identities") (\(others.joined(separator: ", "))) also configured an exit node; those exits only carry sockets explicitly bound to their overlay IP."
        case .ambiguous(let ids):
            tone = .error
            headline = "System Exit Conflict: \(ids.joined(separator: " & ")) both have an exit node"
            detail = "Multiple non-default identities claim the Mac's default route, so unbound internet packets are dropped until only one active identity owns the system exit."
        }

        return HStack(alignment: .center, spacing: DS.space12) {
            StatusDotView(tone: tone, isPulsing: tone == .ok, size: 8)

            VStack(alignment: .leading, spacing: 3) {
                Text(headline)
                    .font(DS.Typography.uiBodySemibold)
                    .foregroundStyle(DS.Colors.primaryText)
                Text(detail)
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: DS.space8)

            switch state {
            case .none:
                Button("Configure in Peers") {
                    store.selectedTab = .peers
                }
                .buttonStyle(SecondaryActionButtonStyle(compact: true))
            case .active(let identityId, _, _):
                if identityId != store.focusedIdentityId {
                    Button("Inspect '\(identityId)'") {
                        store.selectFocusedIdentity(identityId)
                    }
                    .buttonStyle(SecondaryActionButtonStyle(compact: true))
                }
                Button("Turn Off Exit") {
                    store.clearAllSystemExits()
                }
                .buttonStyle(SecondaryActionButtonStyle(compact: true))
            case .defaultPrecedence, .ambiguous:
                if store.exitNodeId != nil {
                    Button("Use Only '\(store.focusedIdentityId)'") {
                        store.keepExclusiveExitOnIdentity(store.focusedIdentityId)
                    }
                    .buttonStyle(PrimaryActionButtonStyle(compact: true))
                }
                Button("Clear All Exits") {
                    store.clearAllSystemExits()
                }
                .buttonStyle(SecondaryActionButtonStyle(compact: true))
            }
        }
        .padding(.horizontal, DS.space16)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                .fill(tone == .neutral ? DS.Colors.background.opacity(0.45) : tone.pillFill)
        )
        .overlay(
            RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                .strokeBorder(tone == .neutral ? DS.Colors.border : tone.color.opacity(0.35), lineWidth: 1)
        )
    }

    private var emptyIdentitiesCard: some View {
        VStack(alignment: .leading, spacing: DS.space12) {
            HStack(spacing: DS.space8) {
                StatusDotView(tone: store.connectionStatusTone, size: 8)
                Text("Waiting for local identity registry")
                    .font(DS.Typography.bodyRowMedium)
                    .foregroundStyle(DS.Colors.primaryText)
            }
            Text("Start the local engine or System Extension to manage multiple simultaneous identities on a single utun interface.")
                .font(DS.Typography.uiBody)
                .foregroundStyle(DS.Colors.secondaryText)
        }
        .padding(DS.space20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .fill(DS.Colors.background.opacity(0.45))
        )
        .overlay(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .strokeBorder(DS.Colors.border, lineWidth: 1)
        )
    }

    private var identitiesTableHeader: some View {
        HStack(spacing: DS.space12) {
            EyebrowLabel("Identity & Overlay IPs")
                .frame(maxWidth: .infinity, alignment: .leading)
            EyebrowLabel("Peers / DNS")
                .frame(width: 96, alignment: .trailing)
            EyebrowLabel("Throughput")
                .frame(width: 108, alignment: .trailing)
            EyebrowLabel("Active")
                .frame(width: 52, alignment: .center)
            EyebrowLabel("Actions")
                .frame(width: 128, alignment: .trailing)
        }
        .padding(.horizontal, DS.space16)
        .padding(.vertical, DS.space12)
        .background(DS.Colors.sidebar.opacity(0.6))
    }

    private func identityTableRow(_ identity: LocalIdentitySummary) -> some View {
        let isFocused = store.focusedIdentityId == identity.id
        let activeBinding = Binding<Bool>(
            get: { identity.running },
            set: { shouldRun in
                if shouldRun {
                    store.startLocalIdentity(identity.id)
                } else {
                    store.stopLocalIdentity(identity.id)
                }
            }
        )

        return HStack(spacing: DS.space12) {
            // Clickable info body focuses this identity without stopping sibling identities
            Button {
                store.selectFocusedIdentity(identity.id)
            } label: {
                HStack(spacing: DS.space12) {
                    // Identity & Addressing
                    HStack(alignment: .top, spacing: DS.space12) {
                        StatusDotView(
                            tone: identity.running ? .ok : .neutral,
                            isPulsing: identity.running,
                            size: 8
                        )
                        .padding(.top, 6)

                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: DS.space8) {
                                Text(identity.id)
                                    .font(DS.Typography.bodyRowMedium)
                                    .foregroundStyle(DS.Colors.primaryText)
                                    .lineLimit(1)

                                SemanticPill(
                                    text: identity.kindBadgeLabel,
                                    tone: kindTone(for: identity),
                                    horizontalPadding: 8,
                                    verticalPadding: 2
                                )

                                if identity.ephemeral {
                                    SemanticPill(
                                        text: "Ephemeral",
                                        tone: .warn,
                                        horizontalPadding: 8,
                                        verticalPadding: 2
                                    )
                                }

                                if isFocused {
                                    SemanticPill(
                                        text: "Focused",
                                        tone: .primary,
                                        showDot: true,
                                        horizontalPadding: 8,
                                        verticalPadding: 2
                                    )
                                }

                                let exitState = store.systemExitRouteState
                                let rowExitName: String? = {
                                    if isFocused, let exitId = store.exitNodeId, !exitId.isEmpty {
                                        let peerName = store.peers.first(where: { $0.id == exitId || $0.nodeIdHex == exitId })?.name
                                        return peerName ?? identity.exitDisplayName ?? String(exitId.prefix(8))
                                    }
                                    return identity.hasActiveExitNode ? identity.exitDisplayName : nil
                                }()
                                if let exitName = rowExitName, identity.running {
                                    let isSystemOwner = exitState.owningIdentityId == identity.id
                                    SemanticPill(
                                        text: isSystemOwner ? "System Exit: \(exitName)" : "Exit: \(exitName)",
                                        tone: isSystemOwner ? .ok : .warn,
                                        showDot: true,
                                        horizontalPadding: 8,
                                        verticalPadding: 2
                                    )
                                }

                                let rowRelayOnly = isFocused ? store.relayOnly : identity.relayOnly
                                if rowRelayOnly && identity.running {
                                    SemanticPill(
                                        text: "Relay-Only",
                                        tone: .warn,
                                        horizontalPadding: 8,
                                        verticalPadding: 2
                                    )
                                }
                            }

                            HStack(spacing: 6) {
                                Text(identity.shortId.isEmpty ? "—" : identity.shortId)
                                    .font(DS.Typography.metaMonoSemibold)
                                    .monospacedDigit()
                                    .foregroundStyle(DS.Colors.secondaryText)

                                if !identity.overlayIpv6.isEmpty {
                                    Text("·")
                                        .font(DS.Typography.meta)
                                        .foregroundStyle(DS.Colors.tertiaryText)
                                    Text(identity.overlayIpv6)
                                        .font(DS.Typography.metaMono)
                                        .monospacedDigit()
                                        .foregroundStyle(DS.Colors.secondaryText)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }

                                if !identity.cgnatIpv4.isEmpty {
                                    Text("·")
                                        .font(DS.Typography.meta)
                                        .foregroundStyle(DS.Colors.tertiaryText)
                                    Text(identity.cgnatIpv4)
                                        .font(DS.Typography.metaMono)
                                        .monospacedDigit()
                                        .foregroundStyle(DS.Colors.secondaryText)
                                        .lineLimit(1)
                                }
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    // Peers & DNS
                    VStack(alignment: .trailing, spacing: 3) {
                        Text("\(identity.peersOnline) / \(identity.peersTotal)")
                            .font(DS.Typography.uiMonoMedium)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.primaryText)
                            .lineLimit(1)

                        Text("\(identity.dnsBindingsCount) DNS")
                            .font(DS.Typography.metaMono)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.secondaryText)
                            .lineLimit(1)
                    }
                    .frame(width: 96, alignment: .trailing)

                    // Throughput
                    VStack(alignment: .trailing, spacing: 3) {
                        Text(
                            identity.running
                                ? String(format: "↓%.1f / ↑%.1fM", identity.rxMbps, identity.txMbps)
                                : "—"
                        )
                        .font(DS.Typography.uiMono)
                        .monospacedDigit()
                        .foregroundStyle(identity.running ? DS.Colors.primaryText : DS.Colors.secondaryText)
                        .lineLimit(1)

                        Text(identity.running ? "Active" : "Stopped")
                            .font(DS.Typography.meta)
                            .foregroundStyle(identity.running ? DS.Colors.ok : DS.Colors.secondaryText)
                            .lineLimit(1)
                    }
                    .frame(width: 108, alignment: .trailing)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            // Independent Active switch (simultaneous multi-identity toggle)
            HStack {
                Spacer(minLength: 0)
                Toggle("Active \(identity.id)", isOn: activeBinding)
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .labelsHidden()
                    .accessibilityLabel("Toggle \(identity.id) active")
                    .help(
                        identity.running
                            ? "Stop '\(identity.id)' without affecting sibling identities"
                            : "Start '\(identity.id)' simultaneously alongside active identities"
                    )
                Spacer(minLength: 0)
            }
            .frame(width: 52)

            // Actions (Inspect + Delete)
            HStack(spacing: 6) {
                Spacer(minLength: 0)

                Button(isFocused ? "Focused" : "Inspect") {
                    store.selectFocusedIdentity(identity.id)
                }
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .buttonStyle(SecondaryActionButtonStyle(compact: true))
                .disabled(isFocused)
                .help("Focus Peers, Relays, Pair & Share, DNS, and Live Events on '\(identity.id)'")

                Button {
                    identityToDelete = identity
                } label: {
                    Image(systemName: "trash")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(identity.isDefault ? DS.Colors.tertiaryText : DS.Colors.error)
                        .frame(width: 26, height: 26)
                        .background(
                            RoundedRectangle(cornerRadius: DS.radiusSmall, style: .continuous)
                                .fill(DS.Colors.card)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: DS.radiusSmall, style: .continuous)
                                .strokeBorder(DS.Colors.border, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)
                .disabled(identity.isDefault)
                .opacity(identity.isDefault ? 0.45 : 1.0)
                .accessibilityLabel("Delete \(identity.id)")
                .help(
                    identity.isDefault
                        ? "The default master identity cannot be deleted"
                        : "Delete identity '\(identity.id)'"
                )
            }
            .frame(width: 128, alignment: .trailing)
        }
        .padding(.horizontal, DS.space16)
        .padding(.vertical, 13)
        .hairlineRowHighlight(isSelected: isFocused)
    }

    private func kindTone(for identity: LocalIdentitySummary) -> SemanticTone {
        switch identity.kind.lowercased() {
        case "default":
            return .ok
        case "imported":
            return .warn
        default:
            return .primary
        }
    }

    private var deleteConfirmationPresented: Binding<Bool> {
        Binding(
            get: { identityToDelete != nil },
            set: { presented in
                if !presented {
                    identityToDelete = nil
                }
            }
        )
    }

    // MARK: - 2. *.mesh DNS Bindings Section (Focused Identity)

    private var dnsBindingsSection: some View {
        VStack(alignment: .leading, spacing: DS.space16) {
            HStack(alignment: .firstTextBaseline, spacing: DS.space16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("*.mesh DNS Bindings")
                        .font(DS.Typography.sectionTitle)
                        .tracking(-0.45)
                        .foregroundStyle(DS.Colors.primaryText)

                    Text("Custom split-DNS aliases for focused identity '\(store.focusedIdentityId)'. Peers also resolve as <peer>.\(store.focusedIdentityId).mesh.")
                        .font(DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: DS.space12)

                HStack(spacing: DS.space8) {
                    SemanticPill(
                        text: "Focused: \(store.focusedIdentityId)",
                        tone: .primary,
                        isMonospaced: true,
                        horizontalPadding: 9,
                        verticalPadding: 3
                    )

                    SemanticPill(
                        text: store.splitDnsEnabled ? "Split DNS Active" : "Split DNS Off",
                        tone: store.splitDnsEnabled ? .ok : .neutral,
                        showDot: true,
                        horizontalPadding: 9,
                        verticalPadding: 3
                    )
                }
                .fixedSize(horizontal: true, vertical: false)
            }

            bindDnsBar

            if let dnsError = dnsLabelValidationError {
                Text(dnsError)
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.error)
            }

            dnsBindingsTable
        }
    }

    private var bindDnsBar: some View {
        HStack(spacing: DS.space12) {
            HStack(spacing: 6) {
                TextField("alias (e.g. api, db, nas)", text: $dnsLabelInput)
                    .textFieldStyle(.plain)
                    .font(DS.Typography.uiMono)
                    .onSubmit {
                        submitDnsBinding()
                    }

                Text(".mesh")
                    .font(DS.Typography.uiMonoMedium)
                    .foregroundStyle(DS.Colors.secondaryText)
            }
            .padding(.horizontal, DS.space16)
            .padding(.vertical, 10)
            .background(
                RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                    .fill(DS.Colors.inputBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                    .strokeBorder(
                        dnsLabelValidationError == nil ? DS.Colors.border : DS.Colors.error,
                        lineWidth: 1
                    )
            )

            Picker("Target Peer", selection: safeDnsPeerSelection) {
                if store.peers.isEmpty {
                    Text("No paired peers").tag("")
                } else {
                    ForEach(store.peers) { peer in
                        Text("\(peer.displayLabel) (\(peer.shortId))")
                            .tag(peer.id)
                    }
                }
            }
            .labelsHidden()
            .pickerStyle(.menu)
            .frame(width: 210)
            .disabled(store.peers.isEmpty)

            Button("Bind") {
                submitDnsBinding()
            }
            .buttonStyle(PrimaryActionButtonStyle())
            .disabled(!canSubmitDnsBinding)
        }
    }

    private var dnsBindingsTable: some View {
        VStack(spacing: 0) {
            HStack(spacing: DS.space12) {
                EyebrowLabel("Alias")
                    .frame(width: 168, alignment: .leading)
                EyebrowLabel("Peer")
                    .frame(maxWidth: .infinity, alignment: .leading)
                EyebrowLabel("Overlay IPv6")
                    .frame(width: 176, alignment: .leading)
                EyebrowLabel("IPv4")
                    .frame(width: 112, alignment: .leading)
                EyebrowLabel("Action")
                    .frame(width: 84, alignment: .trailing)
            }
            .padding(.horizontal, DS.space16)
            .padding(.vertical, DS.space12)
            .background(DS.Colors.sidebar.opacity(0.6))

            HairlineDivider()

            if store.dnsBindings.isEmpty {
                Text("No custom *.mesh DNS bindings configured for '\(store.focusedIdentityId)'.")
                    .font(DS.Typography.uiBody)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, DS.space24)
            } else {
                ForEach(Array(store.dnsBindings.enumerated()), id: \.element.id) { index, binding in
                    if index > 0 {
                        HairlineDivider(subtle: true)
                    }
                    dnsBindingRow(binding)
                }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .strokeBorder(DS.Colors.border, lineWidth: 1)
        )
    }

    private func dnsBindingRow(_ binding: DnsBindingItem) -> some View {
        let matchedPeer = store.peers.first { $0.nodeIdHex == binding.nodeIdHex }
        let peerDisplay = matchedPeer?.name ?? String(binding.nodeIdHex.prefix(12))

        return HStack(spacing: DS.space12) {
            Text(binding.fqdn)
                .font(DS.Typography.uiMonoSemibold)
                .foregroundStyle(DS.Colors.primaryText)
                .lineLimit(1)
                .truncationMode(.tail)
                .textSelection(.enabled)
                .frame(width: 168, alignment: .leading)

            HStack(spacing: DS.space8) {
                StatusDotView(
                    tone: matchedPeer.map { store.dotTone(for: $0) } ?? .neutral,
                    size: 7
                )
                Text(peerDisplay)
                    .font(DS.Typography.uiBodyMedium)
                    .foregroundStyle(DS.Colors.primaryText)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Text(binding.overlayIpv6.isEmpty ? "—" : binding.overlayIpv6)
                .font(DS.Typography.metaMono)
                .monospacedDigit()
                .foregroundStyle(DS.Colors.secondaryText)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
                .frame(width: 176, alignment: .leading)

            Text(binding.cgnatIpv4.isEmpty ? "—" : binding.cgnatIpv4)
                .font(DS.Typography.metaMono)
                .monospacedDigit()
                .foregroundStyle(DS.Colors.secondaryText)
                .lineLimit(1)
                .textSelection(.enabled)
                .frame(width: 112, alignment: .leading)

            HStack {
                Spacer(minLength: 0)
                Button("Remove") {
                    store.unbindDnsName(label: binding.label)
                }
                .buttonStyle(SecondaryActionButtonStyle(compact: true))
            }
            .frame(width: 84, alignment: .trailing)
        }
        .padding(.horizontal, DS.space16)
        .padding(.vertical, 12)
        .hairlineRowHighlight(isSelected: false)
    }

    // MARK: - DNS Binding Helpers

    private var normalizedDnsLabel: String {
        let trimmed = dnsLabelInput.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed.hasSuffix(".mesh") {
            return String(trimmed.dropLast(5))
        }
        return trimmed
    }

    private var dnsLabelValidationError: String? {
        let raw = dnsLabelInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return nil }
        let alias = normalizedDnsLabel
        if alias.isEmpty {
            return "Enter a hostname label before .mesh."
        }
        if alias.count > 253 {
            return "DNS alias must be at most 253 characters."
        }
        if !Self.isValidDnsAlias(alias) {
            return "Use dot-separated labels of [a-z0-9_-] starting and ending with a letter or digit (e.g. api or db.staging)."
        }
        return nil
    }

    private var safeDnsPeerSelection: Binding<String> {
        Binding(
            get: {
                if !selectedDnsPeerId.isEmpty,
                   store.peers.contains(where: { $0.id == selectedDnsPeerId }) {
                    return selectedDnsPeerId
                }
                return store.peers.first?.id ?? ""
            },
            set: { selectedDnsPeerId = $0 }
        )
    }

    private var canSubmitDnsBinding: Bool {
        let peerId = safeDnsPeerSelection.wrappedValue
        return !normalizedDnsLabel.isEmpty
            && dnsLabelValidationError == nil
            && !peerId.isEmpty
    }

    private func syncSelectedDnsPeer() {
        if store.peers.contains(where: { $0.id == selectedDnsPeerId }) {
            return
        }
        selectedDnsPeerId = store.selectedPeer?.id ?? store.peers.first?.id ?? ""
    }

    private func submitDnsBinding() {
        guard canSubmitDnsBinding else { return }
        let label = normalizedDnsLabel
        let peerId = safeDnsPeerSelection.wrappedValue
        store.bindDnsName(label: label, peerId: peerId)
        dnsLabelInput = ""
    }

    // MARK: - 3. Import into Identity Sheet

    private var persistentIdentities: [LocalIdentitySummary] {
        store.identities.filter { !$0.ephemeral }
    }

    private var resolvedImportTargetId: String {
        switch importTargetMode {
        case .existing:
            if persistentIdentities.contains(where: { $0.id == importExistingTargetId }) {
                return importExistingTargetId
            }
            return persistentIdentities.first?.id ?? "default"
        case .newSlot:
            return importNewTargetName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        }
    }

    private var importTargetValidationError: String? {
        guard importTargetMode == .newSlot else { return nil }
        let trimmed = importNewTargetName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let lowered = trimmed.lowercased()
        if lowered == "default" {
            return "Select 'Existing Identity' to restore into 'default'."
        }
        if lowered.count > 32 {
            return "Identity name must be at most 32 characters."
        }
        if !Self.isValidIdentityName(lowered) {
            return "Use [a-z0-9_-] starting and ending with a lowercase letter or digit."
        }
        if store.identities.contains(where: { $0.id == lowered && $0.ephemeral }) {
            return "Cannot import a persistent backup into an ephemeral identity slot."
        }
        return nil
    }

    private var importIntoIdentitySheet: some View {
        let minLen = store.settings.identitySecurity.minBackupPassphraseLength
        let targetId = resolvedImportTargetId
        let canSubmit = !store.isIdentityBackupInFlight
            && !targetId.isEmpty
            && importTargetValidationError == nil
            && importPassphrase.utf8.count >= minLen

        return VStack(alignment: .leading, spacing: DS.space20) {
            VStack(alignment: .leading, spacing: 6) {
                EyebrowLabel("Cross-OS Encrypted Backup")
                Text("Import into Identity")
                    .font(DS.Typography.sectionTitle)
                    .tracking(-0.45)
                    .foregroundStyle(DS.Colors.primaryText)

                Text("Restore \(pendingImportFilename.isEmpty ? "the selected .ncmesh-id backup" : pendingImportFilename) into an existing or new local identity slot.")
                    .font(DS.Typography.uiBody)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HairlineDivider(subtle: true)

            VStack(alignment: .leading, spacing: DS.space12) {
                EyebrowLabel("Target Identity Slot")

                Picker("Target Mode", selection: $importTargetMode) {
                    ForEach(ImportTargetMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .labelsHidden()
                .pickerStyle(.segmented)

                if importTargetMode == .existing {
                    Picker("Target Identity", selection: $importExistingTargetId) {
                        ForEach(persistentIdentities) { identity in
                            Text("\(identity.id) (\(identity.kindBadgeLabel) · \(identity.shortId))")
                                .tag(identity.id)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                } else {
                    TextField("e.g. work, staging, linux-box", text: $importNewTargetName)
                        .textFieldStyle(.plain)
                        .font(DS.Typography.uiMono)
                        .padding(.horizontal, DS.space12)
                        .padding(.vertical, 9)
                        .background(
                            RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                                .fill(DS.Colors.inputBackground)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                                .strokeBorder(
                                    importTargetValidationError == nil ? DS.Colors.border : DS.Colors.error,
                                    lineWidth: 1
                                )
                        )

                    if let targetError = importTargetValidationError {
                        Text(targetError)
                            .font(DS.Typography.meta)
                            .foregroundStyle(DS.Colors.error)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            VStack(alignment: .leading, spacing: DS.space8) {
                EyebrowLabel("Backup Passphrase")
                SecureField("Backup passphrase (min \(minLen) characters)", text: $importPassphrase)
                    .textFieldStyle(.roundedBorder)
            }

            HStack(alignment: .top, spacing: DS.space8) {
                StatusDotView(tone: .ok, size: 7)
                    .padding(.top, 5)
                Text(
                    targetId == "default"
                        ? "Importing into 'default' replaces the master seed and updates your single macOS Keychain entry."
                        : "Importing into '\(targetId.isEmpty ? "a child slot" : targetId)' wraps the seed under your existing single macOS Keychain master key — adds zero extra Keychain entries."
                )
                .font(DS.Typography.meta)
                .foregroundStyle(DS.Colors.secondaryText)
                .fixedSize(horizontal: false, vertical: true)
            }

            if let sheetError = importSheetError, !sheetError.isEmpty {
                Text(sheetError)
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.error)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HairlineDivider(subtle: true)

            HStack {
                Button("Cancel") {
                    dismissImportSheet()
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(store.isIdentityBackupInFlight)
                .keyboardShortcut(.cancelAction)

                Spacer()

                Button("Authenticate & Import") {
                    submitImportSheet()
                }
                .buttonStyle(PrimaryActionButtonStyle())
                .disabled(!canSubmit)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(DS.space24)
        .frame(width: 470)
        .background(DS.Colors.card)
    }

    private func beginImportFilePicker() {
        let panel = NSOpenPanel()
        panel.title = "Select Encrypted ncmesh Identity Backup"
        panel.prompt = "Choose Backup"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        var types: [UTType] = [.plainText, .data]
        if let customType = UTType(filenameExtension: store.settings.identitySecurity.backupFileExtension) {
            types.insert(customType, at: 0)
        }
        panel.allowedContentTypes = types

        guard panel.runModal() == .OK, let url = panel.url else {
            return
        }
        do {
            let contents = try String(contentsOf: url, encoding: .utf8)
            pendingImportArmored = contents
            pendingImportFilename = url.lastPathComponent
            let focusedIsPersistent = persistentIdentities.contains { $0.id == store.focusedIdentityId }
            importExistingTargetId = focusedIsPersistent
                ? store.focusedIdentityId
                : (persistentIdentities.first?.id ?? "default")
            importTargetMode = .existing
            importNewTargetName = ""
            importPassphrase = ""
            importSheetError = nil
            isImportSheetPresented = true
        } catch {
            store.lastIdentityBackupError = "Could not read backup file: \(error.localizedDescription)"
        }
    }

    private func submitImportSheet() {
        let targetId = resolvedImportTargetId
        let armored = pendingImportArmored
        let passphrase = importPassphrase
        importSheetError = nil

        Task { @MainActor in
            do {
                _ = try await store.importIdentityBackup(
                    identityId: targetId,
                    armoredBackup: armored,
                    passphrase: passphrase
                )
                dismissImportSheet()
            } catch IdentityBackupError.authenticationCancelled {
                importSheetError = "Authentication cancelled."
            } catch {
                importSheetError = error.localizedDescription
            }
        }
    }

    private func dismissImportSheet() {
        pendingImportArmored = ""
        pendingImportFilename = ""
        importNewTargetName = ""
        importPassphrase = ""
        importSheetError = nil
        isImportSheetPresented = false
    }

    // MARK: - Identifier Validation

    private static func isAsciiLowerAlphaNum(_ scalar: UnicodeScalar) -> Bool {
        (scalar.value >= 0x30 && scalar.value <= 0x39)      // 0-9
            || (scalar.value >= 0x61 && scalar.value <= 0x7A) // a-z
    }

    /// Matches Rust `validate_identity_id`: `[a-z0-9_-]`, starting and ending with `[a-z0-9]`.
    static func isValidIdentityName(_ value: String) -> Bool {
        let scalars = Array(value.unicodeScalars)
        guard let first = scalars.first, let last = scalars.last else { return false }
        guard isAsciiLowerAlphaNum(first), isAsciiLowerAlphaNum(last) else { return false }
        return scalars.allSatisfy { scalar in
            isAsciiLowerAlphaNum(scalar)
                || scalar.value == 0x2D // -
                || scalar.value == 0x5F // _
        }
    }

    /// Matches Rust `validate_dns_binding_label`: dot-separated labels (`1..=63` chars each)
    /// of `[a-z0-9_-]`, each starting and ending with `[a-z0-9]`.
    fileprivate static func isValidDnsAlias(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 253 else { return false }
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard !parts.isEmpty else { return false }
        return parts.allSatisfy { part in
            !part.isEmpty && part.count <= 63 && isValidIdentityName(String(part))
        }
    }
}

// MARK: - New Identity Sheet

struct NewIdentitySheet: View {
    let existingIds: Set<String>
    let maxNameLength: Int
    let onCreate: (String, Bool, Bool) -> Void
    let onCancel: () -> Void

    @State private var nameInput: String = ""
    @State private var isEphemeral: Bool = false
    @State private var autoStart: Bool = true
    @FocusState private var isNameFieldFocused: Bool

    private var normalizedName: String {
        nameInput.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private var validationError: String? {
        let raw = nameInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return nil }
        let name = normalizedName
        if name == "default" {
            return "'default' is reserved for the master identity."
        }
        if name.count > maxNameLength {
            return "Identity name must be at most \(maxNameLength) characters."
        }
        if !IdentitiesView.isValidIdentityName(name) {
            return "Use [a-z0-9_-] starting and ending with a lowercase letter or digit."
        }
        if existingIds.contains(name) {
            return "An identity named '\(name)' already exists."
        }
        return nil
    }

    private var canSubmit: Bool {
        !normalizedName.isEmpty && validationError == nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.space20) {
            VStack(alignment: .leading, spacing: 4) {
                EyebrowLabel("Simultaneous Multi-Identity")
                Text("New Identity")
                    .font(DS.Typography.sectionTitle)
                    .tracking(-0.45)
                    .foregroundStyle(DS.Colors.primaryText)
                Text("Create an isolated mesh identity with its own NodeId, peers, and overlay IPs on the same utun interface.")
                    .font(DS.Typography.uiBody)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HairlineDivider(subtle: true)

            VStack(alignment: .leading, spacing: DS.space8) {
                EyebrowLabel("Identity Name")

                TextField("e.g. work, staging, lab-1", text: $nameInput)
                    .textFieldStyle(.plain)
                    .font(DS.Typography.uiMono)
                    .focused($isNameFieldFocused)
                    .padding(.horizontal, DS.space12)
                    .padding(.vertical, 10)
                    .background(
                        RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                            .fill(DS.Colors.inputBackground)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                            .strokeBorder(
                                validationError == nil ? DS.Colors.border : DS.Colors.error,
                                lineWidth: 1
                            )
                    )
                    .onSubmit {
                        submit()
                    }

                if let error = validationError {
                    Text(error)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.error)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("Allowed characters: [a-z0-9_-]")
                        .font(DS.Typography.metaMono)
                        .foregroundStyle(DS.Colors.secondaryText)
                }
            }

            VStack(alignment: .leading, spacing: DS.space12) {
                HStack(alignment: .center, spacing: DS.space12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Persistence")
                            .font(DS.Typography.uiBodyMedium)
                            .foregroundStyle(DS.Colors.primaryText)
                        Text(
                            isEphemeral
                                ? "Ephemeral — discarded when stopped or restarted"
                                : "Persistent — saved under local state directory"
                        )
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                    }

                    Spacer(minLength: DS.space8)

                    Picker("Persistence", selection: $isEphemeral) {
                        Text("Persistent").tag(false)
                        Text("Ephemeral").tag(true)
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .frame(width: 172)
                }

                HairlineDivider(subtle: true)

                HStack(alignment: .center, spacing: DS.space12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Auto-Start")
                            .font(DS.Typography.uiBodyMedium)
                            .foregroundStyle(DS.Colors.primaryText)
                        Text("Start immediately alongside currently running identities")
                            .font(DS.Typography.meta)
                            .foregroundStyle(DS.Colors.secondaryText)
                    }

                    Spacer(minLength: DS.space8)

                    Toggle("Auto-Start", isOn: $autoStart)
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .labelsHidden()
                }
            }

            HStack(alignment: .top, spacing: DS.space8) {
                StatusDotView(tone: .ok, size: 7)
                    .padding(.top, 5)
                Text("Derived deterministically from your single macOS Keychain master key — adds zero extra Keychain entries.")
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(DS.space12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                    .fill(DS.Colors.background.opacity(0.45))
            )
            .overlay(
                RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                    .strokeBorder(DS.Colors.subtleBorder, lineWidth: 1)
            )

            HairlineDivider(subtle: true)

            HStack(spacing: DS.space12) {
                Spacer()

                Button("Cancel") {
                    onCancel()
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .keyboardShortcut(.cancelAction)

                Button("Create Identity") {
                    submit()
                }
                .buttonStyle(PrimaryActionButtonStyle())
                .disabled(!canSubmit)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(DS.space24)
        .frame(width: 460)
        .background(DS.Colors.card)
        .onAppear {
            isNameFieldFocused = true
        }
    }

    private func submit() {
        guard canSubmit else { return }
        onCreate(normalizedName, isEphemeral, autoStart)
    }
}
