import AppKit
import CoreImage
import CoreImage.CIFilterBuiltins
import NcmeshCore
import SwiftUI

struct PairShareView: View {
    @Bindable var store: VpnStore
    @State private var parsedImport = ParsedPairingUri(
        isValid: false,
        errorMessage: nil,
        peerName: "",
        peerId: "",
        isPermanentPrivate: false,
        embeddedRelay: "",
        hasQuerySecrets: false,
        redactedUri: ""
    )

    var body: some View {
        VStack(alignment: .leading, spacing: DS.space28) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: DS.space12) {
                    Text("Pair & Share")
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

                (
                    Text("Permanent private pairing (")
                        .font(DS.Typography.uiBody)
                    + Text(store.settings.bundle.versionString)
                        .font(DS.Typography.uiMono)
                    + Text(") without invite slots. Query secrets are redacted from diagnostics.")
                        .font(DS.Typography.uiBody)
                )
                .foregroundStyle(DS.Colors.secondaryText)
            }

            HStack(alignment: .top, spacing: DS.space32) {
                shareColumn
                    .frame(maxWidth: .infinity, alignment: .leading)

                importColumn
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .onAppear {
            refreshParsedImport()
        }
        .onChange(of: store.importUriText) { _, _ in
            refreshParsedImport()
        }
        .onChange(of: store.engineMode) { _, _ in
            refreshParsedImport()
        }
    }

    private func refreshParsedImport() {
        let trimmed = store.importUriText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            parsedImport = ParsedPairingUri(
                isValid: false,
                errorMessage: nil,
                peerName: "",
                peerId: "",
                isPermanentPrivate: false,
                embeddedRelay: "",
                hasQuerySecrets: false,
                redactedUri: ""
            )
            return
        }
        parsedImport = store.parsedImportUri
    }

    // MARK: - Share This Mac

    private var shareColumn: some View {
        VStack(alignment: .leading, spacing: DS.space20) {
            VStack(spacing: DS.space12) {
                HStack {
                    EyebrowLabel("Share This Mac")
                    Spacer()
                    SemanticPill(
                        text: store.posture.signingSuiteSummary,
                        tone: .ok,
                        isMonospaced: true,
                        horizontalPadding: 10,
                        verticalPadding: 2
                    )
                }
                HairlineDivider(subtle: true)
            }

            HStack(alignment: .center, spacing: DS.space20) {
                QRCodeView(payload: store.generatedShareUri)
                    .frame(width: 118, height: 118)

                VStack(alignment: .leading, spacing: DS.space12) {
                    Toggle("Permanent private address", isOn: $store.shareOptions.permanentPrivate)
                        .toggleStyle(.checkbox)
                        .font(DS.Typography.uiBody)

                    Toggle("Embed operator relays", isOn: $store.shareOptions.embedOperatorRelays)
                        .toggleStyle(.checkbox)
                        .font(DS.Typography.uiBody)

                    Toggle("Include direct LAN hint", isOn: $store.shareOptions.includeDirectLanHint)
                        .toggleStyle(.checkbox)
                        .font(DS.Typography.uiBody)
                        .disabled(store.relayOnly)
                }
            }

            ScrollView {
                Text(store.generatedShareUri.isEmpty ? "Starting live mesh engine…" : store.generatedShareUri)
                    .font(DS.Typography.metaMono)
                    .foregroundStyle(store.generatedShareUri.isEmpty ? DS.Colors.secondaryText : DS.Colors.primaryText)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(DS.space12)
            }
            .frame(height: 92)
            .background(
                RoundedRectangle(cornerRadius: DS.radiusInput, style: .continuous)
                    .fill(DS.Colors.inputBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: DS.radiusInput, style: .continuous)
                    .strokeBorder(DS.Colors.border, lineWidth: 1)
            )

            CopyButton(
                label: "Copy Pairing URI",
                textToCopy: store.generatedShareUri,
                prominent: true,
                fullWidth: true,
                concealed: true
            )
            .disabled(store.generatedShareUri.isEmpty)
        }
    }

    // MARK: - Add Peer by URI

    private var importColumn: some View {
        let trimmedInput = store.importUriText.trimmingCharacters(in: .whitespacesAndNewlines)
        let parsed = parsedImport
        let ipv6Shifted = !(store.posture.overlayIpv6ShiftReason ?? "").isEmpty
            || store.posture.overlayIpv6PrefixCidr != "fd00::/16"
        let cgnatLower = store.posture.cgnatSubnet.lowercased()
        let ipv4Unavailable = cgnatLower == "unavailable"
        let ipv4Disabled = cgnatLower == "disabled" || !store.ipv4CgnatEnabled
        let ipv4Shifted = !(store.posture.cgnatIpv4ShiftReason ?? "").isEmpty
            || (!ipv4Unavailable && !ipv4Disabled && store.posture.cgnatSubnet != "100.64.0.0/10")

        return VStack(alignment: .leading, spacing: DS.space20) {
            VStack(spacing: DS.space12) {
                HStack {
                    EyebrowLabel("Add Peer by URI")
                    Spacer()
                    Text(store.engineMode == .preview ? "Preview parser" : "Rust URI parser")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                }
                HairlineDivider(subtle: true)
            }

            ZStack(alignment: .topLeading) {
                TextEditor(text: $store.importUriText)
                    .font(DS.Typography.metaMono)
                    .scrollContentBackground(.hidden)
                    .padding(DS.space12)

                if store.importUriText.isEmpty {
                    Text("Paste peer ncmesh:// URI…")
                        .font(DS.Typography.metaMono)
                        .foregroundStyle(DS.Colors.tertiaryText)
                        .padding(.horizontal, DS.space16)
                        .padding(.vertical, 14)
                        .allowsHitTesting(false)
                }
            }
            .frame(height: 92)
            .background(
                RoundedRectangle(cornerRadius: DS.radiusInput, style: .continuous)
                    .fill(DS.Colors.inputBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: DS.radiusInput, style: .continuous)
                    .strokeBorder(DS.Colors.border, lineWidth: 1)
            )

            VStack(alignment: .leading, spacing: 0) {
                HairlineDivider(subtle: true)

                if trimmedInput.isEmpty {
                    Text("Paste a peer's ncmesh:// URI to inspect its derived overlay IPv6, CGNAT IPv4, short ID, and relay hints.")
                        .font(DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .padding(.vertical, DS.space12)
                } else if !parsed.isValid {
                    Text(parsed.errorMessage ?? "Must start with ncmesh://")
                        .font(DS.Typography.uiBodyMedium)
                        .foregroundStyle(DS.Colors.error)
                        .padding(.vertical, DS.space12)
                } else {
                    VStack(spacing: 10) {
                        previewRow(
                            label: "Peer Name",
                            value: parsed.peerName,
                            isMonospaced: true,
                            valueColor: DS.Colors.primaryText
                        )
                        if let shortId = parsed.shortId, !shortId.isEmpty {
                            previewRow(
                                label: "Short ID",
                                value: shortId,
                                isMonospaced: true,
                                valueColor: DS.Colors.primaryText
                            )
                        }
                        if let ipv6 = parsed.overlayIpv6, !ipv6.isEmpty {
                            previewRow(
                                label: "Overlay IPv6",
                                value: ipv6,
                                subtitle: ipv6Shifted
                                    ? "Canonical ULA (auto-mapped to \(store.posture.overlayIpv6PrefixCidr) on import)"
                                    : nil,
                                isMonospaced: true,
                                valueColor: DS.Colors.primaryText
                            )
                        }
                        if ipv4Unavailable {
                            previewRow(
                                label: "CGNAT IPv4",
                                value: "IPv6-only on this host",
                                subtitle: store.posture.cgnatIpv4ShiftReason,
                                isMonospaced: false,
                                valueColor: DS.Colors.warn
                            )
                        } else if ipv4Disabled {
                            previewRow(
                                label: "CGNAT IPv4",
                                value: "IPv6-only on this host",
                                subtitle: "IPv4 overlay disabled in Tunnel & Security",
                                isMonospaced: false,
                                valueColor: DS.Colors.secondaryText
                            )
                        } else if let ipv4 = parsed.cgnatIpv4, !ipv4.isEmpty {
                            previewRow(
                                label: "CGNAT IPv4",
                                value: ipv4,
                                subtitle: ipv4Shifted
                                    ? "Canonical CGNAT (auto-mapped on import)"
                                    : nil,
                                isMonospaced: true,
                                valueColor: DS.Colors.primaryText
                            )
                        }
                        previewRow(
                            label: "Pairing",
                            value: parsed.isPermanentPrivate
                                ? "Permanent Private (\(store.settings.bundle.versionString))"
                                : "Public NodeId",
                            isMonospaced: false,
                            valueColor: DS.Colors.primaryText
                        )
                        previewRow(
                            label: "Embedded Relay",
                            value: parsed.embeddedRelay,
                            isMonospaced: true,
                            valueColor: DS.Colors.primaryText
                        )
                        previewRow(
                            label: "Logs",
                            value: parsed.hasQuerySecrets ? "?query auto-redacted" : "Clean URI",
                            isMonospaced: false,
                            valueColor: DS.Colors.ok
                        )
                    }
                    .padding(.vertical, DS.space12)
                }

                HairlineDivider(subtle: true)
            }

            Button("Pair & Connect") {
                _ = store.importPeerFromCurrentUri()
            }
            .buttonStyle(PrimaryActionButtonStyle(fullWidth: true))
            .disabled(!parsed.isValid)
        }
    }

    private func previewRow(
        label: String,
        value: String,
        subtitle: String? = nil,
        isMonospaced: Bool,
        valueColor: Color
    ) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: DS.space12) {
                Text(label)
                    .font(DS.Typography.uiBody)
                    .foregroundStyle(DS.Colors.secondaryText)

                Spacer(minLength: DS.space8)

                Text(value)
                    .font(isMonospaced ? DS.Typography.uiMonoMedium : DS.Typography.uiBodyMedium)
                    .foregroundStyle(valueColor)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            if let subtitle, !subtitle.isEmpty {
                Text(subtitle)
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        }
    }
}

// MARK: - CoreImage QR Code View

struct QRCodeView: View {
    let payload: String
    @State private var cachedImage: CGImage?
    @State private var renderedPayload: String?

    var body: some View {
        Group {
            if !payload.isEmpty, let cgImage = cachedImage {
                Image(decorative: cgImage, scale: 1.0)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
            } else {
                VStack(spacing: 4) {
                    Image(systemName: "qrcode")
                        .font(.system(size: 36))
                        .foregroundStyle(DS.Colors.secondaryText)
                    if !payload.isEmpty {
                        Text("Copy URI")
                            .font(DS.Typography.meta)
                            .foregroundStyle(DS.Colors.secondaryText)
                    }
                }
                .help("Permanent private PQ URI exceeds QR byte limit — use Copy Pairing URI or uncheck Permanent private address for QR.")
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .fill(Color.white)
        )
        .overlay(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .strokeBorder(DS.Colors.border, lineWidth: 1)
        )
        .accessibilityLabel("Pairing QR Code")
        .onAppear {
            refreshImage(for: payload)
        }
        .onChange(of: payload) { _, newPayload in
            refreshImage(for: newPayload)
        }
    }

    private func refreshImage(for newPayload: String) {
        guard renderedPayload != newPayload else { return }
        renderedPayload = newPayload
        cachedImage = newPayload.isEmpty ? nil : QRCodeGenerator.makeCGImage(from: newPayload)
    }
}

@MainActor
private enum QRCodeGenerator {
    private static let context = CIContext(options: [.useSoftwareRenderer: false])

    static func makeCGImage(from string: String) -> CGImage? {
        guard let data = string.data(using: .utf8) else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"

        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        return context.createCGImage(scaled, from: scaled.extent)
    }
}
