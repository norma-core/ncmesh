import AppKit
import NcmeshCore
import SwiftUI

struct OnboardingSheet: View {
    @Bindable var store: VpnStore

    var body: some View {
        VStack(alignment: .leading, spacing: DS.space24) {
            HStack(alignment: .top, spacing: DS.space16) {
                VStack(alignment: .leading, spacing: 4) {
                    EyebrowLabel("First-Run Setup")

                    Text("Approve Network Extension")
                        .font(DS.Typography.sectionTitle)
                        .tracking(-0.45)
                        .foregroundStyle(DS.Colors.primaryText)

                    Text(store.onboarding.statusMessage)
                        .font(DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: DS.space8)

                Button {
                    store.presentOnboarding(false)
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(DS.Colors.secondaryText)
                        .frame(width: 28, height: 28)
                        .background(
                            RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                                .fill(DS.Colors.card)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                                .strokeBorder(DS.Colors.border, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Close")
            }

            VStack(spacing: 0) {
                HairlineDivider()

                stepRow(
                    number: "1",
                    state: store.onboarding.installStep,
                    title: "Install MeshTunnelExtension",
                    subtitle: "Signed Network Extension (System Extension)."
                )

                HairlineDivider(subtle: true)

                stepRow(
                    number: "2",
                    state: store.onboarding.approvalStep,
                    title: "Allow in System Settings → General → Login Items & Extensions → Network Extensions",
                    subtitle: "Grant permission to run the ncmesh packet tunnel."
                )

                HairlineDivider(subtle: true)

                stepRow(
                    number: "3",
                    state: store.onboarding.vpnProfileStep,
                    title: "Create VPN Profile (\(store.posture.interfaceName) · MTU \(store.posture.mtuBytes))",
                    subtitle: "Routes \(store.posture.overlayIpv6PrefixCidr) + *.mesh split DNS."
                )

                HairlineDivider(subtle: true)

                stepRow(
                    number: "4",
                    state: store.onboarding.connectStep,
                    title: "Connect Tunnel (\(store.posture.interfaceName) · Auto Conflict-Free Routes)",
                    subtitle: "Hands off host routes and brings up the encrypted overlay tunnel."
                )

                HairlineDivider()
            }

            HStack(spacing: DS.space12) {
                if store.engineMode == .preview {
                    Button {
                        store.requestSystemExtensionApproval()
                    } label: {
                        approvalButtonContent
                    }
                    .buttonStyle(SecondaryActionButtonStyle())
                    .disabled(isApprovalRequestDisabled)

                    if showOpenSystemSettingsButton {
                        openSystemSettingsButton
                    }

                    Spacer()

                    Button("Close") {
                        store.presentOnboarding(false)
                    }
                    .buttonStyle(SecondaryActionButtonStyle())

                    Button(store.onboarding.isConnected ? "Connected ✓" : "Simulate Approval") {
                        store.simulateExtensionApproval()
                    }
                    .buttonStyle(PrimaryActionButtonStyle())
                    .disabled(store.onboarding.isConnected)
                } else {
                    Button("Close") {
                        store.presentOnboarding(false)
                    }
                    .buttonStyle(SecondaryActionButtonStyle())

                    if showOpenSystemSettingsButton {
                        openSystemSettingsButton
                    }

                    Spacer()

                    Button {
                        store.requestSystemExtensionApproval()
                    } label: {
                        approvalButtonContent
                    }
                    .buttonStyle(PrimaryActionButtonStyle())
                    .disabled(isApprovalRequestDisabled)
                }
            }
        }
        .padding(DS.space28)
        .frame(width: 560)
        .background(DS.Colors.card)
    }

    private var showOpenSystemSettingsButton: Bool {
        store.onboarding.approvalStep != .completed
    }

    private var openSystemSettingsButton: some View {
        Button {
            if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
                NSWorkspace.shared.open(url)
            }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: "gearshape")
                    .font(.system(size: 13, weight: .medium))
                Text("Open System Settings")
            }
        }
        .buttonStyle(SecondaryActionButtonStyle())
    }

    private var isApprovalRequestDisabled: Bool {
        store.onboarding.isApprovalRequestInFlight
            || store.onboarding.connectStep == .active
            || store.onboarding.isConnected
    }

    @ViewBuilder
    private var approvalButtonContent: some View {
        if store.onboarding.connectStep == .active {
            HStack(spacing: DS.space8) {
                ProgressView()
                    .controlSize(.small)
                Text("Connecting Tunnel…")
            }
        } else if store.onboarding.isApprovalRequestInFlight {
            HStack(spacing: DS.space8) {
                ProgressView()
                    .controlSize(.small)
                Text("Requesting Approval…")
            }
        } else if store.onboarding.isConnected {
            Text("Connected ✓")
        } else if store.onboarding.isApproved && store.onboarding.connectStep == .failed {
            Text("Retry Connection")
        } else {
            Text("Request macOS Approval")
        }
    }

    private func stepRow(
        number: String,
        state: ExtensionOnboardingStepState,
        title: String,
        subtitle: String
    ) -> some View {
        HStack(alignment: .top, spacing: 14) {
            stepBadge(number: number, state: state)
                .padding(.top, 2)

            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(DS.Typography.uiBodyMedium)
                    .foregroundStyle(DS.Colors.primaryText)

                Text(subtitle)
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.secondaryText)
            }

            Spacer(minLength: 0)
        }
        .padding(.vertical, DS.space16)
    }

    private func stepBadge(number: String, state: ExtensionOnboardingStepState) -> some View {
        let tone: SemanticTone
        let label: String

        switch state {
        case .completed:
            tone = .ok
            label = "✓"
        case .active:
            tone = .primary
            label = number
        case .pending:
            tone = .neutral
            label = number
        case .failed:
            tone = .error
            label = "!"
        }

        return Text(label)
            .font(DS.Typography.metaSemibold)
            .foregroundStyle(tone.color)
            .frame(width: 24, height: 24)
            .background(Circle().fill(tone.pillFill))
            .overlay(Circle().strokeBorder(tone.pillBorder, lineWidth: 1))
    }
}
