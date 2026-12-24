import AppKit
import NcmeshCore
import SwiftUI

// MARK: - Design System Tokens (Strict 8pt Grid & 5-Step Type Scale)

enum DS {
    // MARK: Spacing (8pt spatial rhythm)
    static let space4: CGFloat = 4
    static let space8: CGFloat = 8
    static let space12: CGFloat = 12
    static let space16: CGFloat = 16
    static let space20: CGFloat = 20
    static let space24: CGFloat = 24
    static let space28: CGFloat = 28
    static let space32: CGFloat = 32

    // MARK: Layout Dimensions
    static let popoverWidth: CGFloat = 368
    static let sidebarWidth: CGFloat = 232
    static let windowDefaultWidth: CGFloat = 1120
    static let windowDefaultHeight: CGFloat = 780
    static let windowMinWidth: CGFloat = 880
    static let windowMinHeight: CGFloat = 640

    // MARK: Corner Radii
    static let radiusWindow: CGFloat = 16
    static let radiusTable: CGFloat = 12
    static let radiusInput: CGFloat = 10
    static let radiusControl: CGFloat = 8
    static let radiusSmall: CGFloat = 7

    // MARK: Adaptive Semantic Colors (Light + Dark mode)
    enum Colors {
        static let background = Color(nsColor: .windowBackgroundColor)
        static let card = Color(nsColor: .controlBackgroundColor)
        static let sidebar = Color(nsColor: .underPageBackgroundColor)
        static let inputBackground = Color(nsColor: .textBackgroundColor)
        static let border = Color(nsColor: .separatorColor)
        static let subtleBorder = Color(nsColor: .separatorColor).opacity(0.6)

        static let primaryText = Color(nsColor: .labelColor)
        static let secondaryText = Color(nsColor: .secondaryLabelColor)
        static let tertiaryText = Color(nsColor: .tertiaryLabelColor)

        static let ok = Color(nsColor: .systemGreen)
        static let accent = Color(nsColor: .controlAccentColor)
        static let relayed = Color(nsColor: .systemBlue)
        static let warn = Color(nsColor: .systemOrange)
        static let error = Color(nsColor: .systemRed)
        static let neutral = Color(nsColor: .secondaryLabelColor)

        static let rowHover = Color(nsColor: .labelColor).opacity(0.04)
        static let rowSelected = Color(nsColor: .controlAccentColor).opacity(0.10)
        static let rowSelectedHover = Color(nsColor: .controlAccentColor).opacity(0.14)
    }

    // MARK: Strict Typography Scale (28 / 19 / 15 / 14 / 13 / 12)
    enum Typography {
        /// 28pt Hero KPI metric (SF Pro Display Semibold, tabular digits)
        static let heroMetric: Font = .system(size: 28, weight: .semibold, design: .default)
        /// 28pt Monospaced Hero KPI (e.g. PQ Rekey countdown)
        static let heroMetricMono: Font = .system(size: 28, weight: .semibold, design: .monospaced)

        /// 19pt Section heading (SF Pro Display Semibold)
        static let sectionTitle: Font = .system(size: 19, weight: .semibold, design: .default)

        /// 15pt Primary peer/event/table rows
        static let bodyRow: Font = .system(size: 15, weight: .regular, design: .default)
        static let bodyRowMedium: Font = .system(size: 15, weight: .medium, design: .default)
        static let bodyRowSemibold: Font = .system(size: 15, weight: .semibold, design: .default)
        static let bodyRowMonoSemibold: Font = .system(size: 15, weight: .semibold, design: .monospaced)

        /// 14pt Sidebar, controls, inspector body
        static let uiBody: Font = .system(size: 14, weight: .regular, design: .default)
        static let uiBodyMedium: Font = .system(size: 14, weight: .medium, design: .default)
        static let uiBodySemibold: Font = .system(size: 14, weight: .semibold, design: .default)
        static let uiMono: Font = .system(size: 14, weight: .regular, design: .monospaced)
        static let uiMonoMedium: Font = .system(size: 14, weight: .medium, design: .monospaced)
        static let uiMonoSemibold: Font = .system(size: 14, weight: .semibold, design: .monospaced)

        /// 13pt Metadata, badges, secondary labels
        static let meta: Font = .system(size: 13, weight: .regular, design: .default)
        static let metaMedium: Font = .system(size: 13, weight: .medium, design: .default)
        static let metaSemibold: Font = .system(size: 13, weight: .semibold, design: .default)
        static let metaMono: Font = .system(size: 13, weight: .regular, design: .monospaced)
        static let metaMonoMedium: Font = .system(size: 13, weight: .medium, design: .monospaced)
        static let metaMonoSemibold: Font = .system(size: 13, weight: .semibold, design: .monospaced)

        /// 12pt Uppercase +0.06em tracking eyebrows
        static let eyebrow: Font = .system(size: 12, weight: .semibold, design: .default)
        static let eyebrowTracking: CGFloat = 0.72 // +0.06em at 12pt
    }
}

// MARK: - Semantic Tone Styling (Color Encodes Link State Only)

extension SemanticTone {
    var color: Color {
        switch self {
        case .ok: return DS.Colors.ok
        case .primary: return DS.Colors.relayed
        case .warn: return DS.Colors.warn
        case .error: return DS.Colors.error
        case .neutral: return DS.Colors.neutral
        }
    }

    var pillFill: Color {
        switch self {
        case .ok: return DS.Colors.ok.opacity(0.11)
        case .primary: return DS.Colors.relayed.opacity(0.11)
        case .warn: return DS.Colors.warn.opacity(0.12)
        case .error: return DS.Colors.error.opacity(0.11)
        case .neutral: return DS.Colors.neutral.opacity(0.09)
        }
    }

    var pillBorder: Color {
        switch self {
        case .ok: return DS.Colors.ok.opacity(0.28)
        case .primary: return DS.Colors.relayed.opacity(0.28)
        case .warn: return DS.Colors.warn.opacity(0.30)
        case .error: return DS.Colors.error.opacity(0.28)
        case .neutral: return DS.Colors.border
        }
    }
}

// MARK: - Eyebrow Label

struct EyebrowLabel: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text.uppercased())
            .font(DS.Typography.eyebrow)
            .tracking(DS.Typography.eyebrowTracking)
            .foregroundStyle(DS.Colors.secondaryText)
    }
}

// MARK: - Calm Animated Pulsing Status Dot

struct StatusDotView: View {
    let tone: SemanticTone
    var isPulsing: Bool = false
    var size: CGFloat = 8

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            if isPulsing && !reduceMotion {
                StatusDotPulseRing(color: tone.color, size: size)
            }
            Circle()
                .fill(tone.color)
                .frame(width: size, height: size)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

private struct StatusDotPulseRing: View {
    let color: Color
    let size: CGFloat

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var expanded = false

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: size, height: size)
            .scaleEffect(expanded && !reduceMotion ? 2.4 : 1.0)
            .opacity(reduceMotion ? 0.0 : (expanded ? 0.0 : 0.55))
            .onAppear {
                startPulseIfAllowed()
            }
            .onChange(of: reduceMotion) { _, newValue in
                if newValue {
                    expanded = false
                } else {
                    startPulseIfAllowed()
                }
            }
    }

    private func startPulseIfAllowed() {
        guard !reduceMotion else {
            expanded = false
            return
        }
        expanded = false
        withAnimation(
            .timingCurve(0.22, 1.0, 0.36, 1.0, duration: 2.6)
                .repeatForever(autoreverses: false)
        ) {
            expanded = true
        }
    }
}

// MARK: - Semantic Pill Badge

struct SemanticPill: View {
    let text: String
    let tone: SemanticTone
    var isMonospaced: Bool = false
    var showDot: Bool = false
    var isPulsing: Bool = false
    var horizontalPadding: CGFloat = 10
    var verticalPadding: CGFloat = 3

    var body: some View {
        HStack(spacing: 7) {
            if showDot {
                StatusDotView(tone: tone, isPulsing: isPulsing, size: 7)
            }
            Text(text)
                .font(isMonospaced ? DS.Typography.metaMonoMedium : DS.Typography.metaMedium)
                .monospacedDigit()
                .lineLimit(1)
        }
        .foregroundStyle(tone.color)
        .padding(.horizontal, horizontalPadding)
        .padding(.vertical, verticalPadding)
        .background(
            Capsule()
                .fill(tone.pillFill)
        )
        .overlay(
            Capsule()
                .strokeBorder(tone.pillBorder, lineWidth: 1)
        )
    }
}

// MARK: - Hairline Divider

struct HairlineDivider: View {
    var axis: Axis = .horizontal
    var subtle: Bool = false

    var body: some View {
        let color = subtle ? DS.Colors.subtleBorder : DS.Colors.border
        if axis == .horizontal {
            Rectangle()
                .fill(color)
                .frame(height: 1)
        } else {
            Rectangle()
                .fill(color)
                .frame(width: 1)
        }
    }
}

// MARK: - Copy to Clipboard Helper & Button

@MainActor
enum ClipboardHelper {
    private static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    private static let transientType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")

    static func copy(_ text: String, concealed: Bool = false) {
        let pb = NSPasteboard.general
        pb.clearContents()
        if concealed {
            let item = NSPasteboardItem()
            item.setString(text, forType: .string)
            item.setData(Data(), forType: concealedType)
            item.setData(Data(), forType: transientType)
            pb.writeObjects([item])
        } else {
            pb.setString(text, forType: .string)
        }
    }
}

struct CopyButton: View {
    let label: String
    let textToCopy: String
    var isMonospaced: Bool = false
    var compact: Bool = false
    var prominent: Bool = false
    var fullWidth: Bool = false
    var concealed: Bool = false

    @State private var copied = false
    @State private var resetTask: Task<Void, Never>?

    var body: some View {
        Button {
            ClipboardHelper.copy(textToCopy, concealed: concealed)
            copied = true
            resetTask?.cancel()
            resetTask = Task {
                try? await Task.sleep(for: .milliseconds(1100))
                if !Task.isCancelled {
                    copied = false
                }
            }
        } label: {
            Text(copied ? "Copied ✓" : label)
                .font(buttonFont)
                .frame(maxWidth: fullWidth ? .infinity : nil)
                .padding(.horizontal, compact ? 10 : 14)
                .padding(.vertical, compact ? 4 : 8)
                .foregroundStyle(prominent ? Color.white : (copied ? DS.Colors.ok : DS.Colors.primaryText))
                .background(
                    RoundedRectangle(cornerRadius: compact ? DS.radiusSmall : DS.radiusControl, style: .continuous)
                        .fill(prominent ? DS.Colors.accent : DS.Colors.card)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: compact ? DS.radiusSmall : DS.radiusControl, style: .continuous)
                        .strokeBorder(prominent ? Color.clear : (copied ? DS.Colors.ok.opacity(0.45) : DS.Colors.border), lineWidth: 1)
                )
        }
        .buttonStyle(.plain)
        .disabled(copied)
        .onDisappear {
            resetTask?.cancel()
        }
    }

    private var buttonFont: Font {
        if compact {
            return isMonospaced ? DS.Typography.metaMonoMedium : DS.Typography.metaMedium
        }
        if prominent {
            return DS.Typography.uiBodyMedium
        }
        return isMonospaced ? DS.Typography.metaMonoMedium : DS.Typography.metaMedium
    }
}

// MARK: - Sequoia Button Styles

struct PrimaryActionButtonStyle: ButtonStyle {
    var fullWidth: Bool = false
    var compact: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(compact ? DS.Typography.metaMedium : DS.Typography.uiBodyMedium)
            .foregroundStyle(Color.white)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .padding(.horizontal, compact ? 14 : 16)
            .padding(.vertical, compact ? 7 : 9)
            .background(
                RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                    .fill(DS.Colors.accent.opacity(configuration.isPressed ? 0.82 : 1.0))
            )
    }
}

struct SecondaryActionButtonStyle: ButtonStyle {
    var compact: Bool = false
    var isMonospaced: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(
                compact
                    ? (isMonospaced ? DS.Typography.metaMonoMedium : DS.Typography.metaMedium)
                    : (isMonospaced ? DS.Typography.uiMonoMedium : DS.Typography.uiBodyMedium)
            )
            .foregroundStyle(DS.Colors.primaryText)
            .padding(.horizontal, compact ? 12 : 14)
            .padding(.vertical, compact ? 6 : 8)
            .background(
                RoundedRectangle(cornerRadius: compact ? DS.radiusSmall : DS.radiusControl, style: .continuous)
                    .fill(configuration.isPressed ? DS.Colors.rowSelected : DS.Colors.card)
            )
            .overlay(
                RoundedRectangle(cornerRadius: compact ? DS.radiusSmall : DS.radiusControl, style: .continuous)
                    .strokeBorder(DS.Colors.border, lineWidth: 1)
            )
    }
}

// MARK: - Architectural Dot Grid Background

struct ArchitecturalDotGrid: View {
    var spacing: CGFloat = 16
    var dotRadius: CGFloat = 1.0

    var body: some View {
        Canvas { context, size in
            let dotColor = DS.Colors.secondaryText.opacity(0.24)
            var y = spacing / 2
            while y < size.height {
                var x = spacing / 2
                while x < size.width {
                    let rect = CGRect(
                        x: x - dotRadius,
                        y: y - dotRadius,
                        width: dotRadius * 2,
                        height: dotRadius * 2
                    )
                    context.fill(Path(ellipseIn: rect), with: .color(dotColor))
                    x += spacing
                }
                y += spacing
            }
        }
        .allowsHitTesting(false)
    }
}

// MARK: - Hover Row Modifier

struct HairlineRowBackground: ViewModifier {
    let isSelected: Bool
    @State private var isHovered = false

    func body(content: Content) -> some View {
        content
            .background(
                isSelected
                    ? (isHovered ? DS.Colors.rowSelectedHover : DS.Colors.rowSelected)
                    : (isHovered ? DS.Colors.rowHover : Color.clear)
            )
            .onHover { hovering in
                isHovered = hovering
            }
    }
}

extension View {
    func hairlineRowHighlight(isSelected: Bool = false) -> some View {
        modifier(HairlineRowBackground(isSelected: isSelected))
    }
}
