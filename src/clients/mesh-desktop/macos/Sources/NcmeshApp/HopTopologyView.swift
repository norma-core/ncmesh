import NcmeshCore
import SwiftUI

// MARK: - Animated Hop-Trace Schematic (60fps TimelineView)

struct HopTopologyView: View {
    let peer: PeerItem
    let vpnEnabled: Bool
    let selectedHopIndex: Int?
    let onSelectHop: (Int?) -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.scenePhase) private var scenePhase

    private let nodeWidth: CGFloat = 120
    private let nodeHeight: CGFloat = 60

    private var shouldAnimateFlow: Bool {
        vpnEnabled
            && !peer.edges.isEmpty
            && !reduceMotion
            && controlActiveState == .key
            && scenePhase == .active
    }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.space12) {
            if !vpnEnabled || peer.hops.isEmpty {
                emptySchematic
            } else {
                schematicCanvas
                if let idx = selectedHopIndex,
                   peer.hops.indices.contains(idx),
                   let detail = peer.hops[idx].detail
                {
                    hopDetailCallout(hop: peer.hops[idx], detail: detail)
                }
            }
        }
    }

    private var emptySchematic: some View {
        Text(
            vpnEnabled
                ? "No active route (peer offline — awaiting discovery)."
                : "No active route (tunnel offline)."
        )
        .font(DS.Typography.uiBody)
        .foregroundStyle(DS.Colors.secondaryText)
        .frame(maxWidth: .infinity)
        .padding(.vertical, DS.space32)
        .padding(.horizontal, DS.space16)
        .background(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .fill(DS.Colors.background.opacity(0.45))
        )
        .overlay(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .strokeBorder(DS.Colors.border, style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
        )
    }

    private var schematicCanvas: some View {
        GeometryReader { geo in
            let count = peer.hops.count
            let minCanvasWidth: CGFloat = count >= 4 ? 720 : (count == 3 ? 540 : 420)
            let width = max(geo.size.width, minCanvasWidth)
            let height = geo.size.height
            let padX: CGFloat = max(nodeWidth / 2 + 20, 78)
            let step: CGFloat = count > 1 ? (width - padX * 2) / CGFloat(count - 1) : 0
            let cy: CGFloat = height / 2

            ScrollView(.horizontal, showsIndicators: false) {
                ZStack {
                    ArchitecturalDotGrid(spacing: 16, dotRadius: 1.0)

                    // 60fps animated hop edges and packet beads (paused when idle, unfocused, backgrounded, or Reduce Motion)
                    TimelineView(.animation(paused: !shouldAnimateFlow)) { timeline in
                        let t = timeline.date.timeIntervalSinceReferenceDate
                        Canvas { context, _ in
                            for (i, edge) in peer.edges.enumerated() {
                                guard i + 1 < count else { continue }
                                let x1 = padX + CGFloat(i) * step + nodeWidth / 2 + 4
                                let x2 = padX + CGFloat(i + 1) * step - nodeWidth / 2 - 4
                                guard x2 > x1 else { continue }

                                let edgeColor = edge.tone.color

                                var linePath = Path()
                                linePath.move(to: CGPoint(x: x1, y: cy))
                                linePath.addLine(to: CGPoint(x: x2, y: cy))
                                context.stroke(
                                    linePath,
                                    with: .color(edgeColor.opacity(0.40)),
                                    style: StrokeStyle(lineWidth: 2.4, lineCap: .round)
                                )

                                if shouldAnimateFlow {
                                    let duration: Double = edge.tone == .warn ? 2.4 : 1.4
                                    let phase = ((t + Double(i) * 0.35).truncatingRemainder(dividingBy: duration)) / duration
                                    let beadX = x1 + (x2 - x1) * CGFloat(phase)

                                    let haloRect = CGRect(x: beadX - 7, y: cy - 7, width: 14, height: 14)
                                    context.fill(Path(ellipseIn: haloRect), with: .color(edgeColor.opacity(0.20)))

                                    let beadRect = CGRect(x: beadX - 3.8, y: cy - 3.8, width: 7.6, height: 7.6)
                                    context.fill(Path(ellipseIn: beadRect), with: .color(edgeColor))
                                }
                            }
                        }
                    }
                    .allowsHitTesting(false)

                    // Edge RTT pills (only when real RTT is known) & protocol labels
                    ForEach(Array(peer.edges.enumerated()), id: \.element.id) { i, edge in
                        if i + 1 < count {
                            let x1 = padX + CGFloat(i) * step + nodeWidth / 2 + 4
                            let x2 = padX + CGFloat(i + 1) * step - nodeWidth / 2 - 4
                            let midX = (x1 + x2) / 2

                            if let rttPillText = displayRttPillText(for: edge) {
                                Text(rttPillText)
                                    .font(DS.Typography.metaMonoMedium)
                                    .monospacedDigit()
                                    .foregroundStyle(DS.Colors.primaryText)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 3)
                                    .background(
                                        RoundedRectangle(cornerRadius: DS.radiusSmall, style: .continuous)
                                            .fill(DS.Colors.card)
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: DS.radiusSmall, style: .continuous)
                                            .strokeBorder(DS.Colors.border, lineWidth: 1)
                                    )
                                    .position(x: midX, y: cy - 26)
                            }

                            if !edge.label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                Text(edge.label)
                                    .font(DS.Typography.meta)
                                    .foregroundStyle(DS.Colors.secondaryText)
                                    .position(x: midX, y: cy + 24)
                            }
                        }
                    }

                    // Interactive Hop Nodes
                    ForEach(Array(peer.hops.enumerated()), id: \.element.id) { i, hop in
                        let cx = count == 1 ? width / 2 : padX + CGFloat(i) * step
                        let isRelay = hop.kind == .relay
                        let isSelected = selectedHopIndex == i

                        Button {
                            onSelectHop(i)
                        } label: {
                            VStack(spacing: 3) {
                                Text(hop.label)
                                    .font(DS.Typography.uiBodySemibold)
                                    .foregroundStyle(DS.Colors.primaryText)
                                    .lineLimit(1)
                                Text(hop.subtitle)
                                    .font(DS.Typography.metaMono)
                                    .monospacedDigit()
                                    .foregroundStyle(DS.Colors.secondaryText)
                                    .lineLimit(1)
                            }
                            .padding(.horizontal, 10)
                            .frame(width: nodeWidth, height: nodeHeight)
                            .background(
                                RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                                    .fill(isRelay ? DS.Colors.sidebar : DS.Colors.card)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                                    .strokeBorder(
                                        isSelected
                                            ? DS.Colors.accent
                                            : (isRelay ? DS.Colors.relayed.opacity(0.55) : DS.Colors.border),
                                        lineWidth: isSelected ? 2 : 1.1
                                    )
                            )
                        }
                        .buttonStyle(.plain)
                        .position(x: cx, y: cy)
                        .help(hop.detail ?? "\(hop.label) (\(hop.subtitle))")
                    }
                }
                .frame(width: width, height: height)
            }
        }
        .frame(height: 156)
        .background(DS.Colors.background.opacity(0.45))
        .clipShape(RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                .strokeBorder(DS.Colors.border, lineWidth: 1)
        )
    }

    private func displayRttPillText(for edge: HopEdge) -> String? {
        let trimmed = edge.rttText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let lowered = trimmed.lowercased()
        if lowered == "hop" || lowered == "circuit" {
            return nil
        }
        return trimmed
    }

    private func hopDetailCallout(hop: HopNode, detail: String) -> some View {
        HStack(spacing: DS.space12) {
            HStack(spacing: 6) {
                Text(hop.label)
                    .font(DS.Typography.uiBodySemibold)
                    .foregroundStyle(DS.Colors.primaryText)
                Text("·")
                    .foregroundStyle(DS.Colors.secondaryText)
                Text(detail)
                    .font(DS.Typography.uiBody)
                    .foregroundStyle(DS.Colors.secondaryText)
            }
            Spacer()
            Button {
                onSelectHop(nil)
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(DS.Colors.secondaryText)
                    .padding(4)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, DS.space16)
        .padding(.vertical, DS.space12)
        .background(
            RoundedRectangle(cornerRadius: DS.radiusInput, style: .continuous)
                .fill(DS.Colors.sidebar)
        )
        .overlay(
            RoundedRectangle(cornerRadius: DS.radiusInput, style: .continuous)
                .strokeBorder(DS.Colors.border, lineWidth: 1)
        )
    }
}
