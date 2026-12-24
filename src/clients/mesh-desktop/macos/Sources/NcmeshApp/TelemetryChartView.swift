import SwiftUI

// MARK: - Live Dual-Series Telemetry Chart (Smooth Quadratic Canvas)

struct TelemetryChartView: View {
    let historyRtt: [Double]
    let historyMbps: [Double]

    var body: some View {
        Canvas { context, size in
            let w = size.width
            let h = size.height
            let padL: CGFloat = 46
            let padR: CGFloat = 10
            let padT: CGFloat = 12
            let padB: CGFloat = 24
            let cw = max(1, w - padL - padR)
            let ch = max(1, h - padT - padB)

            // 3 horizontal hairline grid lines
            for i in 0...2 {
                let y = round(padT + ch * CGFloat(i) / 2.0) + 0.5
                var gridPath = Path()
                gridPath.move(to: CGPoint(x: padL, y: y))
                gridPath.addLine(to: CGPoint(x: w - padR, y: y))
                context.stroke(gridPath, with: .color(DS.Colors.subtleBorder), lineWidth: 1)
            }

            let rtt = historyRtt.isEmpty ? [0.0, 0.0] : historyRtt
            let mbps = historyMbps.isEmpty ? [0.0, 0.0] : historyMbps

            let maxRtt = max(20.0, (rtt.max() ?? 0.0)) * 1.25
            let maxMbps = max(4.0, (mbps.max() ?? 0.0)) * 1.25

            // Y-axis labels
            let topLabel = Text("\(Int(maxRtt.rounded()))ms")
                .font(DS.Typography.metaMono)
                .foregroundStyle(DS.Colors.secondaryText)
            context.draw(topLabel, at: CGPoint(x: padL - 8, y: padT + 6), anchor: .trailing)

            let zeroLabel = Text("0")
                .font(DS.Typography.metaMono)
                .foregroundStyle(DS.Colors.secondaryText)
            context.draw(zeroLabel, at: CGPoint(x: padL - 8, y: padT + ch), anchor: .trailing)

            // Compute plotted points
            let mbpsPoints: [CGPoint] = mbps.enumerated().map { idx, value in
                let denom = max(1, mbps.count - 1)
                let x = padL + cw * CGFloat(idx) / CGFloat(denom)
                let y = padT + ch - CGFloat(min(max(value, 0), maxMbps) / maxMbps) * ch
                return CGPoint(x: x, y: y)
            }

            let rttPoints: [CGPoint] = rtt.enumerated().map { idx, value in
                let denom = max(1, rtt.count - 1)
                let x = padL + cw * CGFloat(idx) / CGFloat(denom)
                let y = padT + ch - CGFloat(min(max(value, 0), maxRtt) / maxRtt) * ch
                return CGPoint(x: x, y: y)
            }

            // Throughput vertical gradient area fill
            if mbpsPoints.count >= 2 {
                var fillPath = smoothQuadraticPath(points: mbpsPoints)
                fillPath.addLine(to: CGPoint(x: padL + cw, y: padT + ch))
                fillPath.addLine(to: CGPoint(x: padL, y: padT + ch))
                fillPath.closeSubpath()

                let gradient = Gradient(colors: [
                    DS.Colors.ok.opacity(0.18),
                    DS.Colors.ok.opacity(0.0)
                ])
                context.fill(
                    fillPath,
                    with: .linearGradient(
                        gradient,
                        startPoint: CGPoint(x: 0, y: padT),
                        endPoint: CGPoint(x: 0, y: padT + ch)
                    )
                )

                let mbpsStroke = smoothQuadraticPath(points: mbpsPoints)
                context.stroke(
                    mbpsStroke,
                    with: .color(DS.Colors.ok),
                    style: StrokeStyle(lineWidth: 2.4, lineCap: .round, lineJoin: .round)
                )
            }

            // RTT smooth curve + live terminal dot
            if rttPoints.count >= 2 {
                let rttStroke = smoothQuadraticPath(points: rttPoints)
                context.stroke(
                    rttStroke,
                    with: .color(DS.Colors.relayed),
                    style: StrokeStyle(lineWidth: 2.4, lineCap: .round, lineJoin: .round)
                )

                if let last = rttPoints.last {
                    let haloRect = CGRect(x: last.x - 6.5, y: last.y - 6.5, width: 13, height: 13)
                    context.fill(Path(ellipseIn: haloRect), with: .color(DS.Colors.relayed.opacity(0.22)))

                    let dotRect = CGRect(x: last.x - 3.8, y: last.y - 3.8, width: 7.6, height: 7.6)
                    context.fill(Path(ellipseIn: dotRect), with: .color(DS.Colors.relayed))
                }
            }

            // X-axis labels
            let leftAxis = Text("−\(max(1, historyRtt.count))s")
                .font(DS.Typography.metaMono)
                .foregroundStyle(DS.Colors.secondaryText)
            context.draw(leftAxis, at: CGPoint(x: padL, y: h - 7), anchor: .leading)

            let rightAxis = Text("now")
                .font(DS.Typography.metaMono)
                .foregroundStyle(DS.Colors.secondaryText)
            context.draw(rightAxis, at: CGPoint(x: w - padR, y: h - 7), anchor: .trailing)
        }
    }

    private func smoothQuadraticPath(points: [CGPoint]) -> Path {
        var path = Path()
        guard points.count >= 2 else { return path }
        path.move(to: points[0])
        for i in 0..<(points.count - 1) {
            let mid = CGPoint(
                x: (points[i].x + points[i + 1].x) / 2.0,
                y: (points[i].y + points[i + 1].y) / 2.0
            )
            path.addQuadCurve(to: mid, control: points[i])
        }
        if let last = points.last {
            path.addLine(to: last)
        }
        return path
    }
}
