#!/usr/bin/env bash
set -euo pipefail

# Programmatically generates AppResources/AppIcon.icns for ncmesh macOS
# across all 10 standard macOS .iconset sizes (16..512@2x) using native
# CoreGraphics + SwiftUI continuous squircle geometry + iconutil (with an
# identical Apple .icns PNG-container fallback for sandboxed/headless runs),
# leaving zero temporary files behind.
#
# Usage:
#   ./Scripts/generate-icon.sh [--preview /abs/path/to/icon_preview.png]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_ICNS="${MACOS_DIR}/AppResources/AppIcon.icns"
PREVIEW_PATH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --preview)
      PREVIEW_PATH="${2:-}"
      shift 2
      ;;
    *)
      echo "Usage: $0 [--preview /path/to/preview.png]" >&2
      exit 2
      ;;
  esac
done

TMP_DIR="$(mktemp -d "/tmp/ncmesh-icon.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

ICONSET_DIR="${TMP_DIR}/AppIcon.iconset"
mkdir -p "${ICONSET_DIR}"

SWIFT_GEN="${TMP_DIR}/render_icon.swift"
cat > "${SWIFT_GEN}" <<'SWIFT'
import AppKit
import CoreGraphics
import Foundation
import ImageIO
import SwiftUI
import UniformTypeIdentifiers

struct RGB {
    let r: CGFloat
    let g: CGFloat
    let b: CGFloat
    let a: CGFloat

    init(hex: UInt32, alpha: CGFloat = 1.0) {
        self.r = CGFloat((hex >> 16) & 0xFF) / 255.0
        self.g = CGFloat((hex >> 8) & 0xFF) / 255.0
        self.b = CGFloat(hex & 0xFF) / 255.0
        self.a = alpha
    }

    var cgColor: CGColor {
        CGColor(colorSpace: CGColorSpace(name: CGColorSpace.sRGB)!, components: [r, g, b, a])!
    }
}

// Native Apple continuous-corner macOS squircle (~22.5% corner radius per Apple HIG)
func makeSquirclePath(in rect: CGRect) -> CGPath {
    let radius = rect.width * 0.225
    return RoundedRectangle(cornerRadius: radius, style: .continuous)
        .path(in: rect)
        .cgPath
}

func makeBracketPath(points: [(CGFloat, CGFloat)]) -> CGPath {
    let path = CGMutablePath()
    for (idx, pt) in points.enumerated() {
        let p = CGPoint(x: pt.0, y: pt.1)
        if idx == 0 {
            path.move(to: p)
        } else {
            path.addLine(to: p)
        }
    }
    return path
}

func drawNcmeshIcon(in ctx: CGContext, pixelSize: Int) {
    let size = CGFloat(pixelSize)
    let scale = size / 1024.0
    let isTiny = pixelSize <= 32
    let isMicro = pixelSize <= 16

    ctx.saveGState()
    // Flip to top-left origin in 1024x1024 virtual coordinate space
    ctx.translateBy(x: 0, y: size)
    ctx.scaleBy(x: scale, y: -scale)
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!

    // Precision-instrument palette
    let obsidianTop = RGB(hex: 0x101829)
    let obsidianMid = RGB(hex: 0x0A0F1A) // Obsidian Navy #0A0F1A
    let obsidianBot = RGB(hex: 0x060A12)
    let tealLight   = RGB(hex: 0x2DD4BF)
    let tealCore    = RGB(hex: 0x14B8A6) // Direct Wire Teal #14B8A6
    let tealDeep    = RGB(hex: 0x0D9488)
    let brassHigh   = RGB(hex: 0xFCD34D)
    let brassCore   = RGB(hex: 0xF5A623) // Signal Brass #F5A623
    let brassDeep   = RGB(hex: 0xC97B0C)

    // macOS HIG app icon bounds: 824x824 centered in 1024x1024 canvas
    let inset: CGFloat = isMicro ? 56.0 : (isTiny ? 76.0 : 100.0)
    let squircleRect = CGRect(x: inset, y: inset, width: 1024.0 - inset * 2.0, height: 1024.0 - inset * 2.0)
    let squirclePath = makeSquirclePath(in: squircleRect)

    // 1. Subtle macOS Dock drop shadow (skip at 16px to keep edges crisp)
    if !isMicro {
        ctx.saveGState()
        ctx.setShadow(
            offset: CGSize(width: 0, height: -14.0 * scale),
            blur: (isTiny ? 14.0 : 28.0) * scale,
            color: RGB(hex: 0x000000, alpha: 0.42).cgColor
        )
        ctx.addPath(squirclePath)
        ctx.setFillColor(obsidianMid.cgColor)
        ctx.fillPath()
        ctx.restoreGState()
    }

    // 2. Clip inside squircle for background, precision grid, and bevel
    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.clip()

    // Base Obsidian Navy gradient
    if let bgGrad = CGGradient(
        colorsSpace: colorSpace,
        colors: [obsidianTop.cgColor, obsidianMid.cgColor, obsidianBot.cgColor] as CFArray,
        locations: [0.0, 0.48, 1.0]
    ) {
        ctx.drawLinearGradient(
            bgGrad,
            start: CGPoint(x: 512, y: squircleRect.minY),
            end: CGPoint(x: 512, y: squircleRect.maxY),
            options: []
        )
    }

    // Subtle precision radial glow behind the 45° wire
    if let glowGrad = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            RGB(hex: 0x14B8A6, alpha: 0.14).cgColor,
            RGB(hex: 0x14B8A6, alpha: 0.04).cgColor,
            RGB(hex: 0x14B8A6, alpha: 0.0).cgColor,
        ] as CFArray,
        locations: [0.0, 0.55, 1.0]
    ) {
        ctx.drawRadialGradient(
            glowGrad,
            startCenter: CGPoint(x: 512, y: 512),
            startRadius: 20,
            endCenter: CGPoint(x: 512, y: 512),
            endRadius: 380,
            options: []
        )
    }

    // Subtle precision architectural grid (medium/high sizes so 16px/32px stay crystal clear)
    if pixelSize >= 64 {
        let gridStep: CGFloat = 104.0
        ctx.saveGState()
        ctx.setStrokeColor(RGB(hex: 0x14B8A6, alpha: 0.075).cgColor)
        ctx.setLineWidth(1.8)
        for offset in stride(from: -312.0, through: 312.0, by: gridStep) {
            let x = 512.0 + offset
            ctx.move(to: CGPoint(x: x, y: squircleRect.minY))
            ctx.addLine(to: CGPoint(x: x, y: squircleRect.maxY))
            let y = 512.0 + offset
            ctx.move(to: CGPoint(x: squircleRect.minX, y: y))
            ctx.addLine(to: CGPoint(x: squircleRect.maxX, y: y))
        }
        ctx.strokePath()

        // Subtle intersection fiducial dots
        ctx.setFillColor(RGB(hex: 0x2DD4BF, alpha: 0.14).cgColor)
        for ox in stride(from: -312.0, through: 312.0, by: gridStep) {
            for oy in stride(from: -312.0, through: 312.0, by: gridStep) {
                let r: CGFloat = 2.6
                ctx.fillEllipse(in: CGRect(x: 512 + ox - r, y: 512 + oy - r, width: r * 2, height: r * 2))
            }
        }
        ctx.restoreGState()
    }

    // Subtle top-half glass catchlight bevel inside squircle
    if pixelSize >= 64 {
        ctx.saveGState()
        if let topSheen = CGGradient(
            colorsSpace: colorSpace,
            colors: [
                RGB(hex: 0xFFFFFF, alpha: 0.06).cgColor,
                RGB(hex: 0xFFFFFF, alpha: 0.0).cgColor,
            ] as CFArray,
            locations: [0.0, 1.0]
        ) {
            ctx.drawLinearGradient(
                topSheen,
                start: CGPoint(x: 512, y: squircleRect.minY),
                end: CGPoint(x: 512, y: squircleRect.minY + 250),
                options: []
            )
        }
        ctx.restoreGState()
    }

    // 3. Precision Emblem: Twin Chamfered Peer Brackets + Unbroken 45° Direct Wire + Dual Signal Brass Consent Pins
    let p1 = CGPoint(x: 344, y: 680) // Bottom-left peer consent pin
    let p2 = CGPoint(x: 680, y: 344) // Top-right peer consent pin

    // Optical stroke adjustment so 16px & 32px icons stay bold and immediately readable
    let bracketStroke: CGFloat = isMicro ? 78.0 : (isTiny ? 66.0 : 58.0)
    let wireStroke: CGFloat    = isMicro ? 66.0 : (isTiny ? 56.0 : 48.0)
    let pinRadius: CGFloat     = isMicro ? 88.0 : (isTiny ? 76.0 : 68.0)

    // Bottom-left chamfered peer bracket (concentric around p1 = (344, 680), all 0°/45°/90° segments)
    let blPoints: [(CGFloat, CGFloat)] = [
        (280, 536),
        (220, 596),
        (220, 740),
        (284, 804),
        (428, 804),
        (488, 744),
    ]
    // Exact 180° rotational mirror around (512, 512) for top-right peer bracket (concentric around p2 = (680, 344))
    let trPoints: [(CGFloat, CGFloat)] = blPoints.map { (1024.0 - $0.0, 1024.0 - $0.1) }

    let blPath = makeBracketPath(points: blPoints)
    let trPath = makeBracketPath(points: trPoints)

    // Soft teal aura under brackets & wire on larger icons
    if pixelSize >= 64 {
        ctx.saveGState()
        ctx.setShadow(
            offset: .zero,
            blur: 22.0 * scale,
            color: RGB(hex: 0x14B8A6, alpha: 0.34).cgColor
        )
        ctx.setLineCap(.butt)
        ctx.setLineJoin(.miter)
        ctx.setMiterLimit(4.0)
        ctx.setLineWidth(bracketStroke)
        ctx.setStrokeColor(tealCore.cgColor)
        ctx.addPath(blPath)
        ctx.addPath(trPath)
        ctx.strokePath()

        ctx.setLineCap(.round)
        ctx.setLineWidth(wireStroke)
        ctx.move(to: p1)
        ctx.addLine(to: p2)
        ctx.strokePath()
        ctx.restoreGState()
    }

    // Crisp metallic-teal gradient fill for twin chamfered peer brackets & wire
    func strokeWithTealGradient(path: CGPath, width: CGFloat, cap: CGLineCap) {
        let stroked = path.copy(
            strokingWithWidth: width,
            lineCap: cap,
            lineJoin: .miter,
            miterLimit: 4.0
        )
        ctx.saveGState()
        ctx.addPath(stroked)
        ctx.clip()
        if let grad = CGGradient(
            colorsSpace: colorSpace,
            colors: [tealLight.cgColor, tealCore.cgColor, tealDeep.cgColor] as CFArray,
            locations: [0.0, 0.52, 1.0]
        ) {
            ctx.drawLinearGradient(
                grad,
                start: CGPoint(x: 780, y: 200),
                end: CGPoint(x: 220, y: 820),
                options: []
            )
        }
        ctx.restoreGState()
    }

    strokeWithTealGradient(path: blPath, width: bracketStroke, cap: .butt)
    strokeWithTealGradient(path: trPath, width: bracketStroke, cap: .butt)

    // Unbroken 45° Direct Wire joining p1 -> p2
    let wirePath = CGMutablePath()
    wirePath.move(to: p1)
    wirePath.addLine(to: p2)
    strokeWithTealGradient(path: wirePath, width: wireStroke, cap: .round)

    // Subtle bright precision core highlight along the 45° wire
    if pixelSize >= 64 {
        ctx.saveGState()
        ctx.setStrokeColor(RGB(hex: 0x5EEAD4, alpha: 0.42).cgColor)
        ctx.setLineWidth(10.0)
        ctx.setLineCap(.round)
        ctx.move(to: p1)
        ctx.addLine(to: p2)
        ctx.strokePath()
        ctx.restoreGState()
    }

    // Dual Signal Brass (#F5A623) Consent Pins anchored at p1 and p2
    for center in [p1, p2] {
        let pinRect = CGRect(
            x: center.x - pinRadius,
            y: center.y - pinRadius,
            width: pinRadius * 2.0,
            height: pinRadius * 2.0
        )

        if pixelSize >= 64 {
            ctx.saveGState()
            ctx.setShadow(
                offset: CGSize(width: 0, height: -4.0 * scale),
                blur: 14.0 * scale,
                color: RGB(hex: 0x000000, alpha: 0.55).cgColor
            )
            ctx.setFillColor(brassCore.cgColor)
            ctx.fillEllipse(in: pinRect)
            ctx.restoreGState()
        }

        // Pin body with warm machined Signal Brass gradient
        ctx.saveGState()
        ctx.addEllipse(in: pinRect)
        ctx.clip()
        if let brassGrad = CGGradient(
            colorsSpace: colorSpace,
            colors: [brassHigh.cgColor, brassCore.cgColor, brassDeep.cgColor] as CFArray,
            locations: [0.0, 0.48, 1.0]
        ) {
            ctx.drawLinearGradient(
                brassGrad,
                start: CGPoint(x: center.x - pinRadius * 0.7, y: center.y - pinRadius * 0.8),
                end: CGPoint(x: center.x + pinRadius * 0.7, y: center.y + pinRadius * 0.8),
                options: []
            )
        }
        ctx.restoreGState()

        // Specular rim & precision coaxial center bore (omitted at 16px so brass pin stays solid gold)
        if !isMicro {
            ctx.saveGState()
            ctx.setStrokeColor(RGB(hex: 0xFEF3C7, alpha: 0.55).cgColor)
            ctx.setLineWidth(isTiny ? 4.0 : 4.5)
            ctx.strokeEllipse(in: pinRect.insetBy(dx: 2.5, dy: 2.5))

            let boreR: CGFloat = isTiny ? 18.0 : 21.0
            let boreRect = CGRect(
                x: center.x - boreR,
                y: center.y - boreR,
                width: boreR * 2.0,
                height: boreR * 2.0
            )
            ctx.setFillColor(obsidianMid.cgColor)
            ctx.fillEllipse(in: boreRect)
            ctx.restoreGState()
        }
    }

    // 4. Crisp inner squircle perimeter border (clear silhouette on both dark & light macOS Docks)
    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.setStrokeColor(RGB(hex: 0x94A3B8, alpha: isTiny ? 0.34 : 0.24).cgColor)
    ctx.setLineWidth(isMicro ? 24.0 : (isTiny ? 14.0 : 6.0))
    ctx.strokePath()
    ctx.restoreGState()

    if pixelSize >= 128 {
        let innerRect = squircleRect.insetBy(dx: 6.0, dy: 6.0)
        let innerPath = makeSquirclePath(in: innerRect)
        ctx.saveGState()
        ctx.addPath(innerPath)
        ctx.setStrokeColor(RGB(hex: 0x14B8A6, alpha: 0.16).cgColor)
        ctx.setLineWidth(2.0)
        ctx.strokePath()
        ctx.restoreGState()
    }

    ctx.restoreGState() // end squircle clip
    ctx.restoreGState() // end top-left transform
}

func renderIconImage(pixelSize: Int) -> CGImage {
    let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!
    let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue
    guard let ctx = CGContext(
        data: nil,
        width: pixelSize,
        height: pixelSize,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: bitmapInfo
    ) else {
        fatalError("Failed to create CGContext for size \(pixelSize)")
    }
    ctx.clear(CGRect(x: 0, y: 0, width: pixelSize, height: pixelSize))
    drawNcmeshIcon(in: ctx, pixelSize: pixelSize)
    guard let image = ctx.makeImage() else {
        fatalError("Failed to make CGImage for size \(pixelSize)")
    }
    return image
}

func encodePNGData(_ image: CGImage, dpi: Int) throws -> Data {
    let data = NSMutableData()
    guard let dest = CGImageDestinationCreateWithData(
        data,
        UTType.png.identifier as CFString,
        1,
        nil
    ) else {
        throw NSError(domain: "NcmeshIconGen", code: 1, userInfo: [NSLocalizedDescriptionKey: "Cannot create PNG encoder"])
    }
    let props: [CFString: Any] = [
        kCGImagePropertyDPIWidth: dpi,
        kCGImagePropertyDPIHeight: dpi,
    ]
    CGImageDestinationAddImage(dest, image, props as CFDictionary)
    guard CGImageDestinationFinalize(dest) else {
        throw NSError(domain: "NcmeshIconGen", code: 2, userInfo: [NSLocalizedDescriptionKey: "Cannot finalize PNG data"])
    }
    return data as Data
}

func packAppleIcns(entries: [(ostype: String, png: Data)]) -> Data {
    var payload = Data()
    for entry in entries {
        precondition(entry.ostype.utf8.count == 4, "OSType must be 4 ASCII bytes")
        payload.append(contentsOf: entry.ostype.utf8)
        var chunkLen = UInt32(8 + entry.png.count).bigEndian
        withUnsafeBytes(of: &chunkLen) { payload.append(contentsOf: $0) }
        payload.append(entry.png)
    }

    var icns = Data()
    icns.append(contentsOf: "icns".utf8)
    var totalLen = UInt32(8 + payload.count).bigEndian
    withUnsafeBytes(of: &totalLen) { icns.append(contentsOf: $0) }
    icns.append(payload)
    return icns
}

func writeCompositePreview(to url: URL) throws {
    // 1280 x 720 preview sheet:
    // Left half: Light macOS desktop backdrop with 512px hero + 128/64/32/16px row
    // Right half: Dark macOS desktop backdrop with 512px hero + 128/64/32/16px row
    let width = 1280
    let height = 720
    let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!
    guard let ctx = CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        fatalError("Failed to create preview CGContext")
    }

    ctx.setFillColor(RGB(hex: 0xF1F5F9).cgColor)
    ctx.fill(CGRect(x: 0, y: 0, width: 640, height: height))
    ctx.setFillColor(RGB(hex: 0x0B1120).cgColor)
    ctx.fill(CGRect(x: 640, y: 0, width: 640, height: height))
    ctx.setFillColor(RGB(hex: 0x64748B, alpha: 0.35).cgColor)
    ctx.fill(CGRect(x: 639, y: 0, width: 2, height: height))

    let img1024 = renderIconImage(pixelSize: 1024)
    let img128  = renderIconImage(pixelSize: 128)
    let img64   = renderIconImage(pixelSize: 64)
    let img32   = renderIconImage(pixelSize: 32)
    let img16   = renderIconImage(pixelSize: 16)

    for panelX in [0, 640] {
        ctx.interpolationQuality = .high
        ctx.draw(img1024, in: CGRect(x: panelX + 110, y: 245, width: 420, height: 420))

        let baseY = 76
        ctx.interpolationQuality = .none
        ctx.draw(img128, in: CGRect(x: panelX + 120, y: baseY, width: 128, height: 128))
        ctx.draw(img64,  in: CGRect(x: panelX + 288, y: baseY + 32, width: 64, height: 64))
        ctx.draw(img32,  in: CGRect(x: panelX + 392, y: baseY + 48, width: 32, height: 32))
        ctx.draw(img16,  in: CGRect(x: panelX + 464, y: baseY + 56, width: 16, height: 16))
    }

    guard let out = ctx.makeImage() else {
        fatalError("Failed to snapshot preview CGImage")
    }
    let png = try encodePNGData(out, dpi: 72)
    try png.write(to: url)
}

let args = CommandLine.arguments
guard args.count >= 3 else {
    fputs("Usage: render_icon.swift <iconset_dir> <fallback_icns_path> [preview_png_path]\n", stderr)
    exit(2)
}

let iconsetDir = URL(fileURLWithPath: args[1], isDirectory: true)
let fallbackIcnsURL = URL(fileURLWithPath: args[2])

// All 10 standard macOS .iconset sizes mapped to their exact Apple .icns OSTypes
let specs: [(filename: String, ostype: String, px: Int, dpi: Int)] = [
    ("icon_16x16.png",      "icp4",   16,  72),
    ("icon_16x16@2x.png",   "ic11",   32, 144),
    ("icon_32x32.png",      "icp5",   32,  72),
    ("icon_32x32@2x.png",   "ic12",   64, 144),
    ("icon_128x128.png",    "ic07",  128,  72),
    ("icon_128x128@2x.png", "ic13",  256, 144),
    ("icon_256x256.png",    "ic08",  256,  72),
    ("icon_256x256@2x.png", "ic14",  512, 144),
    ("icon_512x512.png",    "ic09",  512,  72),
    ("icon_512x512@2x.png", "ic10", 1024, 144),
]

var icnsEntries: [(ostype: String, png: Data)] = []
for spec in specs {
    let img = renderIconImage(pixelSize: spec.px)
    let png = try encodePNGData(img, dpi: spec.dpi)
    try png.write(to: iconsetDir.appendingPathComponent(spec.filename))
    icnsEntries.append((ostype: spec.ostype, png: png))
}

let fallbackData = packAppleIcns(entries: icnsEntries)
try fallbackData.write(to: fallbackIcnsURL)

if args.count >= 4, !args[3].isEmpty {
    let previewURL = URL(fileURLWithPath: args[3])
    try FileManager.default.createDirectory(at: previewURL.deletingLastPathComponent(), withIntermediateDirectories: true)
    try writeCompositePreview(to: previewURL)
}
SWIFT

export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-/tmp/ncmesh-clang-cache}"
export SWIFTPM_MODULECACHE_OVERRIDE="${SWIFTPM_MODULECACHE_OVERRIDE:-/tmp/ncmesh-swift-cache}"

SWIFT_CMD=(swift)
if [[ "$(uname -m)" == "x86_64" ]] && arch -arm64 true 2>/dev/null; then
  SWIFT_CMD=(arch -arm64 swift)
fi

FALLBACK_ICNS="${TMP_DIR}/AppIcon.fallback.icns"

echo "==> Rendering macOS .iconset PNGs (16px..1024px)"
if [[ -n "${PREVIEW_PATH}" ]]; then
  "${SWIFT_CMD[@]}" -module-cache-path "${TMP_DIR}/modcache" "${SWIFT_GEN}" "${ICONSET_DIR}" "${FALLBACK_ICNS}" "${PREVIEW_PATH}"
else
  "${SWIFT_CMD[@]}" -module-cache-path "${TMP_DIR}/modcache" "${SWIFT_GEN}" "${ICONSET_DIR}" "${FALLBACK_ICNS}"
fi

echo "==> Packing ${OUT_ICNS}"
if command -v iconutil >/dev/null 2>&1 && iconutil -c icns "${ICONSET_DIR}" -o "${OUT_ICNS}" 2>/dev/null; then
  echo "==> Packed ${OUT_ICNS} via iconutil ($(du -h "${OUT_ICNS}" | awk '{print $1}'))"
else
  cp "${FALLBACK_ICNS}" "${OUT_ICNS}"
  echo "==> Packed ${OUT_ICNS} via native Apple .icns PNG container ($(du -h "${OUT_ICNS}" | awk '{print $1}'))"
fi

if [[ -n "${PREVIEW_PATH}" ]]; then
  echo "==> Wrote icon preview: ${PREVIEW_PATH}"
fi
