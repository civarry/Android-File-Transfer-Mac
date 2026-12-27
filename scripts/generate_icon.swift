import AppKit
import CoreGraphics
import Foundation

// Renders a crisp native macOS squircle AppIcon.icns for Android File Transfer:
// Warm coral-terracotta gradient tile with a clean cream phone + bidirectional transfer arrow mark.

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: swift generate_icon.swift <output.icns>\n", stderr)
    exit(1)
}

let outputICNS = URL(fileURLWithPath: CommandLine.arguments[1])
let tempRoot = FileManager.default.temporaryDirectory
    .appendingPathComponent("AFTIconGen-\(UUID().uuidString)", isDirectory: true)
let iconsetDir = tempRoot.appendingPathComponent("AppIcon.iconset", isDirectory: true)
try FileManager.default.createDirectory(at: iconsetDir, withIntermediateDirectories: true)

defer {
    try? FileManager.default.removeItem(at: tempRoot)
}

func renderIcon(pixelSize: Int) -> Data? {
    let size = CGFloat(pixelSize)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: pixelSize,
        height: pixelSize,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        return nil
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    // macOS standard squircle safe inset (~9.5% margin)
    let inset = size * 0.095
    let tileRect = CGRect(x: inset, y: inset, width: size - inset * 2, height: size - inset * 2)
    let cornerRadius = tileRect.width * 0.225
    let tilePath = CGPath(roundedRect: tileRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

    // Subtle soft drop shadow beneath tile
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -size * 0.018),
        blur: size * 0.04,
        color: CGColor(srgbRed: 0.08, green: 0.04, blue: 0.02, alpha: 0.28)
    )
    ctx.addPath(tilePath)
    ctx.setFillColor(CGColor(srgbRed: 0.85, green: 0.365, blue: 0.224, alpha: 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // Clip to rounded tile and fill warm coral-terracotta gradient
    ctx.saveGState()
    ctx.addPath(tilePath)
    ctx.clip()

    let colors = [
        CGColor(srgbRed: 0.91, green: 0.44, blue: 0.29, alpha: 1.0), // warm top coral #E8704A
        CGColor(srgbRed: 0.81, green: 0.31, blue: 0.17, alpha: 1.0)  // rich terracotta #CF4F2B
    ] as CFArray
    if let gradient = CGGradient(colorsSpace: colorSpace, colors: colors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            gradient,
            start: CGPoint(x: tileRect.midX, y: tileRect.maxY),
            end: CGPoint(x: tileRect.midX, y: tileRect.minY),
            options: []
        )
    }

    // Delicate inner top highlight border
    let highlightRect = tileRect.insetBy(dx: size * 0.006, dy: size * 0.006)
    let highlightPath = CGPath(
        roundedRect: highlightRect,
        cornerWidth: cornerRadius - size * 0.006,
        cornerHeight: cornerRadius - size * 0.006,
        transform: nil
    )
    ctx.addPath(highlightPath)
    ctx.setStrokeColor(CGColor(srgbRed: 1, green: 0.96, blue: 0.92, alpha: 0.22))
    ctx.setLineWidth(max(1.0, size * 0.012))
    ctx.strokePath()

    // Draw crisp cream Android phone silhouette + bidirectional transfer arrows
    let cream = CGColor(srgbRed: 0.985, green: 0.976, blue: 0.965, alpha: 1.0)
    let creamSoft = CGColor(srgbRed: 0.985, green: 0.976, blue: 0.965, alpha: 0.22)

    let strokeW = max(1.5, size * 0.044)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    // Rounded phone body positioned slightly left-of-center so transfer badge balances cleanly
    let phoneW = tileRect.width * 0.42
    let phoneH = tileRect.height * 0.62
    let phoneX = tileRect.midX - phoneW * 0.68
    let phoneY = tileRect.midY - phoneH * 0.50
    let phoneRect = CGRect(x: phoneX, y: phoneY, width: phoneW, height: phoneH)
    let phoneRadius = phoneW * 0.19
    let phonePath = CGPath(roundedRect: phoneRect, cornerWidth: phoneRadius, cornerHeight: phoneRadius, transform: nil)

    // Subtle translucent fill inside phone screen
    ctx.addPath(phonePath)
    ctx.setFillColor(creamSoft)
    ctx.fillPath()

    // Crisp phone outline
    ctx.addPath(phonePath)
    ctx.setStrokeColor(cream)
    ctx.setLineWidth(strokeW)
    ctx.strokePath()

    // Tiny camera pill / home indicator inside phone
    let indicatorW = phoneW * 0.34
    let indicatorY = phoneRect.minY + phoneH * 0.12
    ctx.move(to: CGPoint(x: phoneRect.midX - indicatorW * 0.5, y: indicatorY))
    ctx.addLine(to: CGPoint(x: phoneRect.midX + indicatorW * 0.5, y: indicatorY))
    ctx.setStrokeColor(cream)
    ctx.setLineWidth(max(1.2, size * 0.028))
    ctx.strokePath()

    // Circular transfer badge overlapping the right edge of the phone
    let badgeD = tileRect.width * 0.44
    let badgeX = phoneRect.maxX - badgeD * 0.32
    let badgeY = tileRect.midY - badgeD * 0.50
    let badgeRect = CGRect(x: badgeX, y: badgeY, width: badgeD, height: badgeD)

    // Coral knockout halo behind the badge so phone stroke separates cleanly
    let haloRect = badgeRect.insetBy(dx: -size * 0.022, dy: -size * 0.022)
    ctx.setFillColor(CGColor(srgbRed: 0.84, green: 0.35, blue: 0.21, alpha: 1.0))
    ctx.fillEllipse(in: haloRect)

    // Cream circular badge
    ctx.setFillColor(cream)
    ctx.fillEllipse(in: badgeRect)

    // Two opposing horizontal transfer arrows inside the cream circle (in rich terracotta)
    let arrowColor = CGColor(srgbRed: 0.80, green: 0.30, blue: 0.16, alpha: 1.0)
    let arrowStroke = max(1.4, size * 0.036)
    ctx.setStrokeColor(arrowColor)
    ctx.setLineWidth(arrowStroke)

    let cx = badgeRect.midX
    let cy = badgeRect.midY
    let halfLen = badgeD * 0.25
    let rowOffset = badgeD * 0.13
    let headSize = badgeD * 0.13

    // Top arrow pointing RIGHT (Phone -> Mac)
    let topY = cy + rowOffset
    ctx.move(to: CGPoint(x: cx - halfLen, y: topY))
    ctx.addLine(to: CGPoint(x: cx + halfLen, y: topY))
    ctx.move(to: CGPoint(x: cx + halfLen - headSize, y: topY + headSize))
    ctx.addLine(to: CGPoint(x: cx + halfLen, y: topY))
    ctx.addLine(to: CGPoint(x: cx + halfLen - headSize, y: topY - headSize))
    ctx.strokePath()

    // Bottom arrow pointing LEFT (Mac -> Phone)
    let botY = cy - rowOffset
    ctx.move(to: CGPoint(x: cx + halfLen, y: botY))
    ctx.addLine(to: CGPoint(x: cx - halfLen, y: botY))
    ctx.move(to: CGPoint(x: cx - halfLen + headSize, y: botY + headSize))
    ctx.addLine(to: CGPoint(x: cx - halfLen, y: botY))
    ctx.addLine(to: CGPoint(x: cx - halfLen + headSize, y: botY - headSize))
    ctx.strokePath()

    ctx.restoreGState()

    guard let cgImage = ctx.makeImage() else { return nil }
    let rep = NSBitmapImageRep(cgImage: cgImage)
    return rep.representation(using: .png, properties: [:])
}

let specs: [(name: String, pixels: Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024)
]

for spec in specs {
    guard let png = renderIcon(pixelSize: spec.pixels) else {
        fputs("Failed to render \(spec.name)\n", stderr)
        exit(1)
    }
    try png.write(to: iconsetDir.appendingPathComponent(spec.name))
}

let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconsetDir.path, "-o", outputICNS.path]
try iconutil.run()
iconutil.waitUntilExit()

if iconutil.terminationStatus != 0 {
    fputs("iconutil failed with status \(iconutil.terminationStatus)\n", stderr)
    exit(iconutil.terminationStatus)
}
