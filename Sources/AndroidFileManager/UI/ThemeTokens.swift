import AppKit
import SwiftUI

enum WarmTheme {
    // MARK: - Adaptive Color Tokens (Option A: Warm Places Finder)

    static let windowBackground = adaptive(light: 0xFAF9F7, dark: 0x17181C)
    static let sidebarBackground = adaptive(light: 0xF2EFEA, dark: 0x121317)
    static let cardBackground = adaptive(light: 0xFFFFFF, dark: 0x202228)
    static let cardHover = adaptive(light: 0xF5F2EC, dark: 0x282B33)
    static let border = adaptive(light: 0xE4DFD7, dark: 0x2C2F38)
    static let borderStrong = adaptive(light: 0xD2CCC1, dark: 0x3A3E4A)

    static let inkPrimary = adaptive(light: 0x17181C, dark: 0xF3F4F6)
    static let inkSecondary = adaptive(light: 0x555966, dark: 0xA5AAB8)
    static let inkTertiary = adaptive(light: 0x7A7F8E, dark: 0x767B8A)

    static let accent = adaptive(light: 0xD95D39, dark: 0xEE7754)
    static let accentPressed = adaptive(light: 0xC14D2B, dark: 0xDF6643)
    static let accentSoft = adaptive(
        light: NSColor(srgbRed: 0xFC / 255.0, green: 0xEC / 255.0, blue: 0xE7 / 255.0, alpha: 1),
        dark: NSColor(srgbRed: 238 / 255.0, green: 119 / 255.0, blue: 84 / 255.0, alpha: 0.16)
    )
    static let accentInk = adaptive(light: 0x9E381B, dark: 0xFFB49E)

    static let teal = adaptive(light: 0x1E7A5F, dark: 0x3ECF9E)
    static let tealSoft = adaptive(
        light: NSColor(srgbRed: 0xE5 / 255.0, green: 0xF4 / 255.0, blue: 0xEF / 255.0, alpha: 1),
        dark: NSColor(srgbRed: 62 / 255.0, green: 207 / 255.0, blue: 158 / 255.0, alpha: 0.15)
    )

    static let rowSelected = adaptive(
        light: NSColor(srgbRed: 0xFC / 255.0, green: 0xEE / 255.0, blue: 0xE9 / 255.0, alpha: 1),
        dark: NSColor(srgbRed: 238 / 255.0, green: 119 / 255.0, blue: 84 / 255.0, alpha: 0.15)
    )
    static let rowSelectedBorder = adaptive(
        light: NSColor(srgbRed: 0xE8 / 255.0, green: 0x96 / 255.0, blue: 0x7E / 255.0, alpha: 1),
        dark: NSColor(srgbRed: 238 / 255.0, green: 119 / 255.0, blue: 84 / 255.0, alpha: 0.55)
    )

    static let danger = adaptive(light: 0xC93535, dark: 0xF26464)
    static let dangerSoft = adaptive(
        light: NSColor(srgbRed: 0xFD / 255.0, green: 0xEC / 255.0, blue: 0xEC / 255.0, alpha: 1),
        dark: NSColor(srgbRed: 242 / 255.0, green: 100 / 255.0, blue: 100 / 255.0, alpha: 0.16)
    )

    static let selectionBarBackground = adaptive(light: 0x20222A, dark: 0x262933)
    static let selectionBarBorder = adaptive(
        light: NSColor(white: 1.0, alpha: 0.12),
        dark: NSColor(srgbRed: 0x3A / 255.0, green: 0x3E / 255.0, blue: 0x4A / 255.0, alpha: 1)
    )

    // MARK: - File Type Badge Palettes

    static func badgeColors(for kind: FileBadgeKind) -> (background: Color, foreground: Color) {
        switch kind {
        case .folder:
            return (
                adaptive(light: NSColor(srgbRed: 0xFE / 255.0, green: 0xF3 / 255.0, blue: 0xC7 / 255.0, alpha: 1),
                         dark: NSColor(srgbRed: 245 / 255.0, green: 158 / 255.0, blue: 11 / 255.0, alpha: 0.20)),
                adaptive(light: 0xB45309, dark: 0xFCD34D)
            )
        case .photo:
            return (
                adaptive(light: NSColor(srgbRed: 0xFD / 255.0, green: 0xE8 / 255.0, blue: 0xDF / 255.0, alpha: 1),
                         dark: NSColor(srgbRed: 238 / 255.0, green: 119 / 255.0, blue: 84 / 255.0, alpha: 0.22)),
                adaptive(light: 0xC44925, dark: 0xFFA288)
            )
        case .video:
            return (
                adaptive(light: NSColor(srgbRed: 0xE4 / 255.0, green: 0xEC / 255.0, blue: 0xFF / 255.0, alpha: 1),
                         dark: NSColor(srgbRed: 84 / 255.0, green: 132 / 255.0, blue: 255 / 255.0, alpha: 0.22)),
                adaptive(light: 0x2D5BD1, dark: 0x9BB8FF)
            )
        case .pdf:
            return (
                adaptive(light: NSColor(srgbRed: 0xFD / 255.0, green: 0xE8 / 255.0, blue: 0xE8 / 255.0, alpha: 1),
                         dark: NSColor(srgbRed: 239 / 255.0, green: 68 / 255.0, blue: 68 / 255.0, alpha: 0.22)),
                adaptive(light: 0xB91C1C, dark: 0xFCA5A5)
            )
        case .document:
            return (
                adaptive(light: NSColor(srgbRed: 0xE6 / 255.0, green: 0xEE / 255.0, blue: 0xF8 / 255.0, alpha: 1),
                         dark: NSColor(srgbRed: 96 / 255.0, green: 165 / 255.0, blue: 250 / 255.0, alpha: 0.20)),
                adaptive(light: 0x1D4ED8, dark: 0x93C5FD)
            )
        case .audio:
            return (
                adaptive(light: NSColor(srgbRed: 0xF1 / 255.0, green: 0xE8 / 255.0, blue: 0xFF / 255.0, alpha: 1),
                         dark: NSColor(srgbRed: 168 / 255.0, green: 85 / 255.0, blue: 247 / 255.0, alpha: 0.22)),
                adaptive(light: 0x7E22CE, dark: 0xD8B4FE)
            )
        case .archive:
            return (
                adaptive(light: NSColor(srgbRed: 0xED / 255.0, green: 0xEA / 255.0, blue: 0xE3 / 255.0, alpha: 1),
                         dark: NSColor(srgbRed: 156 / 255.0, green: 163 / 255.0, blue: 175 / 255.0, alpha: 0.20)),
                adaptive(light: 0x57534E, dark: 0xD1D5DB)
            )
        case .apk:
            return (tealSoft, teal)
        case .generic:
            return (
                adaptive(light: NSColor(srgbRed: 0xEE / 255.0, green: 0xEC / 255.0, blue: 0xE7 / 255.0, alpha: 1),
                         dark: NSColor(srgbRed: 148 / 255.0, green: 163 / 255.0, blue: 184 / 255.0, alpha: 0.18)),
                inkSecondary
            )
        }
    }

    // MARK: - Geometry & Spacing Constants

    static let sidebarWidth: CGFloat = 246
    static let titlebarSafeInset: CGFloat = 42
    static let sidebarPadding: CGFloat = 14
    static let panePadding: CGFloat = 20
    static let cardRadius: CGFloat = 11
    static let rowRadius: CGFloat = 10
    static let buttonRadius: CGFloat = 9
    static let smallButtonRadius: CGFloat = 7
    static let badgeRadius: CGFloat = 8
    static let controlHeight: CGFloat = 34
    static let rowHeight: CGFloat = 54

    // MARK: - Helpers

    private static func adaptive(light hexLight: UInt32, dark hexDark: UInt32) -> Color {
        adaptive(light: nsColor(hex: hexLight), dark: nsColor(hex: hexDark))
    }

    private static func adaptive(light: NSColor, dark: NSColor) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let match = appearance.bestMatch(from: [.darkAqua, .aqua])
            return match == .darkAqua ? dark : light
        })
    }

    private static func nsColor(hex: UInt32, alpha: CGFloat = 1.0) -> NSColor {
        let r = CGFloat((hex >> 16) & 0xFF) / 255.0
        let g = CGFloat((hex >> 8) & 0xFF) / 255.0
        let b = CGFloat(hex & 0xFF) / 255.0
        return NSColor(srgbRed: r, green: g, blue: b, alpha: alpha)
    }
}

// MARK: - Reusable Button Styles

struct WarmPrimaryButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var height: CGFloat = WarmTheme.controlHeight
    var horizontalPadding: CGFloat = 14

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13.5, weight: .semibold))
            .foregroundColor(.white)
            .padding(.horizontal, horizontalPadding)
            .frame(height: height)
            .background(
                RoundedRectangle(cornerRadius: WarmTheme.buttonRadius, style: .continuous)
                    .fill(configuration.isPressed ? WarmTheme.accentPressed : WarmTheme.accent)
            )
            .scaleEffect(!reduceMotion && configuration.isPressed ? 0.97 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

struct WarmSecondaryButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var height: CGFloat = WarmTheme.controlHeight
    var horizontalPadding: CGFloat = 13

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13.5, weight: .semibold))
            .foregroundColor(WarmTheme.inkPrimary)
            .padding(.horizontal, horizontalPadding)
            .frame(height: height)
            .background(
                RoundedRectangle(cornerRadius: WarmTheme.buttonRadius, style: .continuous)
                    .fill(configuration.isPressed ? WarmTheme.cardHover : WarmTheme.cardBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: WarmTheme.buttonRadius, style: .continuous)
                    .stroke(WarmTheme.borderStrong, lineWidth: 1)
            )
            .scaleEffect(!reduceMotion && configuration.isPressed ? 0.97 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

struct WarmRowActionButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isHovered = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundColor(WarmTheme.inkPrimary)
            .padding(.horizontal, 11)
            .frame(height: 29)
            .background(
                RoundedRectangle(cornerRadius: WarmTheme.smallButtonRadius, style: .continuous)
                    .fill(configuration.isPressed ? WarmTheme.accentSoft : (isHovered ? WarmTheme.cardHover : WarmTheme.windowBackground))
            )
            .overlay(
                RoundedRectangle(cornerRadius: WarmTheme.smallButtonRadius, style: .continuous)
                    .stroke(isHovered ? WarmTheme.accent.opacity(0.6) : WarmTheme.borderStrong, lineWidth: 1)
            )
            .scaleEffect(!reduceMotion && configuration.isPressed ? 0.96 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
            .onHover { hovering in
                isHovered = hovering
            }
    }
}

// MARK: - High-Craft Micro-Interaction Primitives

struct CheckmarkShape: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let w = rect.width
        let h = rect.height
        path.move(to: CGPoint(x: w * 0.22, y: h * 0.52))
        path.addLine(to: CGPoint(x: w * 0.42, y: h * 0.72))
        path.addLine(to: CGPoint(x: w * 0.78, y: h * 0.28))
        return path
    }
}

struct WarmCheckbox: View {
    let isChecked: Bool
    let action: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            ZStack {
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(isChecked ? WarmTheme.accent : WarmTheme.windowBackground)
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .stroke(
                                isChecked ? WarmTheme.accent : (isHovered ? WarmTheme.accent.opacity(0.75) : WarmTheme.borderStrong),
                                lineWidth: 1.5
                            )
                    )

                CheckmarkShape()
                    .trim(from: 0, to: isChecked ? 1 : 0)
                    .stroke(Color.white, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                    .frame(width: 12, height: 12)
                    .opacity(isChecked ? 1 : 0)
            }
            .frame(width: 19, height: 19)
            .scaleEffect(!reduceMotion && isChecked ? 1.0 : 0.98)
            .animation(
                reduceMotion ? .easeOut(duration: 0.1) : .spring(response: 0.22, dampingFraction: 0.76),
                value: isChecked
            )
            .padding(4)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
    }
}

struct AnimatedSuccessCheckCircle: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var drawn = false

    var size: CGFloat = 32

    var body: some View {
        ZStack {
            Circle()
                .fill(WarmTheme.tealSoft)
                .scaleEffect(drawn || reduceMotion ? 1.0 : 0.85)

            CheckmarkShape()
                .trim(from: 0, to: drawn || reduceMotion ? 1.0 : 0.0)
                .stroke(WarmTheme.teal, style: StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round))
                .frame(width: size * 0.56, height: size * 0.56)
        }
        .frame(width: size, height: size)
        .onAppear {
            guard !reduceMotion else {
                drawn = true
                return
            }
            withAnimation(.easeOut(duration: 0.24)) {
                drawn = true
            }
        }
    }
}

/// Bounded indeterminate progress bar using TimelineView and clamped cosine math
/// (no repeatForever offset animations that could overshoot track bounds).
struct BoundedIndeterminateBar: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isWindowVisible = true
    let startTime = Date()

    var body: some View {
        GeometryReader { geo in
            let trackWidth = max(geo.size.width, 1)
            let pillWidth = max(trackWidth * 0.32, 36)

            TimelineView(.animation(minimumInterval: 1.0 / 60.0, paused: reduceMotion || !isWindowVisible)) { context in
                let elapsed = context.date.timeIntervalSince(startTime)
                let phase = reduceMotion
                    ? 0.5
                    : min(max(0.5 - 0.5 * cos(elapsed * .pi / 1.15), 0.0), 1.0)
                let offsetX = phase * max(trackWidth - pillWidth, 0)

                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(WarmTheme.border)
                    Capsule()
                        .fill(WarmTheme.accent)
                        .frame(width: pillWidth)
                        .offset(x: offsetX)
                }
            }
        }
        .frame(height: 4)
        .clipped()
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didChangeOcclusionStateNotification)) { note in
            if let win = note.object as? NSWindow {
                isWindowVisible = win.occlusionState.contains(.visible)
            }
        }
    }
}

/// Horizontal damped shake effect for invalid input feedback.
struct ShakeEffect: GeometryEffect {
    var amount: CGFloat = 6
    var shakesPerUnit: CGFloat = 3
    var animatableData: CGFloat

    func effectValue(size: CGSize) -> ProjectionTransform {
        let translation = amount * sin(animatableData * .pi * shakesPerUnit) * (1 - min(animatableData, 1))
        return ProjectionTransform(CGAffineTransform(translationX: translation, y: 0))
    }
}

/// Invisible top drag area so the frameless hiddenTitleBar window drags smoothly like a native Finder window.
struct WindowDragRegion: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        DraggableAreaView()
    }

    func updateNSView(_ nsView: NSView, context: Context) {}

    private final class DraggableAreaView: NSView {
        override var mouseDownCanMoveWindow: Bool { true }
    }
}
