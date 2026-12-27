import SwiftUI

struct ConnectionHelperView: View {
    let mode: HelperMode
    let isADBReady: Bool
    let isChecking: Bool
    let onCheckAgain: () -> Void

    @State private var showHelpSteps = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    enum HelperMode: Equatable {
        case unplugged
        case unauthorized
    }

    var body: some View {
        ZStack(alignment: .top) {
            WarmTheme.windowBackground
                .ignoresSafeArea()

            WindowDragRegion()
                .frame(height: WarmTheme.titlebarSafeInset)

            GeometryReader { geo in
                ScrollView {
                    VStack(spacing: 0) {
                        Spacer(minLength: 28)

                        VStack(alignment: .leading, spacing: 20) {
                            headerSection

                            if !isADBReady {
                                missingADBCard
                            } else {
                                stepsGrid
                                troubleshootDisclosure
                                footerBar
                            }
                        }
                        .padding(28)
                        .frame(maxWidth: 680)
                        .background(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .fill(WarmTheme.cardBackground)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .stroke(WarmTheme.border, lineWidth: 1)
                        )
                        .shadow(color: Color.black.opacity(0.05), radius: 18, x: 0, y: 6)

                        Spacer(minLength: 36)
                    }
                    .padding(.horizontal, 32)
                    .padding(.top, WarmTheme.titlebarSafeInset)
                    .frame(maxWidth: .infinity, minHeight: geo.size.height)
                }
            }
        }
        .onChange(of: mode) { _ in
            showHelpSteps = false
        }
    }

    private var headerSection: some View {
        HStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(mode == .unauthorized ? WarmTheme.accentSoft : WarmTheme.tealSoft)
                    .frame(width: 48, height: 48)

                Image(systemName: mode == .unauthorized ? "hand.tap.fill" : "cable.connector")
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundColor(mode == .unauthorized ? WarmTheme.accent : WarmTheme.teal)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text(mode == .unauthorized ? "Tap Allow on your phone" : "Connect your Android phone")
                    .font(.system(size: 21, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)

                Text(
                    mode == .unauthorized
                        ? "Your phone is plugged in and waiting for permission to share files with this Mac."
                        : "Plug your phone into this Mac with a USB cable to browse photos, videos, and files."
                )
                .font(.system(size: 13.5))
                .foregroundColor(WarmTheme.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var stepsGrid: some View {
        HStack(alignment: .top, spacing: 14) {
            if mode == .unauthorized {
                StepCard(
                    stepNumber: 1,
                    isDone: true,
                    isHighlighted: false,
                    title: "Cable plugged in",
                    description: "We see your phone connected by USB. Keep your phone screen unlocked."
                )

                StepCard(
                    stepNumber: 2,
                    isDone: false,
                    isHighlighted: true,
                    title: "Tap \"Allow\" on your phone screen",
                    description: "A popup appeared on your phone asking to allow this Mac. Tap Allow to open your files."
                )
            } else {
                StepCard(
                    stepNumber: 1,
                    isDone: false,
                    isHighlighted: true,
                    title: "Plug your Android phone into this Mac",
                    description: "Connect your phone directly to your Mac using a USB cable that transfers data."
                )

                StepCard(
                    stepNumber: 2,
                    isDone: false,
                    isHighlighted: false,
                    title: "Unlock your phone screen",
                    description: "Once plugged in and unlocked, your phone folders will open here automatically."
                )
            }
        }
    }

    private var troubleshootDisclosure: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(reduceMotion ? .easeOut(duration: 0.12) : .spring(response: 0.28, dampingFraction: 0.84)) {
                    showHelpSteps.toggle()
                }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "questionmark.circle")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(WarmTheme.inkSecondary)

                    Text(
                        mode == .unauthorized
                            ? "Don't see the popup on your phone?"
                            : "Phone plugged in, but nothing happening?"
                    )
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)

                    Spacer()

                    Image(systemName: "chevron.right")
                        .font(.system(size: 11.5, weight: .bold))
                        .foregroundColor(WarmTheme.inkTertiary)
                        .rotationEffect(.degrees(showHelpSteps ? 90 : 0))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 11)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if showHelpSteps {
                Divider()
                    .background(WarmTheme.border)
                    .padding(.horizontal, 14)

                VStack(alignment: .leading, spacing: 10) {
                    if mode == .unauthorized {
                        helpLine(number: "1", text: "Unlock your phone and look for an \"Allow USB debugging?\" message.")
                        helpLine(number: "2", text: "Check \"Always allow from this computer\" so you only have to tap Allow once.")
                        helpLine(number: "3", text: "If no popup appears, unplug the USB cable for 2 seconds and plug it back in.")
                    } else {
                        Text("Turn on USB file access once on your Android phone:")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundColor(WarmTheme.inkSecondary)
                            .padding(.bottom, 2)

                        helpLine(number: "1", text: "Open Settings on your phone and tap About Phone.")
                        helpLine(number: "2", text: "Tap Build Number 7 times until your phone says Developer Options is turned on.")
                        helpLine(number: "3", text: "Go back to Settings > System > Developer Options and turn on USB Debugging.")
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .fill(WarmTheme.windowBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .stroke(WarmTheme.border, lineWidth: 1)
        )
    }

    private func helpLine(number: String, text: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text(number)
                .font(.system(size: 11.5, weight: .bold).monospacedDigit())
                .foregroundColor(WarmTheme.accentInk)
                .frame(width: 20, height: 20)
                .background(Circle().fill(WarmTheme.accentSoft))

            Text(text)
                .font(.system(size: 13))
                .foregroundColor(WarmTheme.inkPrimary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var footerBar: some View {
        HStack(spacing: 12) {
            HStack(spacing: 8) {
                Circle()
                    .fill(mode == .unauthorized ? WarmTheme.accent : WarmTheme.teal)
                    .frame(width: 8, height: 8)

                Text(
                    isChecking
                        ? "Checking USB connection..."
                        : (mode == .unauthorized
                           ? "Waiting for you to tap Allow on your phone"
                           : "Listening for a USB phone automatically")
                )
                .font(.system(size: 12.5))
                .foregroundColor(WarmTheme.inkSecondary)
            }

            Spacer()

            Button(action: onCheckAgain) {
                HStack(spacing: 6) {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 12, weight: .semibold))
                    Text("Check Again")
                }
            }
            .buttonStyle(WarmSecondaryButtonStyle(height: 34, horizontalPadding: 14))
            .disabled(isChecking)
        }
        .padding(.top, 2)
    }

    private var missingADBCard: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 18))
                .foregroundColor(WarmTheme.danger)

            VStack(alignment: .leading, spacing: 4) {
                Text("Built-in connector missing")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)
                Text("Run ./build.sh in the project folder to bundle ADB with this app.")
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.inkSecondary)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .fill(WarmTheme.dangerSoft)
        )
    }
}

private struct StepCard: View {
    let stepNumber: Int
    let isDone: Bool
    let isHighlighted: Bool
    let title: String
    let description: String

    var body: some View {
        HStack(alignment: .top, spacing: 11) {
            ZStack {
                Circle()
                    .fill(isDone ? WarmTheme.teal : (isHighlighted ? WarmTheme.accent : WarmTheme.borderStrong))
                    .frame(width: 24, height: 24)

                if isDone {
                    CheckmarkShape()
                        .stroke(Color.white, style: StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round))
                        .frame(width: 12, height: 12)
                } else {
                    Text("\(stepNumber)")
                        .font(.system(size: 12, weight: .bold).monospacedDigit())
                        .foregroundColor(isHighlighted ? .white : WarmTheme.inkPrimary)
                }
            }
            .padding(.top, 1)

            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.system(size: 13.5, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .fixedSize(horizontal: false, vertical: true)

                Text(description)
                    .font(.system(size: 12.5))
                    .foregroundColor(WarmTheme.inkSecondary)
                    .lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, minHeight: 108, alignment: .topLeading)
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .fill(isHighlighted ? WarmTheme.rowSelected : WarmTheme.windowBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .stroke(isHighlighted ? WarmTheme.rowSelectedBorder : WarmTheme.border, lineWidth: 1)
        )
    }
}
