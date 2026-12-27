import SwiftUI

struct SidebarView: View {
    let activeDevice: Device
    let authorizedDevices: [Device]
    let selectedPlace: PhonePlace?
    let onSelectDevice: (Device) -> Void
    let onDisconnectWireless: (Device) -> Void
    let onSelectPlace: (PhonePlace) -> Void
    let onOpenWireless: () -> Void
    let isQuickDropConnected: Bool
    let onOpenApps: () -> Void

    @State private var hoveredPlace: PhonePlace?
    @State private var isWirelessHovered = false
    @State private var isAppsHovered = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack(alignment: .top) {
            WarmTheme.sidebarBackground
                .ignoresSafeArea()

            WindowDragRegion()
                .frame(height: WarmTheme.titlebarSafeInset)

            VStack(alignment: .leading, spacing: 14) {
                // Reserve clean clearance below macOS traffic lights
                Spacer()
                    .frame(height: WarmTheme.titlebarSafeInset - 14)

                phoneCard

                VStack(alignment: .leading, spacing: 5) {
                    Text("PHONE FOLDERS")
                        .font(.system(size: 11, weight: .bold))
                        .tracking(0.5)
                        .foregroundColor(WarmTheme.inkTertiary)
                        .padding(.horizontal, 10)
                        .padding(.bottom, 2)

                    ForEach(PhonePlace.allCases) { place in
                        placeRow(place)
                    }
                }

                Spacer(minLength: 8)

                VStack(spacing: 4) {
                    wirelessFooterButton
                    appsFooterButton
                }
            }
            .padding(.horizontal, WarmTheme.sidebarPadding)
            .padding(.top, 14)
            .padding(.bottom, 14)
        }
        .frame(width: WarmTheme.sidebarWidth)
        .clipped()
    }

    private var phoneCard: some View {
        VStack(alignment: .leading, spacing: 9) {
            if authorizedDevices.count > 1 {
                Menu {
                    ForEach(authorizedDevices) { device in
                        Button {
                            onSelectDevice(device)
                        } label: {
                            HStack {
                                Text(device.displayName)
                                if device.id == activeDevice.id {
                                    Image(systemName: "checkmark")
                                }
                            }
                        }
                    }
                } label: {
                    phoneHeaderContent(showSwitcherChevron: true)
                }
                .menuStyle(.borderlessButton)
            } else {
                phoneHeaderContent(showSwitcherChevron: false)
            }

            storageBar
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 11)
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .fill(WarmTheme.cardBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .stroke(WarmTheme.border, lineWidth: 1)
        )
    }

    private func phoneHeaderContent(showSwitcherChevron: Bool) -> some View {
        HStack(alignment: .center, spacing: 9) {
            Circle()
                .fill(WarmTheme.teal)
                .frame(width: 8, height: 8)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(activeDevice.displayName)
                        .font(.system(size: 14, weight: .bold))
                        .foregroundColor(WarmTheme.inkPrimary)
                        .lineLimit(1)
                        .truncationMode(.tail)

                    if activeDevice.isWireless {
                        Image(systemName: "wifi")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundColor(WarmTheme.teal)
                            .help("Connected over Wi-Fi")
                    }
                }

                Text(activeDevice.storage?.summaryText ?? (activeDevice.isWireless ? "Connected over Wi-Fi" : "Connected by USB"))
                    .font(.system(size: 12).monospacedDigit())
                    .foregroundColor(WarmTheme.inkSecondary)
                    .lineLimit(1)
                    .contentTransition(.numericText())
            }

            Spacer(minLength: 0)

            if activeDevice.isWireless && !showSwitcherChevron {
                Button {
                    onDisconnectWireless(activeDevice)
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 13))
                        .foregroundColor(WarmTheme.inkTertiary)
                }
                .buttonStyle(.plain)
                .help("Disconnect Wi-Fi phone")
            }

            if showSwitcherChevron {
                Image(systemName: "chevron.up.chevron.down")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundColor(WarmTheme.inkTertiary)
            }
        }
        .contentShape(Rectangle())
    }

    private var storageBar: some View {
        GeometryReader { geo in
            let fraction = activeDevice.storage?.usageFraction ?? 0.0
            let fillColor = (activeDevice.storage?.isLowStorage == true) ? WarmTheme.accent : WarmTheme.teal

            ZStack(alignment: .leading) {
                Capsule()
                    .fill(WarmTheme.border)
                Capsule()
                    .fill(fillColor)
                    .frame(width: max(geo.size.width * fraction, fraction > 0 ? 6 : 0))
                    .animation(reduceMotion ? nil : .easeOut(duration: 0.25), value: fraction)
            }
        }
        .frame(height: 6)
    }

    private func placeRow(_ place: PhonePlace) -> some View {
        let isActive = selectedPlace == place
        let isHovered = hoveredPlace == place

        return Button {
            onSelectPlace(place)
        } label: {
            HStack(spacing: 9) {
                Image(systemName: place.systemImage)
                    .font(.system(size: 14, weight: isActive ? .semibold : .regular))
                    .foregroundColor(isActive ? WarmTheme.accent : WarmTheme.inkSecondary)
                    .frame(width: 18, alignment: .center)

                Text(place.title)
                    .font(.system(size: 13.5, weight: isActive ? .semibold : .medium))
                    .foregroundColor(isActive ? WarmTheme.accent : WarmTheme.inkPrimary)
                    .lineLimit(1)

                Spacer(minLength: 0)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8.5)
            .background(
                RoundedRectangle(cornerRadius: WarmTheme.buttonRadius, style: .continuous)
                    .fill(
                        isActive
                            ? WarmTheme.accentSoft
                            : (isHovered ? WarmTheme.cardHover : Color.clear)
                    )
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            hoveredPlace = hovering ? place : (hoveredPlace == place ? nil : hoveredPlace)
        }
    }

    private var wirelessFooterButton: some View {
        VStack(spacing: 0) {
            Rectangle()
                .fill(WarmTheme.border)
                .frame(height: 1)
                .padding(.bottom, 8)

            Button(action: onOpenWireless) {
                HStack(spacing: 7) {
                    Image(systemName: "qrcode")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(isWirelessHovered ? WarmTheme.accent : WarmTheme.inkSecondary)
                    Text("Wi-Fi QR & Drop")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundColor(WarmTheme.inkSecondary)

                    if isQuickDropConnected {
                        Circle()
                            .fill(WarmTheme.teal)
                            .frame(width: 6, height: 6)
                    }

                    Spacer()

                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(isWirelessHovered ? WarmTheme.inkPrimary : WarmTheme.inkSecondary)
                        .offset(x: isWirelessHovered && !reduceMotion ? 2 : 0)
                        .animation(.easeOut(duration: 0.14), value: isWirelessHovered)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(isWirelessHovered ? WarmTheme.cardHover : Color.clear)
                )
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .onHover { isWirelessHovered = $0 }
        }
    }

    private var appsFooterButton: some View {
        Button(action: onOpenApps) {
            HStack(spacing: 7) {
                Image(systemName: "shippingbox")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(isAppsHovered ? WarmTheme.accent : WarmTheme.inkSecondary)
                Text("Apps & APK Tools")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundColor(WarmTheme.inkSecondary)

                Spacer()

                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundColor(isAppsHovered ? WarmTheme.inkPrimary : WarmTheme.inkSecondary)
                    .offset(x: isAppsHovered && !reduceMotion ? 2 : 0)
                    .animation(.easeOut(duration: 0.14), value: isAppsHovered)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(isAppsHovered ? WarmTheme.cardHover : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isAppsHovered = $0 }
    }
}
