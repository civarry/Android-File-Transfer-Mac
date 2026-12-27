// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Swoop",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "Swoop", targets: ["Swoop"])
    ],
    targets: [
        .executableTarget(
            name: "Swoop",
            dependencies: [],
            path: "Sources/Swoop",
            resources: [
                .copy("Resources/adb")
            ]
        )
    ]
)
