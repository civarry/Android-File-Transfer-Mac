// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "AndroidFileManager",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "AndroidFileManager", targets: ["AndroidFileManager"])
    ],
    targets: [
        .executableTarget(
            name: "AndroidFileManager",
            dependencies: [],
            path: "Sources/AndroidFileManager",
            resources: [
                .copy("Resources/adb")
            ]
        )
    ]
)
