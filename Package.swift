// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "StegHide",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(name: "StegHideCore", targets: ["StegHideCore"]),
        .executable(name: "StegHideApp", targets: ["StegHideApp"])
    ],
    targets: [
        .target(
            name: "StegHideCore",
            path: "Sources/StegHideCore",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .executableTarget(
            name: "StegHideApp",
            dependencies: ["StegHideCore"],
            path: "Sources/StegHideApp",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .testTarget(
            name: "StegHideCoreTests",
            dependencies: ["StegHideCore"],
            path: "Tests/StegHideCoreTests",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        )
    ]
)
