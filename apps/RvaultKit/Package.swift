// swift-tools-version: 6.0
// SPDX-License-Identifier: AGPL-3.0-or-later
import PackageDescription

let package = Package(
    name: "RvaultKit",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(name: "RvaultKit", targets: ["RvaultKit"]),
    ],
    targets: [
        .binaryTarget(name: "RvaultFFI", path: "../RvaultFFI.xcframework"),
        .target(
            name: "CRvaultFFI",
            dependencies: ["RvaultFFI"]
        ),
        .target(
            name: "RvaultKit",
            dependencies: ["CRvaultFFI"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(name: "RvaultKitTests", dependencies: ["RvaultKit"]),
    ]
)
