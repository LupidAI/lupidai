// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentumSDK",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
    ],
    products: [
        .library(name: "AgentumSDK", targets: ["AgentumSDK"]),
    ],
    targets: [
        .target(
            name: "AgentumSDK",
            path: "Sources/AgentumSDK"
        ),
        .testTarget(
            name: "AgentumSDKTests",
            dependencies: ["AgentumSDK"],
            path: "Tests/AgentumSDKTests"
        ),
    ]
)
