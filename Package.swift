// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "ward",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "WardCore", targets: ["WardCore"]),
        .executable(name: "ward", targets: ["ward"]),
    ],
    targets: [
        .target(name: "WardCore"),
        .executableTarget(name: "ward", dependencies: ["WardCore"]),
        .testTarget(name: "WardCoreTests", dependencies: ["WardCore"], exclude: ["Fixtures"]),
    ]
)
