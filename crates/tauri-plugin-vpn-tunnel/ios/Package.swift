// swift-tools-version:5.5

import PackageDescription

let package = Package(
  name: "tauri-plugin-vpn-tunnel",
  // Required by SwiftPM because the target ships localized resources (en.lproj, ru.lproj).
  defaultLocalization: "en",
  platforms: [
    .macOS(.v10_13),
    .iOS(.v15),
  ],
  products: [
    .library(
      name: "tauri-plugin-vpn-tunnel",
      type: .static,
      targets: ["tauri-plugin-vpn-tunnel"])
  ],
  dependencies: [
    .package(name: "Tauri", path: "../.tauri/tauri-api")
  ],
  targets: [
    .target(
      name: "tauri-plugin-vpn-tunnel",
      dependencies: [
        .byName(name: "Tauri")
      ],
      path: "Sources",
      resources: [
        .process("en.lproj"),
        .process("ru.lproj"),
      ],
      linkerSettings: [
        .linkedFramework("NetworkExtension")
      ])
  ]
)
