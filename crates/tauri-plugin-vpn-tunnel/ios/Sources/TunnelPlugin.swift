// The app's side of the VPN on iOS: saves the VPN configuration of the Packet Tunnel
// extension (bundle id: the app's + ".PacketTunnel", see scripts/ios-tunnel.sh) and starts and
// stops it. The extension runs xray with the config handed over at start.

import NetworkExtension
import SwiftRs
import Tauri
import UIKit
import WebKit

struct StartArgs: Decodable {
  let session: String
  let config: String?
  let server: String?
}

struct Prepared: Encodable {
  let granted: Bool
  let nativeLibraryDir: String?
}

struct Started: Encodable {
  let fd: Int32?
}

struct Status: Encodable {
  let state: String
  let error: String?
}

class TunnelPlugin: Plugin {
  /// The VPN's name in the system settings, and its server when none is given.
  private let appName = "matswuuu-vpn"
  private let extensionBundle = (Bundle.main.bundleIdentifier ?? "dev.matswuuu.vpn") + ".PacketTunnel"

  private func tr(_ key: String) -> String {
    return NSLocalizedString(key, tableName: nil, bundle: Bundle(for: TunnelPlugin.self), value: "", comment: "")
  }

  private func loadFailed(_ error: Error?) -> String {
    return String(format: tr("could not load the VPN configuration: %@"), error?.localizedDescription ?? "?")
  }

  /// The app's saved VPN configuration, or a new one.
  private func manager(_ done: @escaping (NETunnelProviderManager?, Error?) -> Void) {
    NETunnelProviderManager.loadAllFromPreferences { managers, error in
      if let error = error {
        done(nil, error)
        return
      }
      let bundle = self.extensionBundle
      let mine = managers?.first {
        ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == bundle
      }
      done(mine ?? NETunnelProviderManager(), nil)
    }
  }

  /// iOS asks about adding the VPN configuration when it is first saved, in `start`.
  @objc public func prepare(_ invoke: Invoke) {
    invoke.resolve(Prepared(granted: true, nativeLibraryDir: nil))
  }

  @objc public func start(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(StartArgs.self)
    guard let config = args.config else {
      invoke.reject(tr("no config to run"))
      return
    }
    manager { manager, error in
      guard let manager = manager else {
        invoke.reject(self.loadFailed(error))
        return
      }
      let proto = NETunnelProviderProtocol()
      proto.providerBundleIdentifier = self.extensionBundle
      proto.serverAddress = args.server ?? self.appName
      manager.protocolConfiguration = proto
      manager.localizedDescription = self.appName
      manager.isEnabled = true
      manager.saveToPreferences { error in
        if let error = error {
          invoke.reject(
            String(format: self.tr("could not save the VPN configuration: %@"), error.localizedDescription))
          return
        }
        // Saving invalidates the connection object until reloaded.
        manager.loadFromPreferences { error in
          if let error = error {
            invoke.reject(self.loadFailed(error))
            return
          }
          do {
            try manager.connection.startVPNTunnel(options: [
              "config": config as NSString,
              "session": args.session as NSString,
            ])
            invoke.resolve(Started(fd: nil))
          } catch {
            invoke.reject(String(format: self.tr("could not start the VPN: %@"), error.localizedDescription))
          }
        }
      }
    }
  }

  @objc public func stop(_ invoke: Invoke) {
    manager { manager, _ in
      manager?.connection.stopVPNTunnel()
      invoke.resolve()
    }
  }

  @objc public func status(_ invoke: Invoke) {
    manager { manager, _ in
      guard let connection = manager?.connection else {
        invoke.resolve(Status(state: "disconnected", error: nil))
        return
      }
      let state: String
      switch connection.status {
      case .connecting, .reasserting: state = "connecting"
      case .connected: state = "connected"
      case .disconnecting: state = "disconnecting"
      case .invalid: state = "invalid"
      default: state = "disconnected"
      }
      if connection.status == .disconnected, #available(iOS 16.0, *) {
        connection.fetchLastDisconnectError { error in
          invoke.resolve(Status(state: state, error: error?.localizedDescription))
        }
      } else {
        invoke.resolve(Status(state: state, error: nil))
      }
    }
  }
}

@_cdecl("init_plugin_vpn_tunnel")
func initPlugin() -> Plugin {
  return TunnelPlugin()
}
