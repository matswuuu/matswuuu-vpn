// The Packet Tunnel extension: routes all traffic into its utun and runs xray (LibXray) on it.
// The config comes from the app at start (TunnelPlugin.start); xray's `tun` inbound reads the
// utun through the fd in the `xray.tun.fd` environment variable. The extension's own sockets
// (xray's connection to the server) don't go through its tunnel.

import Foundation
import LibXray
import NetworkExtension

class PacketTunnelProvider: NEPacketTunnelProvider {
  struct Failure: LocalizedError {
    let message: String
    var errorDescription: String? { return message }
  }

  override func startTunnel(
    options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void
  ) {
    guard let config = options?["config"] as? String else {
      completionHandler(
        Failure(message: NSLocalizedString("Connect from the matswuuu-vpn app.", comment: ""))
      )
      return
    }
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
    let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
    ipv4.includedRoutes = [NEIPv4Route.default()]
    settings.ipv4Settings = ipv4
    let ipv6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [126])
    ipv6.includedRoutes = [NEIPv6Route.default()]
    settings.ipv6Settings = ipv6
    let dns = NEDNSSettings(servers: ["1.1.1.1"])
    dns.matchDomains = [""]
    settings.dnsSettings = dns
    settings.mtu = 1500

    setTunnelNetworkSettings(settings) { error in
      if let error = error {
        completionHandler(error)
        return
      }
      guard let fd = self.tunnelFileDescriptor else {
        completionHandler(Failure(message: "could not find the tunnel's file descriptor"))
        return
      }
      setenv("xray.tun.fd", String(fd), 1)
      setenv("XRAY_TUN_FD", String(fd), 1)
      do {
        try self.invoke("runXray", ["xrayJson": config])
        completionHandler(nil)
      } catch {
        completionHandler(error)
      }
    }
  }

  override func stopTunnel(
    with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
  ) {
    _ = try? invoke("stopXray", [:])
    completionHandler()
  }

  /// Call libXray's single entry point; throws its error.
  @discardableResult
  private func invoke(_ method: String, _ payload: [String: Any]) throws -> Any? {
    let request: [String: Any] = ["apiVersion": 3, "method": method, "payload": payload]
    let data = try JSONSerialization.data(withJSONObject: request)
    guard let text = String(data: data, encoding: .utf8) else {
      throw Failure(message: "bad request")
    }
    guard let response = text.withCString({ CGoInvoke(UnsafeMutablePointer(mutating: $0)) })
    else {
      throw Failure(message: "xray did not answer")
    }
    defer { CGoFree(response) }
    let answer = String(cString: response)
    guard let json = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as? [String: Any]
    else {
      throw Failure(message: "xray: \(answer)")
    }
    if json["success"] as? Bool != true {
      throw Failure(message: "xray: \(json["error"] as? String ?? answer)")
    }
    return json["data"]
  }

  /// The utun the system made for this tunnel (as in the Xray-core and WireGuard docs).
  private var tunnelFileDescriptor: Int32? {
    var buf = [CChar](repeating: 0, count: Int(IFNAMSIZ))
    let prefix = "utun".utf8CString.dropLast()
    return (0...1024).first { (fd: Int32) -> Bool in
      var len = socklen_t(buf.count)
      return getsockopt(fd, 2 /* SYSPROTO_CONTROL */, 2 /* UTUN_OPT_IFNAME */, &buf, &len) == 0
        && buf.starts(with: prefix)
    }
  }
}
