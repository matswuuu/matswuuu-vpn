# The service is named in the manifest; the plugin and its arguments are kept by Tauri's rules.
-keep class dev.matswuuu.vpn.tunnel.TunnelService { *; }
# Called over JNI from the Rust side (src/bridge.rs), which nothing here references.
-keep class dev.matswuuu.vpn.tunnel.TunnelBridge { *; }
