// No console window behind the GUI on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

fn main() {
    // The same binary, started with administrator rights, keeps a VPN connection up.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(vpn_app::HELPER_ARG) {
        std::process::exit(vpn_app::tunnel_helper(&args[2..]));
    }
    #[cfg(windows)]
    if vpn_app::install_pending_update() {
        return;
    }
    vpn_app::run();
}
