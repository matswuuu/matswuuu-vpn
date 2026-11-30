{
  description = "matswuuu-vpn: CLI and GUI for managing Xray / sing-box / AmneziaWG servers";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;

      # Only what cargo needs: keeps `target/`, IDE files and scripts out of the store hash.
      src =
        lib:
        lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./crates
            ./configs
          ];
        };
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          inherit (pkgs) lib;

          # Libraries Slint/winit dlopen at runtime rather than link against.
          guiRuntimeLibs = with pkgs; [
            libGL
            libxkbcommon
            wayland
            fontconfig
            freetype
            libX11
            libXcursor
            libXi
            libXrandr
            libxcb
          ];

          matswuuu-vpn = pkgs.rustPlatform.buildRustPackage {
            pname = "matswuuu-vpn";
            inherit version;
            src = src lib;
            cargoLock.lockFile = ./Cargo.lock;

            cargoBuildFlags = [
              "-p"
              "vpn-cli"
            ];
            cargoTestFlags = [
              "-p"
              "vpn-cli"
            ];
            # Tests spawn local processes (`id`, `sh`, sshd); not reliable in the sandbox.
            doCheck = false;

            nativeBuildInputs = [ pkgs.makeWrapper ];
            postInstall = ''
              wrapProgram $out/bin/matswuuu-vpn \
                --suffix PATH : ${lib.makeBinPath [ pkgs.openssh ]}
            '';

            meta = {
              description = "Manage Xray, sing-box and AmneziaWG servers over SSH";
              mainProgram = "matswuuu-vpn";
              platforms = lib.platforms.linux;
            };
          };

          vpn-server = pkgs.rustPlatform.buildRustPackage {
            pname = "vpn-server";
            inherit version;
            src = src lib;
            cargoLock.lockFile = ./Cargo.lock;

            cargoBuildFlags = [
              "-p"
              "vpn-server"
            ];
            cargoTestFlags = [
              "-p"
              "vpn-server"
            ];
            doCheck = false;

            meta = {
              description = "Multi-user server for matswuuu-vpn: nodes, protocols, users and subscriptions";
              mainProgram = "vpn-server";
              platforms = lib.platforms.linux;
            };
          };

          matswuuu-vpn-app = pkgs.rustPlatform.buildRustPackage {
            pname = "matswuuu-vpn-app";
            inherit version;
            src = src lib;
            cargoLock.lockFile = ./Cargo.lock;

            cargoBuildFlags = [
              "-p"
              "vpn-app"
              "--bin"
              "matswuuu-vpn-app"
            ];
            doCheck = false;

            nativeBuildInputs = with pkgs; [
              pkg-config
              makeWrapper
              rustPlatform.bindgenHook
            ];
            buildInputs =
              guiRuntimeLibs
              ++ (with pkgs; [
                udev
                libinput
                libgbm
                libdrm
                seatd
              ]);

            postInstall = ''
              # The cdylib is only for Android packaging.
              rm -f $out/lib/libvpn_app.so
              rmdir $out/lib 2>/dev/null || true

              wrapProgram $out/bin/matswuuu-vpn-app \
                --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath guiRuntimeLibs} \
                --suffix PATH : ${lib.makeBinPath [ pkgs.openssh ]}

              install -Dm644 /dev/stdin $out/share/applications/matswuuu-vpn.desktop <<EOF
              [Desktop Entry]
              Type=Application
              Name=matswuuu-vpn
              Exec=$out/bin/matswuuu-vpn-app
              Categories=Network;Utility;
              Terminal=false
              EOF
            '';

            meta = {
              description = "GUI for matswuuu-vpn";
              mainProgram = "matswuuu-vpn-app";
              platforms = lib.platforms.linux;
            };
          };
        in
        {
          inherit matswuuu-vpn matswuuu-vpn-app vpn-server;
          default = pkgs.symlinkJoin {
            name = "matswuuu-vpn-${version}";
            paths = [
              matswuuu-vpn
              matswuuu-vpn-app
            ];
            meta.mainProgram = "matswuuu-vpn";
          };
        }
      );

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = nixpkgs.lib.getExe self.packages.${pkgs.system}.matswuuu-vpn;
        };
        gui = {
          type = "app";
          program = nixpkgs.lib.getExe self.packages.${pkgs.system}.matswuuu-vpn-app;
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.system}.matswuuu-vpn-app ];
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
          ];
          LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath (
            with pkgs;
            [
              libGL
              libxkbcommon
              wayland
              fontconfig
              libX11
              libXcursor
              libXi
              libXrandr
            ]
          );
        };
      });

      overlays.default = final: _prev: {
        inherit (self.packages.${final.system}) matswuuu-vpn matswuuu-vpn-app vpn-server;
      };
    };
}
