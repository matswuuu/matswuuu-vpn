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
          fileset = lib.fileset.difference (lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./crates
            ./configs
          ]) (lib.fileset.unions [
            (lib.fileset.maybeMissing ./crates/vpn-app/node_modules)
            (lib.fileset.maybeMissing ./crates/vpn-app/dist)
            # Mobile projects and build outputs: not part of desktop builds.
            (lib.fileset.maybeMissing ./crates/vpn-app/gen)
            # Cores fetched by scripts/fetch-cores.sh; the app package gets its own.
            (lib.fileset.maybeMissing ./crates/vpn-app/binaries)
            (lib.fileset.maybeMissing ./crates/tauri-plugin-vpn-tunnel/android/src/main/jniLibs)
            (lib.fileset.maybeMissing ./crates/tauri-plugin-vpn-tunnel/ios/Frameworks)
          ]);
        };
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          inherit (pkgs) lib;

          # sing-box-extended (https://github.com/shtorm-7/sing-box-extended), the sing-box
          # fork the app connects with: its static release build, at the version
          # scripts/fetch-cores.sh pins.
          sing-box-extended =
            let
              version = "1.14.10-extended-2.7.6";
              asset =
                {
                  x86_64-linux = {
                    arch = "amd64";
                    hash = "sha256-48sugqgBupXik/q4Q3r37lSbvtZ86pHonoMQrmB547M=";
                  };
                  aarch64-linux = {
                    arch = "arm64";
                    hash = "sha256-+H852lN34jEXJveN1mzDglAoxOTGbxFuMR1lcxtjbSk=";
                  };
                }
                .${pkgs.stdenv.hostPlatform.system};
            in
            pkgs.stdenvNoCC.mkDerivation {
              pname = "sing-box-extended";
              inherit version;
              src = pkgs.fetchurl {
                url = "https://github.com/shtorm-7/sing-box-extended/releases/download/v${version}/sing-box-${version}-linux-${asset.arch}.tar.gz";
                inherit (asset) hash;
              };
              installPhase = ''
                install -Dm755 sing-box $out/bin/sing-box
              '';
              meta = {
                description = "sing-box with extended features";
                homepage = "https://github.com/shtorm-7/sing-box-extended";
                license = lib.licenses.gpl3Plus;
                mainProgram = "sing-box";
                platforms = [
                  "x86_64-linux"
                  "aarch64-linux"
                ];
              };
            };

          # The app's AmneziaWG program for the desktop (a userspace tunnel served as SOCKS5),
          # from crates/tauri-plugin-vpn-tunnel/amneziawg, as scripts/fetch-cores.sh builds it.
          matswuuu-vpn-amneziawg =
            let
              dir = ./crates/tauri-plugin-vpn-tunnel/amneziawg;
            in
            pkgs.buildGoModule {
              pname = "matswuuu-vpn-amneziawg";
              inherit version;
              src = lib.fileset.toSource {
                root = dir;
                fileset = lib.fileset.unions [
                  (dir + "/go.mod")
                  (dir + "/go.sum")
                  (lib.fileset.fileFilter (f: f.hasExt "go") dir)
                ];
              };
              # Changes with go.sum: set lib.fakeHash, build, and take the hash nix reports.
              vendorHash = "sha256-lUH72OgtUF6KuR+laWI6F2LMO69xZHms1h/pTdbZKUk=";
              env.CGO_ENABLED = 0;
              ldflags = [
                "-s"
                "-w"
              ];
              postInstall = ''
                mv $out/bin/amneziawg $out/bin/matswuuu-vpn-amneziawg
              '';
              meta = {
                description = "AmneziaWG as a local SOCKS5 proxy, for matswuuu-vpn-app";
                license = lib.licenses.mit;
                mainProgram = "matswuuu-vpn-amneziawg";
                platforms = lib.platforms.linux;
              };
            };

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

          # The Tauri app: `cargo tauri build` builds the React frontend (crates/vpn-app/ui)
          # with npm, then the Rust binary, and installs the .deb bundle's contents (binary,
          # .desktop file, icons).
          matswuuu-vpn-app = pkgs.rustPlatform.buildRustPackage {
            pname = "matswuuu-vpn-app";
            inherit version;
            src = src lib;
            cargoLock.lockFile = ./Cargo.lock;
            buildAndTestSubdir = "crates/vpn-app";
            doCheck = false;

            # npm dependencies: one fetchurl per tarball (retried, cached on its own, no hash
            # to update), straight from package-lock.json. Optional packages built for other
            # platforms (TypeScript 7's, rolldown's, lightningcss's and the Tauri CLI's native
            # binaries) are left out: npm would skip them here anyway, and fetching all of
            # them adds ~200 MB of downloads.
            npmRoot = "crates/vpn-app";
            npmDeps =
              let
                packageLock = lib.importJSON ./crates/vpn-app/package-lock.json;
                platform = pkgs.stdenv.hostPlatform;
                npmOs = platform.parsed.kernel.name; # "linux"
                npmCpu =
                  {
                    x86_64 = "x64";
                    aarch64 = "arm64";
                  }
                  .${platform.parsed.cpu.name};
                npmLibc = if platform.isMusl then "musl" else "glibc";
                fits = field: value: module: !(module ? ${field}) || lib.elem value module.${field};
                foreign =
                  module:
                  (module.optional or false)
                  && !(fits "os" npmOs module && fits "cpu" npmCpu module && fits "libc" npmLibc module);
                dropped = lib.filterAttrs (_: foreign) packageLock.packages;
                droppedNames = map (path: lib.last (lib.splitString "node_modules/" path)) (
                  lib.attrNames dropped
                );
                kept = lib.mapAttrs (
                  _: module:
                  if module ? optionalDependencies then
                    module
                    // {
                      optionalDependencies = removeAttrs module.optionalDependencies droppedNames;
                    }
                  else
                    module
                ) (removeAttrs packageLock.packages (lib.attrNames dropped));
              in
              pkgs.importNpmLock {
                package = lib.importJSON ./crates/vpn-app/package.json;
                packageLock = packageLock // {
                  packages = kept;
                };
              };

            # "Connect" runs xray, sing-box and amneziawg, bundled next to the app's binary
            # (Tauri sidecars named matswuuu-vpn-<core>-<target>); here, nixpkgs' xray,
            # sing-box-extended's release build and the app's own amneziawg.
            preBuild = ''
              mkdir -p crates/vpn-app/binaries
              target=${pkgs.stdenv.hostPlatform.rust.rustcTarget}
              cp ${lib.getExe pkgs.xray} crates/vpn-app/binaries/matswuuu-vpn-xray-$target
              cp ${lib.getExe sing-box-extended} crates/vpn-app/binaries/matswuuu-vpn-sing-box-$target
              cp ${lib.getExe matswuuu-vpn-amneziawg} crates/vpn-app/binaries/matswuuu-vpn-amneziawg-$target
              chmod 755 crates/vpn-app/binaries/*
            '';

            nativeBuildInputs = with pkgs; [
              cargo-tauri.hook
              nodejs
              importNpmLock.npmConfigHook
              pkg-config
              wrapGAppsHook3
            ];
            buildInputs = with pkgs; [
              glib-networking
              webkitgtk_4_1
            ];

            meta = {
              description = "GUI for matswuuu-vpn";
              mainProgram = "matswuuu-vpn-app";
              platforms = lib.platforms.linux;
            };
          };
        in
        {
          inherit
            matswuuu-vpn
            matswuuu-vpn-app
            vpn-server
            sing-box-extended
            matswuuu-vpn-amneziawg
            ;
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
          program = nixpkgs.lib.getExe self.packages.${pkgs.stdenv.hostPlatform.system}.matswuuu-vpn;
        };
        gui = {
          type = "app";
          program = nixpkgs.lib.getExe self.packages.${pkgs.stdenv.hostPlatform.system}.matswuuu-vpn-app;
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.matswuuu-vpn-app ];
          packages = with pkgs; [
            # Picks the toolchain pinned in rust-toolchain.toml (newer than nixpkgs' rustc).
            rustup
            rust-analyzer
            # `cargo tauri dev` / `cargo tauri build`: the CLI from npm doesn't run on NixOS
            # (Android builds still need it: scripts/build-apk.sh points it at liblzma).
            cargo-tauri
            nodejs
            # AmneziaWG for the app (scripts/fetch-cores.sh, also --android).
            go
          ];
          # GTK's settings schemas, which the web view's GTK window looks up.
          shellHook = ''
            export XDG_DATA_DIRS="${pkgs.gsettings-desktop-schemas}/share/gsettings-schemas/${pkgs.gsettings-desktop-schemas.name}:${pkgs.gtk3}/share/gsettings-schemas/${pkgs.gtk3.name}:$XDG_DATA_DIRS"
          '';
        };
      });

      overlays.default = final: _prev: {
        inherit (self.packages.${final.stdenv.hostPlatform.system}) matswuuu-vpn matswuuu-vpn-app vpn-server;
      };
    };
}
