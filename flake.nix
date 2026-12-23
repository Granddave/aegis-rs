{
  description = "Aegis 2FA Authenticator CLI and Rust library";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
    rust-overlay.url = "github:oxalica/rust-overlay";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      nixpkgs,
      rust-overlay,
      flake-utils,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        overlays = [ (import rust-overlay) ];
        pkgs = import nixpkgs {
          inherit system overlays;
        };
        inherit (pkgs) lib;

        rustToolchain = pkgs.rust-bin.stable.latest.default.override {
          extensions = [
            "rust-src"
            "rust-analyzer"
            "clippy"
            "rustfmt"
          ];
        };

        rustPlatform = pkgs.makeRustPlatform {
          cargo = rustToolchain;
          rustc = rustToolchain;
        };

        workspaceCargo = builtins.fromTOML (builtins.readFile ./Cargo.toml);

        aegis-rs = rustPlatform.buildRustPackage {
          pname = "aegis-rs";
          version = workspaceCargo.workspace.package.version;

          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./crates
              ./README.md
            ];
          };

          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "aegis-rs" ];
          cargoTestFlags = [ "--workspace" ];

          meta = {
            description = "Aegis compatible OTP generator for the CLI";
            homepage = "https://github.com/granddave/aegis-rs";
            license = lib.licenses.gpl3Plus;
            mainProgram = "aegis-rs";
          };
        };
      in
      {
        packages = {
          inherit aegis-rs;
          default = aegis-rs;
        };

        apps = {
          aegis-rs = flake-utils.lib.mkApp { drv = aegis-rs; };
          default = flake-utils.lib.mkApp { drv = aegis-rs; };
        };

        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            rustToolchain
            just
            cargo-release
          ];

          shellHook = ''
            echo "Rust version: $(rustc --version)"
          '';

          RUST_BACKTRACE = 1;
          RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
        };
      }
    );
}