{
  lib,
  rustPlatform,
}:
let
  workspaceCargo = builtins.fromTOML (builtins.readFile ./Cargo.toml);
in
rustPlatform.buildRustPackage {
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
}
