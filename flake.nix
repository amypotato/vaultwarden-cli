{
  description = "Nix packaging for vaultwarden-cli (prebuilt app-bin and from-source app-src)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # 26.05 is the last Nixpkgs release that evaluates on Intel Macs.
    nixpkgs-intel.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";
  };

  outputs = { self, nixpkgs, nixpkgs-intel }:
    let
      inherit (nixpkgs) lib;
      release = lib.importJSON ./nix/release.json;
      forAllSystems = lib.genAttrs (builtins.attrNames release.artifacts);
      pkgsFor = system:
        if system == "x86_64-darwin" then nixpkgs-intel.legacyPackages.${system}
        else nixpkgs.legacyPackages.${system};
      linuxSystems = [ "x86_64-linux" "aarch64-linux" ];
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = pkgsFor system;
          app-bin = pkgs.callPackage ./nix/binary.nix { };
        in
        {
          inherit app-bin;
          default = app-bin;
        } // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          app-src = pkgs.callPackage ./nix/source.nix { src = self; };
        });

      devShells = lib.genAttrs linuxSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          # Focused shell for hacking on the CLI: Rust toolchain plus the
          # native libraries the crate links against (dbus, openssl) so
          # `cargo build` works out of the box.
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              clippy
              rustc
              rustfmt
              pkg-config
              dbus
              openssl
            ];
          };
        });
    };
}
