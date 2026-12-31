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

      devShells = forAllSystems (system:
        let
          pkgs = pkgsFor system;
          # Keep Apple's compiler, Swift and SDK together for the Touch ID bridge.
          mkShell = if pkgs.stdenv.hostPlatform.isDarwin then pkgs.mkShellNoCC else pkgs.mkShell;
        in
        {
          default = mkShell ({
            packages = with pkgs; [
              cargo
              clippy
              rustc
              rustfmt
            ] ++ lib.optionals stdenv.hostPlatform.isLinux [
              pkg-config
              dbus
              openssl
            ];
          } // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
            # Stripping proc-macro dylibs can misalign Mach-O LINKEDIT data.
            # Keep the CLI's release profile unchanged.
            CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP = "none";
          });
        });
    };
}
