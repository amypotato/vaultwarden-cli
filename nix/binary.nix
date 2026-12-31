{ lib
, fetchurl
, stdenv
, stdenvNoCC
, autoPatchelfHook
, glibc
}:

let
  release = lib.importJSON ./release.json;
  artifact = release.artifacts.${stdenv.hostPlatform.system};
  homepage = "https://github.com/${release.repository}";
  isLinux = stdenv.hostPlatform.isLinux;
in
stdenvNoCC.mkDerivation {
  pname = "vaultwarden-cli";
  inherit (release) version;

  src = fetchurl {
    url = "${homepage}/releases/download/v${release.version}/vaultwarden-cli-${artifact.target}.tar.gz";
    inherit (artifact) hash;
  };

  # Release archives contain a single executable at the root.
  sourceRoot = ".";
  installPhase = ''
    runHook preInstall
    install -Dm755 vaultwarden-cli "$out/bin/vaultwarden-cli"
    runHook postInstall
  '';

  # Patch ELF dependencies on Linux. Preserve the signed Mach-O bytes on macOS.
  nativeBuildInputs = lib.optionals isLinux [ autoPatchelfHook ];
  buildInputs = lib.optionals isLinux [ glibc stdenv.cc.cc.lib ];
  dontFixup = stdenv.hostPlatform.isDarwin;

  meta = {
    inherit homepage;
    description = "CLI client for Vaultwarden (prebuilt release)";
    license = lib.licenses.mit;
    mainProgram = "vaultwarden-cli";
    platforms = builtins.attrNames release.artifacts;
  };
}
