{
  description = "Holodi demo tools: PKCS #11 provider build, OpenSC and OpenSSL to exercise it";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-linux"
        "aarch64-linux"
      ];
      forEachSystem = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forEachSystem (pkgs: {
        default = pkgs.mkShell {
          packages = [
            # the provider (pkcs11/)
            pkgs.cargo
            pkgs.rustc
            pkgs.clippy
            pkgs.rustfmt
            pkgs.pkg-config
            pkgs.hidapi
            # what loads it: pkcs11-tool and pkcs11-spy know ML-DSA and SLH-DSA from 0.27
            pkgs.opensc
            # an independent verifier for the token's signatures (ML-DSA, SLH-DSA from 3.5)
            pkgs.openssl
            pkgs.just
            pkgs.python3
          ]
          ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
            # the hidapi crate builds its bundled hidraw backend and asks pkg-config for libudev
            pkgs.udev
            # `just p11-random` pipes through xxd, which macOS ships and a bare Linux does not
            pkgs.unixtools.xxd
          ];
        };
      });
    };
}
