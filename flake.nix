{
  inputs = {
    flake-utils.url = "github:numtide/flake-utils";
    naersk.url = "github:nix-community/naersk";
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay.url = "github:oxalica/rust-overlay";
  };

  outputs =
    {
      self,
      flake-utils,
      naersk,
      nixpkgs,
      rust-overlay,
    }:
    # The tunnel engine is for Linux only.
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (
      system:
      let
        pkgs = (import nixpkgs) {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };

        cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
        pname = "globalprotect-openconnect-dw";
        version = cargoToml.workspace.package.version;

        toolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;

        naersk' = pkgs.callPackage naersk {
          cargo = toolchain;
          rustc = toolchain;
        };
      in
      {
        # For `nix build`. Builds the workspace's default members (gpservice,
        # the gpclient CLI, gpauth) straight from source. The graphical client
        # is a separate project (gp-client) and is not built here.
        #
        #   nix build github:techneut92/GlobalProtect-Service
        #   nix build   # local checkout
        packages.default = naersk'.buildPackage {
          inherit pname version;
          src = self;

          singleStep = true;

          buildInputs = [ pkgs.openssl ];

          nativeBuildInputs = with pkgs; [
            pkg-config
            autoPatchelfHook
          ];

          overrideMain =
            { ... }:
            {
              postPatch = ''
                substituteInPlace crates/gpst/src/programs.rs \
                  --replace-fail /usr/libexec/gpclient/vpnc-script $out/libexec/gpclient/vpnc-script \
                  --replace-fail /usr/libexec/gpclient/hipreport.sh $out/libexec/gpclient/hipreport.sh

                substituteInPlace crates/common/src/constants.rs \
                  --replace-fail /usr/bin/gpclient $out/bin/gpclient \
                  --replace-fail /usr/bin/gpauth $out/bin/gpauth
              '';
            };

          postInstall = ''
            cp -r packaging/files/usr/share $out/share
            cp -r packaging/files/usr/libexec $out/libexec

            # Point the SSO-callback handler at the store gpclient.
            substituteInPlace $out/share/applications/gpclient.desktop \
              --replace-fail /usr/bin/gpclient $out/bin/gpclient

            substituteInPlace $out/libexec/gpclient/hipreport.sh \
              --replace-fail /usr/bin/gpclient $out/bin/gpclient
          '';
        };

        apps.default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/gpclient";
        };

        # For `nix develop`: not fully set up yet
        devShell = pkgs.mkShell {
          nativeBuildInputs = with pkgs; [
            rustc
            cargo
          ];
        };
      }
    );
}
