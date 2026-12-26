{
  description = "Install t3os on a remote machine over SSH";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["aarch64-darwin" "x86_64-linux" "aarch64-linux"];
    forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
  in {
    packages = forAllSystems (pkgs: let
      inherit (import ./default.nix {inherit pkgs;}) t3os-anywhere;
    in {
      inherit t3os-anywhere;
      default = t3os-anywhere;
    });

    devShells = forAllSystems (pkgs: let
      inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) t3os-anywhere;
      basePackages =
        [
          pkgs.actionlint
          pkgs.alejandra
          pkgs.cpio
          pkgs.deadnix
          pkgs.git
          pkgs.jq
          pkgs.just
          pkgs.openssh_gssapi
          pkgs.python3
          pkgs.rsync
          pkgs.ruff
          pkgs.shellcheck
          pkgs.shfmt
        ]
        ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
          pkgs.util-linux
        ];
      vmPackages =
        t3os-anywhere.runtimePackages
        ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
          pkgs.OVMF
        ];
    in {
      default = pkgs.mkShell {
        packages = basePackages;
        PYTHONPATH = "src:scripts";
      };
      vm = pkgs.mkShell {
        packages = basePackages ++ vmPackages;
        PYTHONPATH = "src:scripts";
      };
    });

    checks = forAllSystems (pkgs: import ./nix/checks.nix {inherit self pkgs;});
  };
}
