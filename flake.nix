{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = {nixpkgs, ...}: let
    systems = ["aarch64-darwin" "x86_64-linux" "aarch64-linux"];
    forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    runtimePackagesFor = pkgs:
      [
        pkgs.curl
        pkgs.openssh_gssapi
      ]
      ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
        pkgs.bash
        pkgs.btrfs-progs
        pkgs.busybox
        pkgs.coreutils
        pkgs.cpio
        pkgs.diffutils
        pkgs.dosfstools
        pkgs.dropbear
        pkgs.e2fsprogs
        pkgs.findutils
        pkgs.glibc.bin
        pkgs.gnutar
        pkgs.gptfdisk
        pkgs.jq
        pkgs.kexec-tools
        pkgs.lvm2
        pkgs.mtools
        pkgs.passt
        pkgs.qemu_kvm
        pkgs.rsync
        pkgs.squashfsTools
        pkgs.util-linux
        pkgs.xfsprogs
        pkgs.zstd
      ];
  in {
    packages = forAllSystems (pkgs: {
      default = pkgs.python3Packages.buildPythonApplication {
        pname = "t3os-anywhere";
        version = "0.1.0";
        pyproject = true;
        src = ./.;
        build-system = [pkgs.python3Packages.setuptools];
        makeWrapperArgs =
          [
            "--prefix"
            "PATH"
            ":"
            (pkgs.lib.makeBinPath (runtimePackagesFor pkgs))
            "--set-default"
            "SSL_CERT_FILE"
            "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
          ]
          ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
            "--set-default"
            "T3OS_OVMF_DIR"
            "${pkgs.OVMF.fd}/FV"
          ];
        doCheck = false;
      };
    });

    devShells = forAllSystems (pkgs: let
      basePackages = [
        pkgs.actionlint
        pkgs.alejandra
        pkgs.just
        pkgs.openssh_gssapi
        pkgs.python3
        pkgs.ruff
        pkgs.shellcheck
        pkgs.shfmt
      ];
      vmPackages =
        (runtimePackagesFor pkgs)
        ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
          pkgs.OVMF
        ];
    in {
      default = pkgs.mkShell {
        packages = basePackages;
        PYTHONPATH = "src";
      };
      vm = pkgs.mkShell {
        packages = basePackages ++ vmPackages;
        PYTHONPATH = "src";
      };
    });
  };
}
