{pkgs}: let
  inherit (pkgs) lib;
  inherit (pkgs.stdenv.hostPlatform) isLinux;
  root = ../.;
  module = builtins.readFile ../src/t3os_anywhere/__init__.py;
  runtimePackages =
    [
      pkgs.curl
      pkgs.openssh_gssapi
    ]
    ++ lib.optionals isLinux [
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
in
  pkgs.python3Packages.buildPythonApplication {
    pname = "t3os-anywhere";
    version = lib.head (builtins.match ".*__version__ = \"([0-9.]+)\".*" module);
    pyproject = true;
    src = lib.fileset.toSource {
      inherit root;
      fileset = lib.fileset.unions [
        (lib.fileset.fileFilter (file: !lib.hasSuffix ".pyc" file.name) ../src)
        ../LICENSE
        ../README.md
        ../pyproject.toml
      ];
    };
    build-system = [pkgs.python3Packages.setuptools];
    makeWrapperArgs =
      [
        "--prefix"
        "PATH"
        ":"
        (lib.makeBinPath runtimePackages)
        "--set-default"
        "SSL_CERT_FILE"
        "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
      ]
      ++ lib.optionals isLinux [
        "--set-default"
        "T3OS_OVMF_DIR"
        "${pkgs.OVMF.fd}/FV"
      ];
    doCheck = false;
    pythonImportsCheck = ["t3os_anywhere.cli"];
    passthru = {inherit runtimePackages;};
    meta = {
      description = "Install t3os on a remote machine over SSH";
      homepage = "https://github.com/grisetio/t3os-anywhere";
      license = lib.licenses.mit;
      mainProgram = "t3os-anywhere";
      platforms = lib.platforms.linux ++ ["aarch64-darwin"];
    };
  }
