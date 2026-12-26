{
  self,
  pkgs,
}: let
  inherit (pkgs) lib;
  inherit (pkgs.stdenv.hostPlatform) system;
  package = self.packages.${system}.t3os-anywhere;

  recipe = name: arguments:
    pkgs.runCommand "t3os-anywhere-${name}" {
      inherit (self.devShells.${system}.default) PYTHONPATH nativeBuildInputs;
    } ''
      cp -r ${self} source
      chmod -R u+w source
      cd source
      export HOME="$TMPDIR"
      just ${arguments}
      touch "$out"
    '';
in
  lib.mapAttrs recipe {
    format = "format-check";
    lint = "lint";
    unit-tests = "test --verbose";
  }
  // {
    package = pkgs.runCommand "t3os-anywhere-package" {nativeBuildInputs = [package];} ''
      t3os-anywhere --help | grep --fixed-strings build-kexec
      test "$(t3os-anywhere --version)" = "t3os-anywhere ${package.version}"
      for command in plan apply verify build-kexec build-image vm-test; do
        t3os-anywhere "$command" --help >/dev/null
      done
      installed=$(echo ${package}/lib/python*/site-packages/t3os_anywhere)
      diff --recursive --exclude=__pycache__ ${self}/src/t3os_anywhere "$installed"
      touch "$out"
    '';
  }
