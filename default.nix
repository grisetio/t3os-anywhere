{
  pkgs ? import <nixpkgs> {},
}: {
  t3os-anywhere = import ./nix/package.nix {inherit pkgs;};
}
