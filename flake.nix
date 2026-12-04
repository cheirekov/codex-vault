{
  description = "Installable Codex plugin for a self-hosted Vaultwarden account";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/0dc498bfe49baeb18b0f9891e800b53bb2603193";

  outputs = { self, nixpkgs, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forLinux = nixpkgs.lib.genAttrs systems;
    in {
      packages = forLinux (system: {
        default = nixpkgs.legacyPackages.${system}.callPackage ./nix/package.nix { };
      });
      checks = forLinux (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          package = self.packages.${system}.default;
        in {
          tests = pkgs.runCommand "codex-vault-tests" { nativeBuildInputs = [ package.python ]; } ''
            export PYTHONPATH=${package}/lib
            export PYTHONDONTWRITEBYTECODE=1
            python -m unittest discover -s ${./tests} -v
            ${package}/bin/codex-vault --help > "$out"
          '';
        });
    };
}
