{ lib, python3, bitwarden-cli, bubblewrap, makeWrapper, openssh, qrencode, runCommand }:
let
  python = python3.withPackages (ps: [ ps.mcp ps.boto3 ps.cryptography ps.fido2 ]);
  src = lib.sourceFilesBySuffices ../vault [ ".py" ".js" ".html" ".css" ];
in
runCommand "codex-vault-0.3.0" {
  nativeBuildInputs = [ makeWrapper ];
  passthru.python = python;
} ''
  mkdir -p "$out/lib/vault" "$out/bin" "$out/share/systemd/user" "$out/share/systemd/system" "$out/share/sysusers.d"
  cp -r ${src}/. "$out/lib/vault/"
  cp ${./codex-vault.service} "$out/share/systemd/user/codex-vault.service"
  substitute ${./codex-vault-broker.service} "$out/share/systemd/system/codex-vault-broker.service" \
    --replace-fail @package@ "$out"
  substitute ${./codex-vault-relay.service} "$out/share/systemd/system/codex-vault-relay.service" \
    --replace-fail @package@ "$out"
  cp ${./codex-vault-broker.sysusers} "$out/share/sysusers.d/codex-vault-broker.conf"
  makeWrapper ${python}/bin/python3 "$out/bin/codex-vault" \
    --set PYTHONPATH "$out/lib" \
    --set CODEX_VAULT_COMMAND "$out/bin/codex-vault" \
    --prefix PATH : ${lib.makeBinPath [ bitwarden-cli bubblewrap openssh qrencode ]} \
    --add-flags "-m vault.cli"
  makeWrapper "$out/bin/codex-vault" "$out/bin/codex-vault-system" --add-flags "--system"
''
