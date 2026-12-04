# Codex Vault

Codex Vault uses a self-hosted Vaultwarden account for AWS reads and SSH
service status in Linux Codex Desktop. It uses the official Bitwarden CLI.
Approve a 30-, 60-, or 90-minute window with a FIDO2 security key when a
Codex task needs Vault. The window applies across chats in the same running
Desktop instance. The existing Bitwarden browser and mobile apps continue
to connect to Vaultwarden directly.

## Requirements

Use Linux with a systemd user session, Nix with flakes enabled, and a
trusted HTTPS origin for Vaultwarden. The launcher recognizes the Desktop
executable at `/usr/lib/chatgpt/ChatGPT` and its bundled
`resources/codex`. For another installation layout, set both absolute
paths in a user-service drop-in with `CODEX_VAULT_DESKTOP_APP` and
`CODEX_VAULT_DESKTOP_CODEX`. The user chooses these paths. The executable
and process ancestry checks guard which Desktop instance can use an
approved window.

Use a FIDO2 key and browser that support WebAuthn PRF. A modern Chromium
browser is a good starting point. For SSH, the host must already have a
verified host key in `known_hosts`. SSH operation
also requires working unprivileged user namespaces for Bubblewrap.

## Install and connect

From a checkout of this repository, install the pinned runtime in its
dedicated user profile:

```bash
profile="$HOME/.local/share/codex-vault/profile"
mkdir -p "$(dirname "$profile")"
nix profile add --profile "$profile" "path:$PWD"
"$profile/bin/codex-vault" setup
```

Open the **Connect Vault** link from the terminal in a browser on the
same host and enter the Vaultwarden HTTPS address. Then return to the
terminal to sign in with the Bitwarden CLI. Enter the master password
only in that interactive terminal. Open the enrollment link shown next
and confirm with the physical security key. `setup --server
https://vault.example.org` also accepts the address directly.

```bash
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
install -Dm0644 "$profile/share/systemd/user/codex-vault.service" "$unit_dir/codex-vault.service"
systemctl --user daemon-reload
systemctl --user enable --now codex-vault.service
```

In Codex Desktop, choose **Add plugin marketplace**, point it at this
checkout or its Git repository, and install **Codex Vault**. Start a new
Desktop chat so it picks up the installed skills and MCP tools.
The CLI can install the same package for the Desktop client that uses
its Codex configuration:

```bash
codex plugin marketplace add "$PWD"
codex plugin add codex-vault@codex-vault
```

Ask Codex to check Vault status. A task that needs Vault returns an
approval link when locked. Open it on the Desktop, choose a duration
and confirm. Subsequent requests in that Desktop instance use the same
window. The following commands request a link, inspect the window or
lock the same Desktop from a terminal:

```bash
"$profile/bin/codex-vault" desktop-unlock
"$profile/bin/codex-vault" desktop-status
"$profile/bin/codex-vault" desktop-lock
```

## Connect technical entries

Store these technical records in actual Bitwarden folders named
`Work/AWS`, `Personal/AWS`, `Work/SSH` or `Personal/SSH`. Nested folders
must have these paths. All eligible technical entries are discoverable
after approval. An optional `collections` list in the local
`production/policy.json` can enable explicitly selected collections for
the connected account.

- **Static AWS.** Create a Login named `aws-example-dev`. Use username and
  password for the IAM access key ID and secret key. Add `principal_arn`
  with the expected IAM user ARN and `region` with its AWS region. Codex
  can search for `example-dev` on its next unlock.
- **AWS jump role.** An existing Vault-backed `credential_process` profile
  can provide route metadata. The broker reads the item name, target role,
  MFA serial and region from that profile without executing its helper.
  Add an entry like [the example](examples/aws.json.example) to
  `production/aws.json` with the profile name and exact expected role ARN.
  Apply registry or policy changes with
  `systemctl --user restart codex-vault.service`. A landing Login can hold
  its MFA seed in the Bitwarden authenticator field when this is permitted
  by the AWS account owner.
- **SSH.** Create a Secure Note named `ssh-example-host` with the key in
  Notes. Add text fields `host` for the searchable alias, `hostname`
  for the server DNS name or IPv4 address, and `username` for the SSH
  user. Add `port` if you use a port other than 22. The broker connects
  directly with the verified key in `known_hosts` and checks a named
  systemd unit. Existing proxy/jump targets and keys that require a
  passphrase use their existing interactive workflow.

Codex can resolve names, check the AWS account and principal, run
supported S3, RDS and ECS reads, and check SSH service status. The
[supported AWS requests](vault/aws_read.py) are listed in code. The
broker verifies the caller with AWS STS and requires the expected
account as bucket owner for supported bucket-specific calls.

## Optional phone approval

If a phone has a private network route to the **Desktop host**, place a
copy of [the example](examples/mobile.json.example) at
`production/mobile.json` in the local state directory. Set the private
HTTPS address, bind address, allowed networks, and paths to the TLS files.
The private key file must be accessible only to its owner. Run
`codex-vault desktop-enroll --mobile` from the Desktop terminal and open
the printed link on the phone to register a PRF-capable passkey. The running
broker picks up the enrolled listener. For remotely controlled chats, verify
separately that the phone can reach this HTTPS address.

## Local state and endpoint changes

State is in `${XDG_CONFIG_HOME:-$HOME/.config}/codex-vault/production/`.
Keep it private. Bitwarden CLI maintains its own sign-in cache there.
The master password is sealed with the enrolled key's WebAuthn PRF
output and bound to the Vault origin and account ID. The broker holds
the unlock token and AWS credentials in memory during the window.
The MCP tools return operational results rather than raw keys, TOTP
seeds, tokens, or arbitrary decrypted Vault records.

The broker and Desktop run as your Linux user. Socket checks and
process ownership checks gate normal access. A compromised process
running with the same user's full privileges, a compromised browser,
or root is outside that protection. Use a Vault account with only the
technical entries needed by Codex if your threat model requires that
separation.

If Vault moves and keeps the same HTTPS origin, the plugin can connect
after the DNS and TLS cutover. If the origin changes, stop the service,
move `production/` aside with its existing permissions, run
`codex-vault setup` with the replacement origin and enroll again.
Restore selected non-secret routing settings from the previous policy
or registry and start the service. Keeping the prior directory and
origin available gives you a rollback path.

For a cutover from a manually configured `vault-desktop` server, complete
the new runtime setup first. At cutover, disable the old MCP entry with
the same name, then enable the plugin in Desktop. Keep the previous
service and configuration available for rollback.

The first release targets a self-hosted Vaultwarden deployment and
Linux Desktop. Bitwarden Cloud login, standalone CLI Vault access, and
approval from a phone without a route to the Desktop host are outside
the tested release scope.

## Verify the package

```bash
nix flake check
```

The automated checks use synthetic Vault items and AWS responses. A
live acceptance test requires local enrollment and a read against a
Vaultwarden account you control.
