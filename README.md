# Codex Vault

Codex Vault uses a self-hosted Vaultwarden account for AWS operations and SSH
service status in Linux Codex Desktop and CLI. It uses the official Bitwarden CLI.
Approve a 30-, 60-, or 90-minute window with a FIDO2 security key in the
Desktop browser or a master password and authenticator code in your own
CLI terminal. The window applies across chats in the same running Desktop
instance or to one launch of the CLI.
The existing Bitwarden browser and mobile apps continue
to connect to Vaultwarden directly.

## Requirements

Use Linux with a private user runtime directory, Nix with flakes enabled,
and a trusted HTTPS origin for Vaultwarden. Desktop uses a systemd user
session. The launcher recognizes the Desktop
executable at `/usr/lib/chatgpt/ChatGPT` and its bundled
`resources/codex`. For another installation layout, set both absolute
paths in a user-service drop-in with `CODEX_VAULT_DESKTOP_APP` and
`CODEX_VAULT_DESKTOP_CODEX`. The user chooses these paths. The executable
and process ancestry checks guard which Desktop instance can use an
approved window.

For security-key approval, use a FIDO2 key and browser that support
WebAuthn PRF. A modern Chromium browser is a good starting point. For
SSH service checks, the host must already have a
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

## Run Codex CLI

Install the same marketplace plugin in the Codex configuration used by
the CLI. For a production CLI, run the broker as a system service with a
dedicated Linux account. Complete the Bitwarden setup and TOTP enrollment
below first. Close any running Vault-enabled CLI instances, then run:

```bash
package=$(nix build --no-link --print-out-paths "path:$PWD")
sudo "$package/bin/codex-vault" system-install --operator "$(id -un)"
/usr/local/bin/codex-vault-system run -- codex
```

The installer imports the existing Bitwarden CLI cache, encrypted TOTP
enrollment, replay state, and routing settings. The system service keeps
them under `/var/lib/codex-vault-system` with private permissions. It copies
verified SSH host key metadata and derives route metadata from AWS config.
It enables the service at boot and preserves imported state on upgrades.
After installation, keep the production CLI routing and policy files in
that directory under administrative control. The Desktop broker keeps
its existing browser flow and its own state.

The first Vault-backed task returns a terminal command for the current
launch. Leave Codex open. Run the returned command in another terminal
on the same host, then enter the master password and authenticator code
at the hidden prompts:

```bash
/usr/local/bin/codex-vault-system unlock --session cv-example --minutes 30
```

Use the real session ID from Codex. Set `--minutes` to 30, 60, or 90.
One approval covers the eligible AWS and SSH entries for this launch.
A separate launch starts locked even on the same host. Closing Codex
ends its window. Before prompting, the system launcher checks the
protected Unix socket and the broker's kernel-reported UID. It checks
the same broker PID and start time again before sending credentials.
Restarting the broker closes all its windows. Use the root-installed
launcher path from your own trusted terminal. Processes inside the
approved Codex process tree can use that instance's window. A compromised
terminal or privileged process is outside this protection.

### TOTP and SSH

On a host with an existing Vault connection, enroll a CLI authenticator
from your interactive terminal. Scan the QR code in a phone authenticator
and confirm with the displayed code. Use a separate account label for
each enrolled host. The QR code contains the TOTP seed.

```bash
codex-vault enroll-totp
```

For a new headless host, use `codex-vault setup --server
https://vault.example.org --totp` to connect the account and enroll the
authenticator in one setup flow. The TOTP seed is encrypted locally
under a password-derived key. A code can be used once across all CLI
launches of the same broker on this host. Failed attempts are rate-limited.
After a system migration use the system launcher for CLI access.

When Codex CLI runs over SSH, keep its session open and run the returned
unlock command in a second interactive SSH terminal on the same host.
The remote CLI uses its own Vault account cache, policy, and AWS/SSH
routes. The approval works with the two SSH terminals and the phone
authenticator.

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

## AWS scope and operator approval

`vault_aws_call` executes one operation exposed by the installed AWS SDK
with the selected profile's IAM permissions. Supply the service, SDK or
AWS API operation name, region and JSON parameters. The broker verifies
the account and principal with AWS STS and uses the selected account as
the default expected S3 bucket owner where the operation accepts that
parameter. It applies the existing per-instance Vault window.

Codex and its subagents perform reads within the operator's requested
scope. Before a change or an operation with other side effects, they
present the exact operation, target account, region, resources and
effect, then wait for explicit operator approval. One approval can cover
a concrete multi-step plan. The broker does not enforce this workflow or
classify the AWS operations. An unlocked caller that can use the broker
can exercise the selected profile's IAM permissions. Treat a profile
with administrator access accordingly.

Responses keep native cursors for pagination. The compatibility tool
`vault_aws_read` can still paginate reads. For S3 versions, keep both
`KeyMarker` and `VersionIdMarker` from the last truncated page. Auth
material marked sensitive by the SDK and known credential fields are
redacted from responses. Streamed payloads that exceed the inline
response size require a narrower request, such as a byte range where
supported. After a response or transport error on a change request,
verify the resource state before retrying.

### Run an AWS SDK tool from Codex

For a Vault environment with a configured AWS role, Codex can use the same
approved window to launch AWS CLI, OpenTofu, or another tool that supports
the AWS SDK process credential provider. Codex runs the following from the
approved instance after resolving the exact environment and account:

```bash
"$HOME/.local/share/codex-vault/profile/bin/codex-vault" aws exec \
  --environment example-dev -- aws sts get-caller-identity
```

Remote Control and CLI instances started with the system broker use
`/usr/local/bin/codex-vault-system aws exec` on their own host.

For a Nix project, enter the project's dev shell before invoking `aws exec`.
Use the project's normal plan and apply steps. The launcher passes the
selected name as `AWS_PROFILE`. If a deploy script requires its own profile
variable, set that variable to the same name for that command.

The launcher creates a temporary mode-0600 AWS config with a local helper.
The broker grants that command's process tree verified, short-lived STS role
credentials. The SDK reads them through a pipe. Persistent AWS profiles and
the legacy SSH helper are outside this command's credential chain. Use
reviewed tools and project scripts, since the tool can exercise the role's
IAM permissions. Keep shell tracing, AWS debug output and commands that dump
credentials out of this workflow. Locking Vault stops subsequent requests.
Credentials already held by the SDK keep their AWS-issued expiry. The
broker refuses a fresh role session when the Vault window is too short to
fit the minimum AWS session lifetime.

## Optional phone approval

For approval from a phone without a route to the Codex host, run the packaged
`codex-vault-relay.service` on a private HTTPS host with a dedicated DNS name.
Proxy that name to the relay's loopback listener on port 48711. Set
`CODEX_VAULT_RELAY_ORIGIN` to the exact HTTPS origin in the service's
`settings.env`. The two devices only need HTTPS access to this host.

Generate one `secrets.token_urlsafe(32)` token for each broker. Store its
SHA-256 hex digest and a unique, recognizable label in the relay's
`/etc/codex-vault-relay/devices.json` map. Store the raw token and origin as a
mode 0600 `relay.json` on the Desktop broker, or pass that file to
`system-install --relay-config` for the system CLI broker:

```json
{"origin":"https://approve.vault.example.org","token":"<random broker token>"}
```

Restart the changed broker. Desktop phone approval uses the existing system
CLI enrollment on the same host, with one TOTP replay check across both
flows. The configured Vault account must match. A CLI-only installation
uses its own enrollment. When MCP returns `mobile_url`, open it in a
trusted browser, verify the displayed broker and instance, and approve with
the master password and the Codex Vault authenticator code.

The link lasts two minutes. Its fragment pins the request key on the Codex
broker. The browser wraps the approval as compact JWE for that key. The
relay serves the trusted browser code and holds the opaque message in
memory until it is collected once by the registered broker.

### Direct phone approval on a private network

If a phone has a private network route to the **Desktop host**, place a
copy of [the example](examples/mobile.json.example) at
`production/mobile.json` in the local state directory. Set the private
HTTPS address, bind address, allowed networks, and paths to the TLS files.
The private key file must be accessible only to its owner. Run
`codex-vault desktop-enroll --mobile` from the Desktop terminal and open
the printed link on the phone to register a PRF-capable passkey. The
Desktop broker picks up the configured listener. For remotely controlled
chats, verify separately that the phone can reach this HTTPS address.

## Local state and endpoint changes

State is in `${XDG_CONFIG_HOME:-$HOME/.config}/codex-vault/production/`.
Keep it private. Bitwarden CLI maintains its own sign-in cache there.
Desktop seals the master password with the enrolled key's WebAuthn PRF
output and binds it to the Vault origin and account ID. The broker holds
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

The supported account endpoint is a self-hosted Vaultwarden deployment.
Phone approval requires an available private HTTPS listener and a
route from the phone to the host.

## Verify the package

```bash
nix flake check
```

The automated checks use synthetic Vault items and AWS responses. A
live acceptance test requires local enrollment and a read against a
Vaultwarden account you control.
