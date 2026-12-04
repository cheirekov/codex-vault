---
name: vault-access
description: Use connected Codex Vault for AWS inventory and SSH service status. Resolve the target and request a browser approval when Vault is locked.
---

# Codex Vault

Use the bundled `vault-desktop` MCP server in Linux Codex Desktop or in
a CLI instance started with `codex-vault run -- codex`. Use
`vault_find` with kind `aws` or `ssh` and the target name from the request.
If the tool reports `approval_required`, show its browser approval link in the
current chat and wait for confirmation. Use `mobile_url` if the user requests
phone approval and their phone can reach that HTTPS address. Retry after the
user confirms. One approval covers the current Codex instance for the time
selected in the browser. The browser offers the security key or the
master password plus an authenticator code based on this host's enrollment.

If a target is ambiguous, ask which displayed candidate to use before calling
the AWS or SSH tool. Use `vault_aws_identity` for account and principal checks,
`vault_aws_read` for supported reads, and `vault_ssh_status` for a named
systemd service. Keep account, region and operation within the request.
For available reads use the service and SDK operation names documented by the
plugin. Do not retry with a local credential file, legacy helper, or shell
fallback if Codex Vault is locked or unavailable.

If the user is setting it up, refer them to the plugin's README and the
`codex-vault setup` command. The browser setup page accepts the Vault HTTPS
address. Vault login and security-key enrollment are completed by the user
locally. Do not ask for master passwords, session values or credentials in chat.
