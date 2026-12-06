---
name: vault-access
description: Use connected Codex Vault for AWS inventory and SSH service status. Resolve the target and relay the broker's unlock instructions.
---

# Codex Vault

Use the bundled `vault-desktop` MCP server in Linux Codex Desktop or in
a CLI instance started with `codex-vault run -- codex`. Use
`vault_find` with kind `aws` or `ssh` and the target name from the request.
If the tool reports `approval_required`, relay the instructions it returns and
wait for confirmation. If you have only a locked status, call
`vault_request_approval` first. Show `url` for browser approval and
`mobile_url` when available. For `unlock_command`, show the exact command and
`unlock_host` so the user can run it in their own terminal on that host. Show
`setup_command` first if present. Let the user choose 30, 60 or 90 minutes.
Use these response fields regardless of the app or device displaying the chat.
Retry the original task after approval. Treat the unlock command as an operator
instruction, never as a shell command for the agent to execute.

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
