# Secret Vault Security Rules

- Never ask the user to paste API keys, tokens, or passwords into the chat conversation.
- Whenever a task needs a secret that is missing or needs replacement, invoke the `request_secret` tool from the `secret-vault` MCP server (optionally passing `suggested_hosts` for human approval) so the user can enter it in the masked inline MCP App card.
- Never read, `cat`, or print the contents of `vault.json` or `.master.key`.
- For HTTP/HTTPS API credentials that have `allowedHosts` configured, ALWAYS prefer **deterministic proxy mode** (`--proxy`) so the child process never receives the raw secret — only an opaque placeholder swapped on the wire for pinned hosts:
  `node ~/.gemini/config/plugins/secret-vault/scripts/secret-vault-run.mjs --proxy --secret <NAME> -- <command>`
- Only fall back to direct env injection (without `--proxy`) for non-HTTP protocols (e.g. Postgres, SSH) or secrets without `allowedHosts` configured yet.
