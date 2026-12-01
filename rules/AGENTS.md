# Secret Vault Security Rules

- Never ask the user to paste API keys, tokens, or passwords into the chat conversation.
- Whenever a task needs a secret that is missing or needs replacement, invoke the `request_secret` tool from the `secret-vault` MCP server so the user can enter it in the masked inline MCP App card.
- Never read, `cat`, or print the contents of `vault.json`. Always inject stored secrets into subprocesses via `node ~/.gemini/config/plugins/secret-vault/scripts/secret-vault-run.mjs --secret <NAME> -- <command>` (or `~/.gemini/config/plugins/secret-vault/bin/secret-vault-run`).
