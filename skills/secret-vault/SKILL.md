---
name: secret-vault
description: Securely request, check, and inject API keys and secrets in Antigravity without ever asking the user to paste secrets in chat or exposing raw secret values to the model. Use whenever a task requires an API key, token, or credential.
---

# Secret Vault Skill

Use the **Secret Vault** MCP App plugin whenever a workflow needs an API key, token, password, or credential.

## Workflow

1. **Check before asking:** Call `has_secret(name="GEMINI_API_KEY")` (or `list_secrets()`) to verify whether the required secret is already stored.
2. **Request via secure inline UI:** If the secret is missing or needs to be replaced, call:
   ```
   request_secret(
     name="GEMINI_API_KEY",
     label="Gemini API Key (Paid Tier)",
     description="Used to run Gemini API scripts. Stored locally with 0600 permissions."
   )
   ```
   Then stop and let the user submit the value in the masked inline card. **Never** ask the user to paste secrets into the chat message box.
3. **Inject into commands safely:** Run commands using the plugin's `secret-vault-run` wrapper so the raw value is injected directly into the child process environment and automatically redacted from stdout/stderr:
   ```bash
   node ~/.gemini/config/plugins/secret-vault/scripts/secret-vault-run.mjs \
     --secret GEMINI_API_KEY \
     --unset GOOGLE_API_KEY \
     -- python3 my_script.py
   ```
   Useful flags:
   - `--secret NAME` (repeatable): inject `NAME` from the vault into the child process env.
   - `--map SECRET_NAME=TARGET_ENV`: inject a stored secret under a different env var name.
   - `--unset VAR`: remove a conflicting ambient env var (e.g. `--unset GOOGLE_API_KEY` when injecting a fresh `GEMINI_API_KEY`).
   - `--all`: inject all stored secrets.

## Security Guarantees

- `vault_save_secret` and `vault_delete_secret` have `visibility: ["app"]` — only the isolated MCP App iframe can call them; the model never sees raw secret values.
- `list_secrets` and `has_secret` return only secret names, descriptions, timestamps, and masked previews (`AIza••••1234`).
- Vault files are written atomically with mode `0600` inside a `0700` directory.
- Never inspect or `cat` `vault.json` directly.
