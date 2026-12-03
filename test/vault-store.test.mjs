import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  SecretVaultStore,
  decryptSecretValue,
  loadOrCreateMasterKey,
  loadSecretsForExec,
  migrateVaultToEncrypted,
  resolveKeyFilePath,
} from '../src/vault-store.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const RUNNER = path.resolve(__dirname, '../bin/secret-vault-run');

function makeTempDir(prefix = 'asv-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('SecretVaultStore encrypts secrets at rest with AES-256-GCM and never writes plaintext to disk', () => {
  const dir = makeTempDir();
  const rawSecret = 'sk_test_super_secret_value_9876543210';

  try {
    const store = new SecretVaultStore(dir);
    const saved = store.save('openai_api_key', rawSecret, 'Test OpenAI key');

    assert.equal(saved.ok, true);
    assert.equal(saved.name, 'OPENAI_API_KEY');
    assert.equal(saved.masked, 'sk_t••••3210');
    assert.equal(saved.encrypted, true);

    const vaultFile = path.join(dir, 'vault.json');
    const keyFile = resolveKeyFilePath(vaultFile);
    assert.equal(fs.existsSync(vaultFile), true);
    assert.equal(fs.existsSync(keyFile), true);
    assert.equal(fs.statSync(vaultFile).mode & 0o777, 0o600);
    assert.equal(fs.statSync(keyFile).mode & 0o777, 0o600);

    // Raw secret MUST NOT appear anywhere in vault.json
    const rawDiskText = fs.readFileSync(vaultFile, 'utf8');
    assert.equal(rawDiskText.includes(rawSecret), false);

    const parsed = JSON.parse(rawDiskText);
    assert.equal(parsed.version, 2);
    assert.equal(parsed.cipher, 'aes-256-gcm');
    assert.ok(parsed.keyId);
    assert.equal(parsed.secrets.OPENAI_API_KEY.value, undefined);
    assert.ok(parsed.secrets.OPENAI_API_KEY.encrypted.startsWith('v2:aes-256-gcm:'));
    assert.equal(parsed.secrets.OPENAI_API_KEY.masked, 'sk_t••••3210');
    assert.equal(parsed.secrets.OPENAI_API_KEY.length, rawSecret.length);

    // Metadata reads work without decrypting
    const list = store.listMetadata();
    assert.equal(list.length, 1);
    assert.equal(list[0].name, 'OPENAI_API_KEY');
    assert.equal(list[0].masked, 'sk_t••••3210');
    assert.equal(list[0].encrypted, true);

    // Decryption roundtrip matches original secret
    const loaded = loadSecretsForExec(vaultFile, ['OPENAI_API_KEY']);
    assert.equal(loaded.OPENAI_API_KEY, rawSecret);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('AES-256-GCM AAD prevents swapping ciphertexts across secret names and detects tampering', () => {
  const dir = makeTempDir();
  try {
    const store = new SecretVaultStore(dir);
    store.save('SECRET_A', 'alpha_secret_111111');
    store.save('SECRET_B', 'beta_secret_222222');

    const vaultFile = path.join(dir, 'vault.json');
    const keyBuf = loadOrCreateMasterKey(vaultFile, { createIfMissing: false });
    const parsed = JSON.parse(fs.readFileSync(vaultFile, 'utf8'));

    // Trying to decrypt SECRET_A ciphertext under SECRET_B name MUST fail AAD verification
    assert.throws(() => {
      decryptSecretValue(parsed.secrets.SECRET_A.encrypted, 'SECRET_B', keyBuf);
    });

    // Tampering 1 byte of ciphertext MUST fail GCM tag verification
    const parts = parsed.secrets.SECRET_A.encrypted.split(':');
    const flipped = (parseInt(parts[4].slice(0, 2), 16) ^ 0xff).toString(16).padStart(2, '0') + parts[4].slice(2);
    const tampered = [parts[0], parts[1], parts[2], parts[3], flipped].join(':');
    assert.throws(() => {
      decryptSecretValue(tampered, 'SECRET_A', keyBuf);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Legacy v1 plaintext vaults migrate cleanly to v2 AES-256-GCM via migrateVaultToEncrypted and CLI --migrate', () => {
  const dir = makeTempDir();
  const vaultFile = path.join(dir, 'vault.json');
  const legacySecret = 'ghp_legacy_plaintext_secret_ABCDEF1234';

  try {
    fs.writeFileSync(
      vaultFile,
      JSON.stringify(
        {
          version: 1,
          secrets: {
            GITHUB_TOKEN: {
              value: legacySecret,
              description: 'Legacy v1 token',
              updatedAt: '2026-01-01T00:00:00.000Z',
            },
          },
        },
        null,
        2
      ),
      { mode: 0o600 }
    );

    // Test CLI --migrate (never prints secret!)
    const out = execFileSync(process.execPath, [RUNNER, '--migrate', '--data-dir', dir], {
      encoding: 'utf8',
    });
    assert.equal(out.includes(legacySecret), false);
    const res = JSON.parse(out.trim());
    assert.equal(res.ok, true);
    assert.equal(res.cipher, 'aes-256-gcm');
    assert.equal(res.migratedCount, 1);
    assert.equal(res.totalCount, 1);

    // Disk file no longer contains plaintext
    const diskText = fs.readFileSync(vaultFile, 'utf8');
    assert.equal(diskText.includes(legacySecret), false);

    // secret-vault-run decrypts, injects, and redacts accidental stdout leak
    const runOut = execFileSync(
      process.execPath,
      [
        RUNNER,
        '--data-dir',
        dir,
        '--secret',
        'GITHUB_TOKEN',
        '--',
        process.execPath,
        '-e',
        'console.log("LEN=" + process.env.GITHUB_TOKEN.length + " LEAK=" + process.env.GITHUB_TOKEN)',
      ],
      { encoding: 'utf8' }
    );
    assert.equal(runOut.trim(), `LEN=${legacySecret.length} LEAK=[REDACTED_SECRET]`);

    // Second migration is an idempotent no-op
    const res2 = migrateVaultToEncrypted(vaultFile);
    assert.equal(res2.migratedCount, 0);
    assert.equal(res2.totalCount, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('SECRET_VAULT_KEY env var encrypts/decrypts without creating a key file on disk', () => {
  const dir = makeTempDir();
  const prevKey = process.env.SECRET_VAULT_KEY;
  process.env.SECRET_VAULT_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

  try {
    const store = new SecretVaultStore(dir);
    store.save('STRIPE_KEY', 'sk_live_env_key_test_555555');
    const vaultFile = path.join(dir, 'vault.json');
    const keyFile = resolveKeyFilePath(vaultFile);
    assert.equal(fs.existsSync(keyFile), false);

    const loaded = loadSecretsForExec(vaultFile, ['STRIPE_KEY']);
    assert.equal(loaded.STRIPE_KEY, 'sk_live_env_key_test_555555');
  } finally {
    if (prevKey === undefined) delete process.env.SECRET_VAULT_KEY;
    else process.env.SECRET_VAULT_KEY = prevKey;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
