/**
 * TholsVault browser-side cryptography primitives.
 *
 * This module is deliberately not wired into uploads yet. The next migration
 * step must add encrypted metadata, safe legacy-file handling and recipient
 * key envelopes before enabling it for real documents.
 */
const PBKDF2_ITERATIONS = 600_000;
const KEY_BYTES = 32;
const ENVELOPE_VERSION = 1;

export type VaultKeyEnvelope = {
  version: 1;
  algorithm: "AES-256-GCM";
  kdf: "PBKDF2-SHA-256";
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
};

export type RecoveryKeyEnvelope = {
  version: 1;
  algorithm: "AES-256-GCM";
  iv: string;
  ciphertext: string;
};

export type VaultKeySetup = {
  vaultKey: CryptoKey;
  passphraseEnvelope: VaultKeyEnvelope;
  recoveryEnvelope: RecoveryKeyEnvelope;
  recoveryKey: string;
};

const encoder = new TextEncoder();

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid encoded cryptographic data.");
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

function bufferSource(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource;
}

async function derivePassphraseKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  if (passphrase.length < 12 || passphrase.length > 256) {
    throw new Error("Vault passphrase must be between 12 and 256 characters.");
  }
  const material = await crypto.subtle.importKey(
    "raw",
    bufferSource(encoder.encode(passphrase.normalize("NFKC"))),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: bufferSource(salt), iterations: PBKDF2_ITERATIONS },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function importAesKey(raw: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", bufferSource(raw), { name: "AES-GCM" }, false, usages);
}

async function wrapRawVaultKey(rawVaultKey: Uint8Array, wrappingKey: CryptoKey, context: string): Promise<{iv:string;ciphertext:string}> {
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: bufferSource(iv), additionalData: bufferSource(encoder.encode(context)), tagLength: 128 },
    wrappingKey,
    bufferSource(rawVaultKey),
  );
  return { iv: toBase64Url(iv), ciphertext: toBase64Url(new Uint8Array(ciphertext)) };
}

/** Creates the vault key plus independent passphrase and recovery wrapping envelopes. */
export async function createVaultKeySetup(passphrase: string): Promise<VaultKeySetup> {
  const rawVaultKey = randomBytes(KEY_BYTES);
  const vaultKey = await importAesKey(rawVaultKey, ["encrypt", "decrypt"]);

  const salt = randomBytes(16);
  const passphraseKey = await derivePassphraseKey(passphrase, salt);
  const passphraseWrapped = await wrapRawVaultKey(rawVaultKey, passphraseKey, "tholsvault:v1:passphrase-envelope");

  const recoveryBytes = randomBytes(32);
  const recoveryKey = toBase64Url(recoveryBytes);
  const recoveryWrappingKey = await importAesKey(recoveryBytes, ["encrypt", "decrypt"]);
  const recoveryWrapped = await wrapRawVaultKey(rawVaultKey, recoveryWrappingKey, "tholsvault:v1:recovery-envelope");

  rawVaultKey.fill(0);
  recoveryBytes.fill(0);

  return {
    vaultKey,
    passphraseEnvelope: {
      version: ENVELOPE_VERSION,
      algorithm: "AES-256-GCM",
      kdf: "PBKDF2-SHA-256",
      iterations: PBKDF2_ITERATIONS,
      salt: toBase64Url(salt),
      ...passphraseWrapped,
    },
    recoveryEnvelope: {
      version: ENVELOPE_VERSION,
      algorithm: "AES-256-GCM",
      ...recoveryWrapped,
    },
    recoveryKey,
  };
}

/** Unlocks the vault using the user's passphrase and its stored envelope. */
export async function unlockVaultWithPassphrase(passphrase: string, envelope: VaultKeyEnvelope): Promise<CryptoKey> {
  validatePassphraseEnvelope(envelope);
  const salt = fromBase64Url(envelope.salt);
  const wrappingKey = await derivePassphraseKey(passphrase, salt);
  const raw = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bufferSource(fromBase64Url(envelope.iv)), additionalData: bufferSource(encoder.encode("tholsvault:v1:passphrase-envelope")), tagLength: 128 },
    wrappingKey,
    bufferSource(fromBase64Url(envelope.ciphertext)),
  );
  return importAesKey(new Uint8Array(raw), ["encrypt", "decrypt"]);
}

/** Recovers the same vault key using the one-time recovery key shown at setup. */
export async function recoverVaultKey(recoveryKey: string, envelope: RecoveryKeyEnvelope): Promise<CryptoKey> {
  if (envelope.version !== ENVELOPE_VERSION || envelope.algorithm !== "AES-256-GCM") {
    throw new Error("Unsupported recovery envelope.");
  }
  const recoveryBytes = fromBase64Url(recoveryKey.trim());
  if (recoveryBytes.length !== KEY_BYTES) throw new Error("Invalid recovery key.");
  const wrappingKey = await importAesKey(recoveryBytes, ["decrypt"]);
  recoveryBytes.fill(0);
  const raw = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bufferSource(fromBase64Url(envelope.iv)), additionalData: bufferSource(encoder.encode("tholsvault:v1:recovery-envelope")), tagLength: 128 },
    wrappingKey,
    bufferSource(fromBase64Url(envelope.ciphertext)),
  );
  return importAesKey(new Uint8Array(raw), ["encrypt", "decrypt"]);
}

/** Encrypts file bytes in the browser. Bind ciphertext to its immutable file ID. */
export async function encryptFileBytes(fileBytes: ArrayBuffer, vaultKey: CryptoKey, fileId: string): Promise<{ciphertext:ArrayBuffer;iv:string}> {
  if (!fileId || fileId.length > 128) throw new Error("A valid file ID is required.");
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: bufferSource(iv), additionalData: bufferSource(encoder.encode("tholsvault:file:v1:" + fileId)), tagLength: 128 },
    vaultKey,
    fileBytes,
  );
  return { ciphertext, iv: toBase64Url(iv) };
}

/** Decrypts file bytes locally. A wrong key, IV or file ID fails authentication. */
export async function decryptFileBytes(ciphertext: ArrayBuffer, iv: string, vaultKey: CryptoKey, fileId: string): Promise<ArrayBuffer> {
  if (!fileId || fileId.length > 128) throw new Error("A valid file ID is required.");
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bufferSource(fromBase64Url(iv)), additionalData: bufferSource(encoder.encode("tholsvault:file:v1:" + fileId)), tagLength: 128 },
    vaultKey,
    ciphertext,
  );
}

function validatePassphraseEnvelope(envelope: VaultKeyEnvelope): void {
  if (
    envelope.version !== ENVELOPE_VERSION ||
    envelope.algorithm !== "AES-256-GCM" ||
    envelope.kdf !== "PBKDF2-SHA-256" ||
    envelope.iterations !== PBKDF2_ITERATIONS
  ) throw new Error("Unsupported vault key envelope.");
}


export type PerFileKeyMetadata = {
  version: 2;
  algorithm: "AES-256-GCM";
  keyIv: string;
  wrappedKey: string;
};

/** Encrypts a file with a fresh random data key, then wraps that key with the vault key. */
export async function encryptFileWithPerFileKey(
  fileBytes: ArrayBuffer,
  vaultKey: CryptoKey,
  fileId: string,
): Promise<{ ciphertext: ArrayBuffer; iv: string; metadata: PerFileKeyMetadata }> {
  if (!fileId || fileId.length > 128) throw new Error("A valid file ID is required.");
  const rawDataKey = randomBytes(KEY_BYTES);
  try {
    const dataKey = await importAesKey(rawDataKey, ["encrypt", "decrypt"]);
    const fileIv = randomBytes(12);
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: bufferSource(fileIv), additionalData: bufferSource(encoder.encode("tholsvault:file:v2:" + fileId)), tagLength: 128 },
      dataKey,
      fileBytes,
    );
    const wrapped = await wrapRawVaultKey(rawDataKey, vaultKey, "tholsvault:file-key:v2:" + fileId);
    return {
      ciphertext,
      iv: toBase64Url(fileIv),
      metadata: { version: 2, algorithm: "AES-256-GCM", keyIv: wrapped.iv, wrappedKey: wrapped.ciphertext },
    };
  } finally {
    rawDataKey.fill(0);
  }
}

/** Unwraps only this file's data key and decrypts its content in the browser. */
export async function decryptFileWithPerFileKey(
  ciphertext: ArrayBuffer,
  iv: string,
  metadata: PerFileKeyMetadata,
  vaultKey: CryptoKey,
  fileId: string,
): Promise<ArrayBuffer> {
  if (!fileId || fileId.length > 128 || metadata.version !== 2 || metadata.algorithm !== "AES-256-GCM") {
    throw new Error("Unsupported encrypted file metadata.");
  }
  const rawDataKey = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bufferSource(fromBase64Url(metadata.keyIv)), additionalData: bufferSource(encoder.encode("tholsvault:file-key:v2:" + fileId)), tagLength: 128 },
    vaultKey,
    bufferSource(fromBase64Url(metadata.wrappedKey)),
  );
  const dataKey = await importAesKey(new Uint8Array(rawDataKey), ["decrypt"]);
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bufferSource(fromBase64Url(iv)), additionalData: bufferSource(encoder.encode("tholsvault:file:v2:" + fileId)), tagLength: 128 },
    dataKey,
    ciphertext,
  );
}


export type ShareKeyEnvelope = {
  version: 1;
  algorithm: "AES-256-GCM";
  iv: string;
  wrappedFileKey: string;
};

export function createShareSecret(): string {
  return toBase64Url(randomBytes(KEY_BYTES));
}

/** Re-wrap this one file's data key for a share secret. The secret stays in the URL fragment. */
export async function createShareKeyEnvelope(
  metadata: PerFileKeyMetadata,
  vaultKey: CryptoKey,
  fileId: string,
  shareSecret: string,
): Promise<ShareKeyEnvelope> {
  if (!fileId || fileId.length > 128 || metadata.version !== 2) throw new Error("Only version 2 documents can be shared.");
  const rawShareSecret = fromBase64Url(shareSecret);
  if (rawShareSecret.length !== KEY_BYTES) throw new Error("Invalid share secret.");
  const rawFileKey = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bufferSource(fromBase64Url(metadata.keyIv)), additionalData: bufferSource(encoder.encode("tholsvault:file-key:v2:" + fileId)), tagLength: 128 },
    vaultKey,
    bufferSource(fromBase64Url(metadata.wrappedKey)),
  );
  const shareWrappingKey = await importAesKey(rawShareSecret, ["encrypt"]);
  rawShareSecret.fill(0);
  const wrapped = await wrapRawVaultKey(new Uint8Array(rawFileKey), shareWrappingKey, "tholsvault:share-key:v1:" + fileId);
  return { version: 1, algorithm: "AES-256-GCM", iv: wrapped.iv, wrappedFileKey: wrapped.ciphertext };
}

/** Decrypt a shared file using only the random secret in the URL fragment. */
export async function decryptSharedFile(
  ciphertext: ArrayBuffer,
  fileIv: string,
  fileId: string,
  shareEnvelope: ShareKeyEnvelope,
  shareSecret: string,
): Promise<ArrayBuffer> {
  if (!fileId || fileId.length > 128 || shareEnvelope.version !== 1 || shareEnvelope.algorithm !== "AES-256-GCM") {
    throw new Error("Unsupported shared-file key envelope.");
  }
  const rawShareSecret = fromBase64Url(shareSecret);
  if (rawShareSecret.length !== KEY_BYTES) throw new Error("The share link is missing its decryption key.");
  const shareWrappingKey = await importAesKey(rawShareSecret, ["decrypt"]);
  rawShareSecret.fill(0);
  const rawFileKey = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bufferSource(fromBase64Url(shareEnvelope.iv)), additionalData: bufferSource(encoder.encode("tholsvault:share-key:v1:" + fileId)), tagLength: 128 },
    shareWrappingKey,
    bufferSource(fromBase64Url(shareEnvelope.wrappedFileKey)),
  );
  const fileKey = await importAesKey(new Uint8Array(rawFileKey), ["decrypt"]);
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bufferSource(fromBase64Url(fileIv)), additionalData: bufferSource(encoder.encode("tholsvault:file:v2:" + fileId)), tagLength: 128 },
    fileKey,
    ciphertext,
  );
}
