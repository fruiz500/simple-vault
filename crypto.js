/*
 * Simple Vault — Cryptography module
 * Copyright (C) 2026 Francisco Ruiz
 *
 * This file is part of Simple Vault.
 *
 * Simple Vault is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option)
 * any later version. It is distributed WITHOUT ANY WARRANTY; see the LICENSE
 * file in the project root and <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
/* ============================================================================
 * crypto.js — Isolated Cryptography Module for Simple Vault (format v2)
 *
 * Security design:
 *   - Symmetric cipher : AES-256-GCM (native Web Crypto API, 128-bit auth tag)
 *   - Key derivation   : WiseHash + native Web Crypto PBKDF2-HMAC-SHA256
 *                        (entropy-adaptive iteration count, not stored)
 *   - Key lifetime     : The key is derived ONCE per unlock (or passphrase
 *                        change) and kept as a non-extractable CryptoKey.
 *                        The passphrase itself is not kept after derivation.
 *   - Salt             : Fresh 16-byte CSPRNG salt per vault / passphrase change
 *   - IV / Nonce       : Fresh 12-byte CSPRNG IV on every save
 *   - Header integrity : Envelope metadata (incl. dictionary fingerprint and
 *                        save time) bound as AES-GCM Additional Authenticated Data
 *   - Passphrase input : Unicode NFC-normalized, so the same passphrase typed on
 *                        different keyboards derives the same key
 *   - Persistence      : None (zero DOM or browser storage access in this file)
 * ========================================================================== */

(function (global) {
  'use strict';

  // Format identifier stored in every vault file. It is part of the authenticated header,
  // so it must stay unchanged or existing vault files will not open.
  const FORMAT = 'personal-vault';
  const VERSION = 2;
  const CIPHER = 'AES-256-GCM';
  const KDF = 'wiseHash-pbkdf2-sha256';

  const SALT_BYTES = 16;
  const IV_BYTES = 12;
  const KEY_BYTES = 32;
  const GCM_TAG_BYTES = 16;

  // Highest WiseHash tier multiplier; used to cap the work a vault file can demand
  const MAX_TIER = 4096;
  const MAX_ITERATIONS = 10000000;

  // WiseHashEntropy maps passphrase entropy into tier multipliers [4096, 2048, 1024, 512, 256, 128],
  // multiplied by pbkdf2Scale (1000) * cpuFactor (1) -> 4,096,000 down to 128,000 PBKDF2-SHA256 iterations.
  // The exact iteration count is computed from the passphrase and is NOT stored in the vault file.
  const DEFAULT_KDF_PARAMS = Object.freeze({
    hash: 'SHA-256',
    pbkdf2Scale: 1000,
    cpuFactor: 1,
    dkLen: KEY_BYTES,
    dictionary: 'en'
  });

  class VaultCryptoError extends Error {
    constructor(code, message) {
      super(message);
      this.name = 'VaultCryptoError';
      this.code = code;
    }
  }

  /* ------------------------------------------------------------------------
   * Environment & Dependency Guards
   * ---------------------------------------------------------------------- */

  function assertEnvironment() {
    if (!global.crypto || typeof global.crypto.getRandomValues !== 'function' || !global.crypto.subtle) {
      throw new VaultCryptoError(
        'CRYPTO_UNAVAILABLE',
        'Web Crypto API (crypto.subtle) is unavailable in this browser context. Open via local file, localhost, or HTTPS.'
      );
    }
    if (
      typeof global.WiseHashPbkdf2 !== 'function' ||
      typeof global.WiseHashIterations !== 'function' ||
      typeof global.WiseHashEntropy !== 'function' ||
      typeof global.WiseHashDictionaryHash !== 'function'
    ) {
      throw new VaultCryptoError(
        'MISSING_WISEHASH',
        'WiseHash scripts (lib/dictionary_en.js, lib/wisehash.js) failed to load.'
      );
    }
  }

  // NFC-normalized and trimmed, so stray spaces at either end (easy to add on
  // a phone keyboard) never change the key, the strength meter, or the hashili
  function normalizePassphrase(passphrase) {
    return typeof passphrase === 'string' ? passphrase.normalize('NFC').trim() : '';
  }

  /* ------------------------------------------------------------------------
   * Encoding Helpers (chunked to avoid call-stack limits on large vaults)
   * ---------------------------------------------------------------------- */

  function bytesToBase64(bytes) {
    if (!(bytes instanceof Uint8Array)) {
      throw new VaultCryptoError('INTERNAL_ERROR', 'bytesToBase64 requires a Uint8Array.');
    }
    const CHUNK = 0x8000;
    let binary = '';
    for (let i = 0; i < bytes.length; i += CHUNK) {
      const slice = bytes.subarray(i, i + CHUNK);
      binary += String.fromCharCode.apply(null, slice);
    }
    return global.btoa(binary);
  }

  function base64ToBytes(b64, label) {
    if (typeof b64 !== 'string' || b64.length === 0) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Missing or empty Base64 field: ' + label);
    }
    let binary;
    try {
      binary = global.atob(b64);
    } catch (_) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Malformed Base64 encoding in field: ' + label);
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function randomBytes(length) {
    assertEnvironment();
    const buf = new Uint8Array(length);
    global.crypto.getRandomValues(buf);
    return buf;
  }

  /* ------------------------------------------------------------------------
   * KDF Parameters & Canonical Additional Authenticated Data (AAD)
   * ---------------------------------------------------------------------- */

  function normalizeKdfParams(params) {
    if (!params || typeof params !== 'object') {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Missing kdfParams.');
    }
    const hash = params.hash;
    const pbkdf2Scale = Number(params.pbkdf2Scale);
    const cpuFactor = Number(params.cpuFactor);
    const dkLen = Number(params.dkLen);
    const dictionary = params.dictionary;
    const dictHash = params.dictHash;

    if (hash !== 'SHA-256' && hash !== 'SHA-384' && hash !== 'SHA-512') {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Unsupported PBKDF2 hash algorithm: ' + String(hash));
    }
    if (!Number.isInteger(pbkdf2Scale) || pbkdf2Scale < 1) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Invalid kdfParams.pbkdf2Scale.');
    }
    if (!Number.isFinite(cpuFactor) || cpuFactor <= 0) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Invalid kdfParams.cpuFactor.');
    }
    // A damaged or malicious file must not be able to freeze the app with absurd work factors
    if (MAX_TIER * pbkdf2Scale * cpuFactor > MAX_ITERATIONS) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'kdfParams demand more than ' + MAX_ITERATIONS.toLocaleString() + ' PBKDF2 iterations.');
    }
    if (dkLen !== KEY_BYTES) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Invalid kdfParams.dkLen (expected 32 bytes for AES-256).');
    }
    if (dictionary !== 'en') {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Unsupported dictionary "' + String(dictionary) + '" (English "en" is packed).');
    }
    if (typeof dictHash !== 'string' || !/^[0-9a-f]{16}$/.test(dictHash)) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Missing or invalid kdfParams.dictHash.');
    }

    return { hash, pbkdf2Scale, cpuFactor, dkLen, dictionary, dictHash };
  }

  async function defaultKdfParams() {
    const dictHash = await global.WiseHashDictionaryHash();
    return normalizeKdfParams(Object.assign({}, DEFAULT_KDF_PARAMS, { dictHash }));
  }

  function buildAAD(meta) {
    const canonical = JSON.stringify({
      format: meta.format,
      version: meta.version,
      cipher: meta.cipher,
      kdf: meta.kdf,
      kdfParams: {
        hash: meta.kdfParams.hash,
        pbkdf2Scale: meta.kdfParams.pbkdf2Scale,
        cpuFactor: meta.kdfParams.cpuFactor,
        dkLen: meta.kdfParams.dkLen,
        dictionary: meta.kdfParams.dictionary,
        dictHash: meta.kdfParams.dictHash
      },
      salt: meta.salt,
      iv: meta.iv,
      savedAt: meta.savedAt
    });
    return new TextEncoder().encode(canonical);
  }

  /* ------------------------------------------------------------------------
   * WiseHash Key Derivation + Entropy Assessment
   * ---------------------------------------------------------------------- */

  function measureEntropy(passphrase) {
    assertEnvironment();
    const pass = normalizePassphrase(passphrase);
    if (pass.length === 0) {
      return {
        bits: 0,
        tier: 'Empty',
        estimatedIterations: MAX_TIER * DEFAULT_KDF_PARAMS.pbkdf2Scale * DEFAULT_KDF_PARAMS.cpuFactor
      };
    }

    let bits = Number(global.WiseHashEntropy(pass));
    if (!Number.isFinite(bits) || bits < 0) {
      bits = 0;
    }

    let tier;
    if (bits < 10) {
      tier = 'Very Weak';
    } else if (bits < 20) {
      tier = 'Weak';
    } else if (bits < 40) {
      tier = 'Moderate';
    } else if (bits < 60) {
      tier = 'Good';
    } else if (bits < 80) {
      tier = 'Strong';
    } else {
      tier = 'Very Strong';
    }

    const estimatedIterations = global.WiseHashIterations(
      pass,
      DEFAULT_KDF_PARAMS.cpuFactor,
      DEFAULT_KDF_PARAMS.pbkdf2Scale
    );

    return {
      bits: Math.round(bits * 100) / 100,
      tier,
      estimatedIterations
    };
  }

  async function deriveAesKey(passphrase, saltBytes, params) {
    try {
      const cryptoKey = await global.WiseHashPbkdf2(
        passphrase,
        saltBytes,
        params.cpuFactor,
        params.pbkdf2Scale,
        params.hash,
        ['encrypt', 'decrypt']
      );
      if (!cryptoKey) {
        throw new VaultCryptoError('KDF_FAILURE', 'Failed to derive AES-256-GCM CryptoKey.');
      }
      return cryptoKey;
    } catch (err) {
      if (err instanceof VaultCryptoError) {
        throw err;
      }
      throw new VaultCryptoError('KDF_FAILURE', 'Key derivation failed: ' + (err && err.message ? err.message : String(err)));
    }
  }

  /*
   * Key material = { key, salt (Base64), kdfParams, check }.
   * `check` is a tiny random blob encrypted under the key, kept in memory only,
   * so a passphrase can later be verified (export, passphrase change) without
   * keeping the passphrase itself.
   */
  async function buildKeyMaterial(passphrase, saltBytes, kdfParams) {
    assertEnvironment();
    const pass = normalizePassphrase(passphrase);
    if (pass.length === 0) {
      throw new VaultCryptoError('EMPTY_PASSPHRASE', 'Passphrase must not be empty.');
    }
    const key = await deriveAesKey(pass, saltBytes, kdfParams);

    const checkIv = randomBytes(IV_BYTES);
    const checkCt = await global.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: checkIv, tagLength: GCM_TAG_BYTES * 8 },
      key,
      randomBytes(16)
    );

    return Object.freeze({
      key,
      salt: bytesToBase64(saltBytes),
      kdfParams,
      check: Object.freeze({ iv: checkIv, ct: new Uint8Array(checkCt) })
    });
  }

  async function createKeyMaterial(passphrase) {
    assertEnvironment();
    const kdfParams = await defaultKdfParams();
    return buildKeyMaterial(passphrase, randomBytes(SALT_BYTES), kdfParams);
  }

  async function verifyPassphrase(passphrase, keyMaterial) {
    assertEnvironment();
    if (!keyMaterial || !keyMaterial.check) {
      return false;
    }
    const pass = normalizePassphrase(passphrase);
    if (pass.length === 0) {
      return false;
    }
    const candidate = await deriveAesKey(pass, base64ToBytes(keyMaterial.salt, 'salt'), keyMaterial.kdfParams);
    try {
      await global.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: keyMaterial.check.iv, tagLength: GCM_TAG_BYTES * 8 },
        candidate,
        keyMaterial.check.ct
      );
      return true;
    } catch (_) {
      return false;
    }
  }

  /* ------------------------------------------------------------------------
   * Validation Guards
   * ---------------------------------------------------------------------- */

  function validatePayload(payload) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new VaultCryptoError('INVALID_PAYLOAD', 'Vault payload must be a JSON object.');
    }
    if (!Array.isArray(payload.entries)) {
      throw new VaultCryptoError('INVALID_PAYLOAD', 'Vault payload is missing an entries array.');
    }
    if (!Array.isArray(payload.secrets)) {
      throw new VaultCryptoError('INVALID_PAYLOAD', 'Vault payload is missing a secrets array.');
    }
    return payload;
  }

  function validateEnvelope(envelope) {
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'File is not a valid JSON vault object.');
    }
    if (envelope.format !== FORMAT) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Unrecognized vault format (expected "' + FORMAT + '").');
    }
    if (envelope.version !== VERSION) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Unsupported vault version: ' + String(envelope.version));
    }
    if (envelope.cipher !== CIPHER) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Unsupported cipher: ' + String(envelope.cipher));
    }
    if (envelope.kdf !== KDF) {
      throw new VaultCryptoError(
        'INVALID_ENVELOPE',
        'Unsupported KDF: "' + String(envelope.kdf) + '" (expected "' + KDF + '").'
      );
    }
    if (typeof envelope.savedAt !== 'string' || Number.isNaN(new Date(envelope.savedAt).getTime())) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Missing or invalid savedAt timestamp.');
    }

    const kdfParams = normalizeKdfParams(envelope.kdfParams);
    const saltBytes = base64ToBytes(envelope.salt, 'salt');
    if (saltBytes.length !== SALT_BYTES) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Invalid salt length: expected 16 bytes.');
    }

    const ivBytes = base64ToBytes(envelope.iv, 'iv');
    if (ivBytes.length !== IV_BYTES) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Invalid IV length: expected 12 bytes.');
    }

    const ciphertextBytes = base64ToBytes(envelope.ciphertext, 'ciphertext');
    if (ciphertextBytes.length < GCM_TAG_BYTES) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Ciphertext is truncated or corrupted.');
    }

    return { kdfParams, saltBytes, ivBytes, ciphertextBytes };
  }

  /* ------------------------------------------------------------------------
   * Public Encrypt / Decrypt Operations
   * ---------------------------------------------------------------------- */

  // Fast: no key derivation. Fresh 12-byte IV on every call.
  async function encryptWithKey(payload, keyMaterial) {
    assertEnvironment();
    validatePayload(payload);
    if (!keyMaterial || !keyMaterial.key) {
      throw new VaultCryptoError('NO_KEY', 'The vault is locked (no key available).');
    }

    const ivBytes = randomBytes(IV_BYTES);
    const header = {
      format: FORMAT,
      version: VERSION,
      cipher: CIPHER,
      kdf: KDF,
      kdfParams: keyMaterial.kdfParams,
      salt: keyMaterial.salt,
      iv: bytesToBase64(ivBytes),
      savedAt: new Date().toISOString()
    };

    const plaintextBytes = new TextEncoder().encode(JSON.stringify(payload));
    try {
      const cipherBuffer = await global.crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: ivBytes,
          additionalData: buildAAD(header),
          tagLength: GCM_TAG_BYTES * 8
        },
        keyMaterial.key,
        plaintextBytes
      );

      if (!cipherBuffer || cipherBuffer.byteLength < GCM_TAG_BYTES) {
        throw new VaultCryptoError('ENCRYPT_FAILURE', 'Encryption produced an invalid ciphertext buffer.');
      }

      return Object.assign({}, header, {
        ciphertext: bytesToBase64(new Uint8Array(cipherBuffer))
      });
    } catch (err) {
      if (err instanceof VaultCryptoError) {
        throw err;
      }
      throw new VaultCryptoError('ENCRYPT_FAILURE', 'Encryption failed: ' + (err && err.message ? err.message : String(err)));
    } finally {
      // Best effort only: JavaScript strings holding the same data cannot be wiped
      plaintextBytes.fill(0);
    }
  }

  // Slow (one key derivation). Returns the payload plus key material for later saves.
  async function openVault(envelope, passphrase) {
    assertEnvironment();

    if (normalizePassphrase(passphrase).length === 0) {
      throw new VaultCryptoError('EMPTY_PASSPHRASE', 'Enter your master passphrase.');
    }

    const parsed = validateEnvelope(envelope);
    const localDictHash = await global.WiseHashDictionaryHash();
    if (parsed.kdfParams.dictHash !== localDictHash) {
      throw new VaultCryptoError(
        'DICTIONARY_MISMATCH',
        'This vault was made with a different WiseHash dictionary (' + parsed.kdfParams.dictHash +
        '); this copy of the app has ' + localDictHash + '. Use the matching app version to open it.'
      );
    }

    const keyMaterial = await buildKeyMaterial(passphrase, parsed.saltBytes, parsed.kdfParams);

    let plaintextBuffer;
    try {
      plaintextBuffer = await global.crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: parsed.ivBytes,
          additionalData: buildAAD({
            format: envelope.format,
            version: envelope.version,
            cipher: envelope.cipher,
            kdf: envelope.kdf,
            kdfParams: parsed.kdfParams,
            salt: envelope.salt,
            iv: envelope.iv,
            savedAt: envelope.savedAt
          }),
          tagLength: GCM_TAG_BYTES * 8
        },
        keyMaterial.key,
        parsed.ciphertextBytes
      );
    } catch (_) {
      throw new VaultCryptoError(
        'WRONG_PASSPHRASE',
        'Decryption failed: incorrect passphrase or tampered vault file.'
      );
    }

    const plaintextBytes = new Uint8Array(plaintextBuffer);
    let payload;
    try {
      const jsonText = new TextDecoder('utf-8', { fatal: true }).decode(plaintextBytes);
      payload = JSON.parse(jsonText);
    } catch (_) {
      throw new VaultCryptoError('INVALID_PAYLOAD', 'Decrypted vault content is not valid UTF-8 JSON.');
    } finally {
      plaintextBytes.fill(0);
    }

    validatePayload(payload);
    return { payload, keyMaterial };
  }

  /*
   * Hashili: a short pronounceable fingerprint of what was typed, so users can
   * tell they typed their passphrase correctly. Same algorithm as the PassLok
   * version (SHA-512, last two bytes, two consonant+vowel syllables); nacl.hash
   * is SHA-512, so results match. Spaces at the start and end are trimmed, as
   * they are for the key itself.
   */
  const HASHILI_VOWELS = 'aeiou';
  const HASHILI_CONSONANTS = 'bcdfghjklmnprstvwxyz';

  async function hashili(passphrase) {
    const text = normalizePassphrase(passphrase);
    if (!text || !global.crypto || !global.crypto.subtle) {
      return '';
    }
    const hash = new Uint8Array(
      await global.crypto.subtle.digest('SHA-512', new TextEncoder().encode(text))
    );
    let code = ((hash[hash.length - 2] << 8) + hash[hash.length - 1]) % 10000;
    let output = '';
    for (let i = 0; i < 2; i++) {
      const remainder = code % 100;
      output += HASHILI_CONSONANTS[Math.floor(remainder / 5)] + HASHILI_VOWELS[remainder % 5];
      code = Math.floor(code / 100);
    }
    return output;
  }

  function createEmptyVault() {
    const now = new Date().toISOString();
    return {
      schemaVersion: 1,
      createdAt: now,
      updatedAt: now,
      entries: [],
      secrets: []
    };
  }

  global.VaultCrypto = Object.freeze({
    FORMAT,
    VERSION,
    CIPHER,
    KDF,
    DEFAULT_KDF_PARAMS,
    VaultCryptoError,
    assertEnvironment,
    measureEntropy,
    hashili,
    validateEnvelope,
    createKeyMaterial,
    verifyPassphrase,
    encryptWithKey,
    openVault,
    createEmptyVault
  });
})(window);
