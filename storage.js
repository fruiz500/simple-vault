/*
 * Personal Vault — File storage adapter
 * Copyright (C) 2026 Francisco Ruiz
 *
 * This file is part of Personal Vault.
 *
 * Personal Vault is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option)
 * any later version. It is distributed WITHOUT ANY WARRANTY; see the LICENSE
 * file in the project root and <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
/* ============================================================================
 * storage.js — File-First Storage Adapter with Last-File Reference Memory
 *
 * Security invariant:
 *   - NEVER persists plaintext, ciphertext, passphrases, or CryptoKeys in
 *     localStorage, sessionStorage, IndexedDB, or cookies.
 *   - Optionally persists ONLY a non-secret file pointer ({ fileName, handle })
 *     in IndexedDB (with a filename-only localStorage fallback if IndexedDB is
 *     unavailable) so the user does not have to navigate folders on every visit.
 *   - Uses File System Access API on supporting browsers for direct reopen and
 *     in-place save, with automatic <input type="file"> + Blob download fallback
 *     on mobile browsers, Safari, and Firefox, plus the system share sheet
 *     (e.g. iOS "Save to Files") where the browser allows sharing files.
 * ========================================================================== */

(function (global) {
  'use strict';

  const REF_DB_NAME = 'personal-vault-file-ref';
  const REF_STORE_NAME = 'refs';
  const REF_KEY = 'lastVault';
  const LAST_FILENAME_KEY = 'personal_vault_last_filename';

  function supportsFileSystemAccess() {
    return (
      typeof global.showOpenFilePicker === 'function' &&
      typeof global.showSaveFilePicker === 'function'
    );
  }

  function isValidFileHandle(handle) {
    return Boolean(
      handle &&
      typeof handle === 'object' &&
      handle.kind === 'file' &&
      typeof handle.getFile === 'function'
    );
  }

  function ensureVaultFilename(name) {
    const cleaned = (name || '').trim() || 'my.vault.json';
    if (cleaned.toLowerCase().endsWith('.vault.json') || cleaned.toLowerCase().endsWith('.json')) {
      return cleaned;
    }
    return cleaned + '.vault.json';
  }

  function parseVaultJson(text, fileName) {
    if (typeof text !== 'string' || text.trim().length === 0) {
      throw new Error('The selected file "' + fileName + '" is empty.');
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (_) {
      throw new Error('The selected file "' + fileName + '" is not valid JSON.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('The selected file "' + fileName + '" does not contain a valid vault envelope.');
    }
    return parsed;
  }

  /* ------------------------------------------------------------------------
   * Non-Secret Last-Vault File Reference Persistence (Handle + Filename Only)
   * ---------------------------------------------------------------------- */

  function openRefDb() {
    return new Promise(function (resolve, reject) {
      if (!global.indexedDB) {
        reject(new Error('IndexedDB unavailable'));
        return;
      }
      let req;
      try {
        req = global.indexedDB.open(REF_DB_NAME, 1);
      } catch (err) {
        reject(err);
        return;
      }
      req.onupgradeneeded = function () {
        const db = req.result;
        if (!db.objectStoreNames.contains(REF_STORE_NAME)) {
          db.createObjectStore(REF_STORE_NAME);
        }
      };
      req.onsuccess = function () {
        resolve(req.result);
      };
      req.onerror = function () {
        reject(req.error || new Error('IndexedDB open failed'));
      };
    });
  }

  async function rememberVaultRef(fileName, handle) {
    const safeName = ensureVaultFilename(fileName);
    const storableHandle = isValidFileHandle(handle) ? handle : null;

    // Fallback plain filename storage (never secrets) in case IDB is unavailable on file://
    try {
      if (global.localStorage) {
        global.localStorage.setItem(LAST_FILENAME_KEY, safeName);
      }
    } catch (_) {
      // Ignore storage restrictions
    }

    try {
      const db = await openRefDb();
      await new Promise(function (resolve, reject) {
        const tx = db.transaction(REF_STORE_NAME, 'readwrite');
        tx.objectStore(REF_STORE_NAME).put(
          {
            fileName: safeName,
            handle: storableHandle,
            updatedAt: new Date().toISOString()
          },
          REF_KEY
        );
        tx.oncomplete = function () {
          db.close();
          resolve();
        };
        tx.onerror = function () {
          db.close();
          reject(tx.error || new Error('IndexedDB write failed'));
        };
      });
    } catch (_) {
      // Silently ignore if IndexedDB is blocked in this browser/origin
    }

    return {
      fileName: safeName,
      handle: storableHandle,
      canReopenDirect: Boolean(storableHandle && supportsFileSystemAccess())
    };
  }

  async function loadRememberedVaultRef() {
    let record = null;

    try {
      const db = await openRefDb();
      record = await new Promise(function (resolve, reject) {
        const tx = db.transaction(REF_STORE_NAME, 'readonly');
        const req = tx.objectStore(REF_STORE_NAME).get(REF_KEY);
        req.onsuccess = function () {
          resolve(req.result || null);
        };
        req.onerror = function () {
          reject(req.error || new Error('IndexedDB read failed'));
        };
        tx.oncomplete = function () {
          db.close();
        };
      });
    } catch (_) {
      record = null;
    }

    if (record && typeof record === 'object' && typeof record.fileName === 'string' && record.fileName.trim()) {
      const validHandle = isValidFileHandle(record.handle) ? record.handle : null;
      return {
        fileName: record.fileName.trim(),
        handle: validHandle,
        canReopenDirect: Boolean(validHandle && supportsFileSystemAccess())
      };
    }

    // Filename-only fallback if IndexedDB was unavailable
    try {
      if (global.localStorage) {
        const savedName = global.localStorage.getItem(LAST_FILENAME_KEY);
        if (savedName && savedName.trim()) {
          return {
            fileName: savedName.trim(),
            handle: null,
            canReopenDirect: false
          };
        }
      }
    } catch (_) {
      // Ignore storage restrictions
    }

    return null;
  }

  async function forgetRememberedVaultRef() {
    try {
      if (global.localStorage) {
        global.localStorage.removeItem(LAST_FILENAME_KEY);
      }
    } catch (_) {
      // Ignore
    }

    try {
      const db = await openRefDb();
      await new Promise(function (resolve, reject) {
        const tx = db.transaction(REF_STORE_NAME, 'readwrite');
        tx.objectStore(REF_STORE_NAME).delete(REF_KEY);
        tx.oncomplete = function () {
          db.close();
          resolve();
        };
        tx.onerror = function () {
          db.close();
          reject(tx.error || new Error('IndexedDB delete failed'));
        };
      });
    } catch (_) {
      // Ignore
    }
  }

  /* ------------------------------------------------------------------------
   * File Open Operations
   * ---------------------------------------------------------------------- */

  async function ensureHandlePermission(handle, interactive) {
    if (!isValidFileHandle(handle)) {
      return { granted: false, readOnly: true };
    }

    // Some browsers expose queryPermission/requestPermission on FileSystemFileHandle
    if (typeof handle.queryPermission === 'function') {
      let status = await handle.queryPermission({ mode: 'readwrite' });
      if (status === 'granted') {
        return { granted: true, readOnly: false };
      }

      if (interactive && typeof handle.requestPermission === 'function') {
        try {
          status = await handle.requestPermission({ mode: 'readwrite' });
          if (status === 'granted') {
            return { granted: true, readOnly: false };
          }
        } catch (_) {
          // Fall through to read-only check
        }
      }

      let readStatus = await handle.queryPermission({ mode: 'read' });
      if (readStatus === 'granted') {
        return { granted: true, readOnly: true };
      }
      if (interactive && typeof handle.requestPermission === 'function') {
        try {
          // Often throws because the first request already used up the tap
          readStatus = await handle.requestPermission({ mode: 'read' });
          if (readStatus === 'granted') {
            return { granted: true, readOnly: true };
          }
        } catch (_) {
          // Ignore; reported as not granted
        }
      }

      return { granted: false, readOnly: true };
    }

    // If permission query API is absent, only attempt read interactively
    return { granted: Boolean(interactive), readOnly: false };
  }

  async function readFileResult(file, handle, method) {
    const text = await file.text();
    const envelope = parseVaultJson(text, file.name);
    return {
      fileName: file.name,
      handle: handle,
      envelope,
      method,
      lastModified: file.lastModified || null
    };
  }

  function savedAtMs(result) {
    const t = result && result.envelope && typeof result.envelope.savedAt === 'string'
      ? new Date(result.envelope.savedAt).getTime()
      : NaN;
    return Number.isFinite(t) ? t : -Infinity;
  }

  /*
   * Several copies of the same vault pile up when saves cannot overwrite the
   * original (Android, iOS, cloud drives that allow duplicate names). The user
   * may select them all; the copy with the newest "savedAt" is opened.
   * The time is checked again by AES-GCM when unlocking (it is part of the AAD).
   */
  async function readNewest(files, handles, method) {
    const results = [];
    let firstError = null;
    for (let i = 0; i < files.length; i++) {
      try {
        results.push(await readFileResult(files[i], handles ? handles[i] : null, method));
      } catch (err) {
        if (!firstError) firstError = err;
      }
    }
    if (results.length === 0) {
      throw firstError || new Error('No vault file was selected.');
    }
    results.sort(function (a, b) { return savedAtMs(b) - savedAtMs(a); });
    const chosen = results[0];
    chosen.candidateCount = files.length;
    chosen.unreadableCount = files.length - results.length;
    return chosen;
  }

  async function openFromHandle(handle, options) {
    const opts = options || {};
    const interactive = Boolean(opts.interactive);

    if (!isValidFileHandle(handle)) {
      throw new Error('The remembered file reference is no longer valid.');
    }

    const perm = await ensureHandlePermission(handle, interactive);
    if (!perm.granted) {
      return { needsPermission: true };
    }

    const file = await handle.getFile();
    const result = await readFileResult(file, perm.readOnly ? null : handle, 'fsa');
    result.needsPermission = false;
    result.readOnly = perm.readOnly;
    return result;
  }

  async function openViaFileSystemAccess(startInHandle) {
    const pickerOpts = {
      multiple: true,
      excludeAcceptAllOption: false,
      types: [
        {
          description: 'Encrypted Vault (.vault.json)',
          accept: {
            'application/json': ['.json', '.vault.json']
          }
        }
      ]
    };

    if (isValidFileHandle(startInHandle)) {
      pickerOpts.startIn = startInHandle;
    }

    let handles;
    try {
      handles = await global.showOpenFilePicker(pickerOpts);
    } catch (err) {
      if (err && err.name === 'AbortError') {
        return null;
      }
      // If browser rejects stale startIn handle, retry cleanly without startIn
      if (pickerOpts.startIn) {
        delete pickerOpts.startIn;
        try {
          handles = await global.showOpenFilePicker(pickerOpts);
        } catch (retryErr) {
          if (retryErr && retryErr.name === 'AbortError') {
            return null;
          }
          throw retryErr;
        }
      } else {
        throw err;
      }
    }

    if (!handles || handles.length === 0) {
      return null;
    }
    const files = [];
    for (let i = 0; i < handles.length; i++) {
      files.push(await handles[i].getFile());
    }
    return readNewest(files, handles, 'fsa');
  }

  function openViaFileInput(inputEl) {
    return new Promise(function (resolve, reject) {
      if (!inputEl) {
        reject(new Error('File input element is missing.'));
        return;
      }

      let settled = false;

      function cleanup() {
        inputEl.removeEventListener('change', onChange);
        inputEl.removeEventListener('cancel', onCancel);
        inputEl.value = '';
      }

      async function onChange() {
        if (settled) return;
        settled = true;
        const files = inputEl.files ? Array.prototype.slice.call(inputEl.files) : [];
        cleanup();
        if (files.length === 0) {
          resolve(null);
          return;
        }
        try {
          resolve(await readNewest(files, null, 'upload'));
        } catch (err) {
          reject(err);
        }
      }

      function onCancel() {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(null);
      }

      inputEl.value = '';
      inputEl.multiple = true;
      inputEl.addEventListener('change', onChange, { once: true });
      inputEl.addEventListener('cancel', onCancel, { once: true });
      inputEl.click();
    });
  }

  async function openVaultFile(fallbackInputEl, startInHandle) {
    if (supportsFileSystemAccess()) {
      return openViaFileSystemAccess(startInHandle);
    }
    return openViaFileInput(fallbackInputEl);
  }

  async function readDroppedFiles(files) {
    if (!files || files.length === 0) {
      throw new Error('No file was provided.');
    }
    return readNewest(Array.prototype.slice.call(files), null, 'drop');
  }

  async function readDroppedFile(file, maybeHandle) {
    if (!file) {
      throw new Error('No file was provided.');
    }
    const validHandle = isValidFileHandle(maybeHandle) ? maybeHandle : null;
    return readFileResult(file, validHandle, validHandle ? 'fsa' : 'drop');
  }

  /* ------------------------------------------------------------------------
   * File Save Operations
   *
   * The app calls pickSaveHandle() FIRST, while the user's tap is still
   * "fresh" (browsers only allow pickers and share sheets for a few seconds
   * after a tap), and only then encrypts and writes.
   * ---------------------------------------------------------------------- */

  function serializeEnvelope(envelope) {
    return JSON.stringify(envelope, null, 2) + '\n';
  }

  // Returns a FileSystemFileHandle, or null if the user canceled.
  async function pickSaveHandle(options) {
    const opts = options || {};
    const pickerOpts = {
      suggestedName: ensureVaultFilename(opts.fileName),
      types: [
        {
          description: 'Encrypted Vault (.vault.json)',
          accept: {
            'application/json': ['.vault.json', '.json']
          }
        }
      ]
    };
    if (isValidFileHandle(opts.startInHandle)) {
      pickerOpts.startIn = opts.startInHandle;
    }
    try {
      return await global.showSaveFilePicker(pickerOpts);
    } catch (err) {
      if (err && err.name === 'AbortError') {
        return null;
      }
      if (pickerOpts.startIn) {
        delete pickerOpts.startIn;
        try {
          return await global.showSaveFilePicker(pickerOpts);
        } catch (retryErr) {
          if (retryErr && retryErr.name === 'AbortError') {
            return null;
          }
          throw retryErr;
        }
      }
      throw err;
    }
  }

  // Last-modified time of the file behind a handle, or null if unavailable
  async function getHandleLastModified(handle) {
    if (!isValidFileHandle(handle)) return null;
    try {
      const file = await handle.getFile();
      return file.lastModified || null;
    } catch (_) {
      return null;
    }
  }

  // Writes text to a handle; returns the new last-modified time (or null)
  async function writeToHandle(handle, text) {
    const writable = await handle.createWritable();
    try {
      await writable.write(text);
      await writable.close();
    } catch (err) {
      try {
        await writable.abort();
      } catch (_) {
        // Ignore
      }
      throw err;
    }
    return getHandleLastModified(handle);
  }

  function makeVaultFile(text, fileName) {
    return new File([text], ensureVaultFilename(fileName), { type: 'application/json' });
  }

  // True when this browser can hand a vault file to the system share sheet
  // (e.g. iOS "Save to Files"). Chrome on Android refuses .json files here.
  function canShareVaultFile() {
    if (!global.navigator || typeof global.navigator.share !== 'function' || typeof global.navigator.canShare !== 'function') {
      return false;
    }
    try {
      return global.navigator.canShare({ files: [makeVaultFile('{}', 'test.vault.json')] });
    } catch (_) {
      return false;
    }
  }

  // Resolves 'shared' or 'canceled'; rejects if sharing is not allowed
  async function shareVaultFile(text, fileName) {
    const file = makeVaultFile(text, fileName);
    try {
      await global.navigator.share({ files: [file], title: file.name });
      return 'shared';
    } catch (err) {
      if (err && err.name === 'AbortError') {
        return 'canceled';
      }
      throw err;
    }
  }

  function triggerBlobDownload(content, mimeType, fileName) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    link.rel = 'noopener';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 10000);
  }

  function downloadVaultFile(text, fileName) {
    triggerBlobDownload(text, 'application/json;charset=utf-8', ensureVaultFilename(fileName));
  }

  function downloadMarkdown(markdownText, fileName) {
    const base = fileName || 'diary-export.md';
    const safeName = base.toLowerCase().endsWith('.md') ? base : base + '.md';
    triggerBlobDownload(markdownText, 'text/markdown;charset=utf-8', safeName);
  }

  global.VaultStorage = Object.freeze({
    supportsFileSystemAccess,
    ensureVaultFilename,
    rememberVaultRef,
    loadRememberedVaultRef,
    forgetRememberedVaultRef,
    openFromHandle,
    openVaultFile,
    readDroppedFile,
    readDroppedFiles,
    serializeEnvelope,
    pickSaveHandle,
    getHandleLastModified,
    writeToHandle,
    canShareVaultFile,
    shareVaultFile,
    downloadVaultFile,
    downloadMarkdown
  });
})(window);
