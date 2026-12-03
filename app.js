/*
 * Personal Vault — Application logic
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
 * app.js — Personal Encrypted Diary & Static Secrets Vault
 *
 * Memory & security invariants:
 *   - Never persists plaintext, ciphertext, passphrases, or CryptoKeys in browser storage.
 *   - Decrypted vault and the non-extractable CryptoKey live only in this
 *     private closure and are dropped on Lock, page teardown, or after the
 *     inactivity timeout. The passphrase is NOT kept after key derivation.
 *   - Unsaved edits are sealed (encrypted) in memory when the vault locks.
 *   - Wall-clock check on visibilitychange ensures Android/iOS sleep cannot
 *     bypass the inactivity lock timeout.
 *   - Mobile-first responsive layout: full-width editor on narrow screens
 *     with slide-out Entries drawer; collapsible two-pane layout on wide screens.
 * ========================================================================== */

(function () {
  'use strict';

  const Crypto = window.VaultCrypto;
  const Storage = window.VaultStorage;

  const CLIPBOARD_CLEAR_SECONDS = 30;
  const DEFAULT_AUTOLOCK_MINUTES = 5;
  const UI_PREFS_KEY = 'personal_vault_ui_prefs';
  const FONT_SIZES = [14, 16, 18, 20, 23];
  const DEFAULT_FONT_SIZE = 16;

  /* ------------------------------------------------------------------------
   * Volatile Session State (Closure-Scoped Only — Never Persisted)
   * ---------------------------------------------------------------------- */
  const session = {
    unlocked: false,
    vault: null,              // Decrypted { schemaVersion, createdAt, updatedAt, entries, secrets }
    keyMaterial: null,        // { key (non-extractable CryptoKey), salt, kdfParams, check } while unlocked
    lastEnvelope: null,       // Ciphertext-only .vault.json envelope (retained across lock for re-unlock)
    fileHandle: null,         // FileSystemFileHandle (supporting browsers)
    fileLastModified: null,   // Disk modification time when opened/saved (detects outside changes)
    rememberedRef: null,      // Non-secret { fileName, handle, canReopenDirect }
    fileName: 'my.vault.json',
    isDirty: false,
    isBusy: false,
    sealing: false,           // True while unsaved edits are being encrypted after a lock
    editRev: 0,               // Increments on every edit (detects edits made during a save)
    vaultToken: 0,            // Changes when a different vault is opened, created, or closed
    unlockToken: 0,           // Changes on every lock (invalidates in-flight async work)

    activeTab: 'diary',       // 'diary' | 'secrets'
    selectedEntryId: null,
    entrySort: 'newest',      // 'newest' | 'alpha'
    searchQuery: '',
    activeTag: null,
    secretSearchQuery: '',

    sidebarHiddenDesktop: false,
    drawerOpenMobile: false,
    tagsEditorOpen: false,

    autoLockMinutes: DEFAULT_AUTOLOCK_MINUTES,
    lastActivityAt: Date.now(),
    lockCheckIntervalId: null,

    clipboardIntervalId: null,
    clipboardRemainingSec: 0,
    clipboardNeedsManualClear: false,

    revealedSecretIds: new Set(),
    editingSecretId: null,
    confirmCallback: null,
    confirmAltCallback: null,

    theme: 'system',          // 'system' | 'light' | 'dark'
    fontSize: DEFAULT_FONT_SIZE,
    lockOnHide: false,        // Lock immediately when the app goes to the background
    spellcheck: false,        // Browser spell check in the diary (may use an online service)
    saveMethod: 'share',      // Non-FSA browsers: 'share' (share sheet) or 'download'
    expandedView: false       // Fallback full-viewport mode when browser Fullscreen API is unavailable
  };

  /* ------------------------------------------------------------------------
   * DOM References
   * ---------------------------------------------------------------------- */
  const el = {
    // Hidden file input for upload fallback
    fileInput: document.getElementById('vaultFileInput'),

    themeColorMeta: document.getElementById('themeColorMeta'),

    // Lock / Welcome view
    lockView: document.getElementById('lockView'),
    lockThemeBtn: document.getElementById('lockThemeBtn'),
    lockFullscreenBtn: document.getElementById('lockFullscreenBtn'),
    lockAlert: document.getElementById('lockAlert'),
    welcomePanel: document.getElementById('welcomePanel'),
    unlockPanel: document.getElementById('unlockPanel'),
    createPanel: document.getElementById('createPanel'),
    dropZone: document.getElementById('dropZone'),

    rememberedVaultBox: document.getElementById('rememberedVaultBox'),
    rememberedFileName: document.getElementById('rememberedFileName'),
    rememberedHint: document.getElementById('rememberedHint'),
    reopenVaultBtn: document.getElementById('reopenVaultBtn'),
    forgetVaultBtn: document.getElementById('forgetVaultBtn'),

    openVaultBtn: document.getElementById('openVaultBtn'),
    showCreateBtn: document.getElementById('showCreateBtn'),

    unlockFileName: document.getElementById('unlockFileName'),
    unlockSealedNotice: document.getElementById('unlockSealedNotice'),
    unlockSavedAt: document.getElementById('unlockSavedAt'),
    unlockForm: document.getElementById('unlockForm'),
    unlockPassphrase: document.getElementById('unlockPassphrase'),
    toggleUnlockPass: document.getElementById('toggleUnlockPass'),
    unlockSubmitBtn: document.getElementById('unlockSubmitBtn'),
    switchVaultBtn: document.getElementById('switchVaultBtn'),

    createForm: document.getElementById('createForm'),
    createFileName: document.getElementById('createFileName'),
    createPassphrase: document.getElementById('createPassphrase'),
    createPassphraseConfirm: document.getElementById('createPassphraseConfirm'),
    toggleCreatePass: document.getElementById('toggleCreatePass'),
    createEntropyMeter: document.getElementById('createEntropyMeter'),
    createSubmitBtn: document.getElementById('createSubmitBtn'),
    cancelCreateBtn: document.getElementById('cancelCreateBtn'),

    // Main Unlocked Workspace
    appView: document.getElementById('appView'),
    exitExpandedBtn: document.getElementById('exitExpandedBtn'),
    toggleSidebarBtn: document.getElementById('toggleSidebarBtn'),
    entryCountBadge: document.getElementById('entryCountBadge'),
    tabDiaryBtn: document.getElementById('tabDiaryBtn'),
    tabSecretsBtn: document.getElementById('tabSecretsBtn'),
    saveBtn: document.getElementById('saveBtn'),
    unsavedIndicator: document.getElementById('unsavedIndicator'),
    fullscreenBtn: document.getElementById('fullscreenBtn'),
    settingsBtn: document.getElementById('settingsBtn'),
    lockBtn: document.getElementById('lockBtn'),

    // Diary Pane
    diarySection: document.getElementById('diarySection'),
    drawerBackdrop: document.getElementById('drawerBackdrop'),
    entrySidebar: document.getElementById('entrySidebar'),
    closeDrawerBtn: document.getElementById('closeDrawerBtn'),
    newEntryBtn: document.getElementById('newEntryBtn'),
    entrySearchInput: document.getElementById('entrySearchInput'),
    tagFilterBar: document.getElementById('tagFilterBar'),
    entryList: document.getElementById('entryList'),

    editorPane: document.getElementById('editorPane'),
    editorEmptyState: document.getElementById('editorEmptyState'),
    emptyNewEntryBtn: document.getElementById('emptyNewEntryBtn'),
    editorFormWrap: document.getElementById('editorFormWrap'),
    entryTimestamp: document.getElementById('entryTimestamp'),
    editorFontDecBtn: document.getElementById('editorFontDecBtn'),
    editorFontIncBtn: document.getElementById('editorFontIncBtn'),
    entryWordCount: document.getElementById('entryWordCount'),
    deleteEntryBtn: document.getElementById('deleteEntryBtn'),
    toggleTagsBtn: document.getElementById('toggleTagsBtn'),
    entryTitle: document.getElementById('entryTitle'),
    editorTagsRow: document.getElementById('editorTagsRow'),
    entryTagChips: document.getElementById('entryTagChips'),
    entryTagInput: document.getElementById('entryTagInput'),
    addTagBtn: document.getElementById('addTagBtn'),
    entryBody: document.getElementById('entryBody'),

    // Secrets Pane
    secretsSection: document.getElementById('secretsSection'),
    secretSearchInput: document.getElementById('secretSearchInput'),
    newSecretBtn: document.getElementById('newSecretBtn'),
    secretsList: document.getElementById('secretsList'),

    // Clipboard Banner & Toast
    clipboardBanner: document.getElementById('clipboardBanner'),
    clipboardBannerText: document.getElementById('clipboardBannerText'),
    clearClipboardNowBtn: document.getElementById('clearClipboardNowBtn'),
    toast: document.getElementById('toast'),

    // Modals
    secretModal: document.getElementById('secretModal'),
    secretModalTitle: document.getElementById('secretModalTitle'),
    secretForm: document.getElementById('secretForm'),
    secretLabelInput: document.getElementById('secretLabelInput'),
    secretNoteInput: document.getElementById('secretNoteInput'),
    secretValueInput: document.getElementById('secretValueInput'),
    toggleSecretModalVal: document.getElementById('toggleSecretModalVal'),
    cancelSecretModalBtn: document.getElementById('cancelSecretModalBtn'),

    settingsModal: document.getElementById('settingsModal'),
    closeSettingsBtn: document.getElementById('closeSettingsBtn'),
    fontSizeSelect: document.getElementById('fontSizeSelect'),
    settingsFontDecBtn: document.getElementById('settingsFontDecBtn'),
    settingsFontIncBtn: document.getElementById('settingsFontIncBtn'),
    settingsFileName: document.getElementById('settingsFileName'),
    settingsStorageMode: document.getElementById('settingsStorageMode'),
    autoLockSelect: document.getElementById('autoLockSelect'),
    autoLockCountdown: document.getElementById('autoLockCountdown'),
    lockOnHideCheck: document.getElementById('lockOnHideCheck'),
    spellcheckCheck: document.getElementById('spellcheckCheck'),
    saveMethodField: document.getElementById('saveMethodField'),
    saveMethodSelect: document.getElementById('saveMethodSelect'),
    settingsFullscreenBtn: document.getElementById('settingsFullscreenBtn'),
    saveAsBtn: document.getElementById('saveAsBtn'),
    openExportModalBtn: document.getElementById('openExportModalBtn'),
    openChangePassBtn: document.getElementById('openChangePassBtn'),
    openOtherVaultBtn: document.getElementById('openOtherVaultBtn'),
    forgetVaultSettingsBtn: document.getElementById('forgetVaultSettingsBtn'),

    exportModal: document.getElementById('exportModal'),
    exportForm: document.getElementById('exportForm'),
    exportAlert: document.getElementById('exportAlert'),
    exportPassphrase: document.getElementById('exportPassphrase'),
    exportSubmitBtn: document.getElementById('exportSubmitBtn'),
    cancelExportBtn: document.getElementById('cancelExportBtn'),

    changePassModal: document.getElementById('changePassModal'),
    changePassForm: document.getElementById('changePassForm'),
    changePassAlert: document.getElementById('changePassAlert'),
    currentPassInput: document.getElementById('currentPassInput'),
    newPassInput: document.getElementById('newPassInput'),
    confirmNewPassInput: document.getElementById('confirmNewPassInput'),
    changePassEntropyMeter: document.getElementById('changePassEntropyMeter'),
    changePassSubmitBtn: document.getElementById('changePassSubmitBtn'),
    cancelChangePassBtn: document.getElementById('cancelChangePassBtn'),

    confirmModal: document.getElementById('confirmModal'),
    confirmTitle: document.getElementById('confirmTitle'),
    confirmMessage: document.getElementById('confirmMessage'),
    confirmAcceptBtn: document.getElementById('confirmAcceptBtn'),
    confirmAltBtn: document.getElementById('confirmAltBtn'),
    confirmCancelBtn: document.getElementById('confirmCancelBtn')
  };

  /* ------------------------------------------------------------------------
   * Utility Helpers
   * ---------------------------------------------------------------------- */

  function generateId(prefix) {
    const bytes = new Uint8Array(8);
    window.crypto.getRandomValues(bytes);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return prefix + '_' + Date.now().toString(36) + '_' + hex;
  }

  // Yield a short tick so the browser repaints busy indicators before key derivation starts
  function nextPaint() {
    return new Promise(function (resolve) {
      window.requestAnimationFrame(function () {
        window.setTimeout(resolve, 25);
      });
    });
  }

  function formatLocalDatetimeInput(isoOrDate) {
    const d = isoOrDate ? new Date(isoOrDate) : new Date();
    if (Number.isNaN(d.getTime())) {
      return formatLocalDatetimeInput(new Date());
    }
    const pad = function (n) { return String(n).padStart(2, '0'); };
    return (
      d.getFullYear() + '-' +
      pad(d.getMonth() + 1) + '-' +
      pad(d.getDate()) + 'T' +
      pad(d.getHours()) + ':' +
      pad(d.getMinutes())
    );
  }

  function parseLocalDatetimeInput(val) {
    if (!val) return new Date().toISOString();
    const d = new Date(val);
    if (Number.isNaN(d.getTime())) return new Date().toISOString();
    return d.toISOString();
  }

  function formatDisplayDate(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  function countWords(text) {
    const trimmed = (text || '').trim();
    if (!trimmed) return 0;
    return trimmed.split(/\s+/).length;
  }

  function formatWordCount(words) {
    if (window.matchMedia('(max-width: 519px)').matches) {
      return words + 'w';
    }
    return words + (words === 1 ? ' word' : ' words');
  }

  function deriveEntryTitle(entry) {
    if (entry.title && entry.title.trim()) {
      return entry.title.trim();
    }
    return 'Untitled Entry';
  }

  function deriveEntrySnippet(entry) {
    const raw = (entry.body || '').replace(/\s+/g, ' ').trim();
    if (!raw) return 'No text yet';
    const words = raw.split(' ');
    let preview = words.slice(0, 10).join(' ');
    const wasWordTruncated = words.length > 10;
    if (preview.length > 68) {
      preview = preview.slice(0, 68).trimEnd();
      return preview + '…';
    }
    return wasWordTruncated ? preview + '…' : preview;
  }

  function isNarrowScreen() {
    return window.matchMedia('(max-width: 767px)').matches;
  }

  let toastTimerId = null;
  function showToast(message, isError) {
    el.toast.textContent = message;
    el.toast.classList.toggle('toast-error', Boolean(isError));
    el.toast.hidden = false;
    if (toastTimerId) {
      clearTimeout(toastTimerId);
    }
    toastTimerId = setTimeout(function () {
      el.toast.hidden = true;
      toastTimerId = null;
    }, 3600);
  }

  function setAlert(alertEl, message, type) {
    if (!message) {
      alertEl.textContent = '';
      alertEl.hidden = true;
      alertEl.className = 'alert';
      return;
    }
    alertEl.textContent = message;
    alertEl.className = 'alert ' + (type === 'info' ? 'alert-info' : 'alert-error');
    alertEl.hidden = false;
  }

  function updateEntropyReadout(passphrase, meterEl) {
    if (!passphrase) {
      meterEl.textContent = 'WiseHash increases PBKDF2 iterations for weaker passphrases.';
      meterEl.dataset.tier = '';
      return;
    }
    try {
      const info = Crypto.measureEntropy(passphrase);
      meterEl.textContent =
        'Entropy: ' + info.bits.toFixed(1) + ' bits (' + info.tier + ') · PBKDF2 iterations: ' + info.estimatedIterations.toLocaleString();
      meterEl.dataset.tier = info.tier.toLowerCase().replace(/\s+/g, '-');
    } catch (_) {
      meterEl.textContent = '';
    }
  }

  /* ------------------------------------------------------------------------
   * Hashili: pronounceable fingerprint shown one second after typing stops
   * ---------------------------------------------------------------------- */

  const HASHILI_DELAY_MS = 1000;
  const hashiliBindings = [];

  function bindHashili(inputEl) {
    if (!inputEl) return;
    const field = inputEl.closest('.field') || inputEl.parentElement;
    const out = document.createElement('p');
    out.className = 'hashili';
    out.setAttribute('aria-live', 'polite');
    out.title = 'Passphrase check code (hashili)';
    field.appendChild(out);

    const binding = { inputEl, out, timer: null };
    hashiliBindings.push(binding);

    inputEl.addEventListener('input', function () {
      clearTimeout(binding.timer);
      const value = inputEl.value;
      if (!value) {
        out.textContent = '';
        return;
      }
      out.textContent = '…';
      binding.timer = setTimeout(async function () {
        let code = '';
        try {
          code = await Crypto.hashili(value);
        } catch (_) {
          code = '';
        }
        // Ignore the result if the text changed (or was cleared) meanwhile
        if (inputEl.value === value && value) {
          out.textContent = code;
        }
      }, HASHILI_DELAY_MS);
    });
  }

  function clearAllHashili() {
    hashiliBindings.forEach(function (b) {
      clearTimeout(b.timer);
      b.out.textContent = '';
    });
  }

  function togglePasswordVisibility(inputEl, btnEl) {
    const isPassword = inputEl.type === 'password';
    inputEl.type = isPassword ? 'text' : 'password';
    btnEl.textContent = isPassword ? 'Hide' : 'Show';
    btnEl.setAttribute('aria-pressed', String(isPassword));
  }

  // options: { primary: true } for a non-destructive accept button,
  //          { alt: { label, fn } } for an optional third button
  function openConfirm(title, message, acceptLabel, onConfirm, options) {
    const opts = options || {};
    el.confirmTitle.textContent = title;
    el.confirmMessage.textContent = message;
    el.confirmAcceptBtn.textContent = acceptLabel || 'Confirm';
    el.confirmAcceptBtn.className = 'btn ' + (opts.primary ? 'btn-primary' : 'btn-danger');
    session.confirmCallback = onConfirm;
    if (opts.alt && typeof opts.alt.fn === 'function') {
      el.confirmAltBtn.textContent = opts.alt.label;
      el.confirmAltBtn.hidden = false;
      session.confirmAltCallback = opts.alt.fn;
    } else {
      el.confirmAltBtn.hidden = true;
      session.confirmAltCallback = null;
    }
    el.confirmModal.hidden = false;
    el.confirmAcceptBtn.focus();
  }

  function closeConfirm() {
    el.confirmModal.hidden = true;
    el.confirmAltBtn.hidden = true;
    session.confirmCallback = null;
    session.confirmAltCallback = null;
  }

  /* ------------------------------------------------------------------------
   * Theme & Font Size Preferences (Non-Secret UI Settings)
   * ---------------------------------------------------------------------- */

  function saveUiPrefs() {
    try {
      if (window.localStorage) {
        window.localStorage.setItem(
          UI_PREFS_KEY,
          JSON.stringify({
            theme: session.theme,
            fontSize: session.fontSize,
            entrySort: session.entrySort,
            autoLockMinutes: session.autoLockMinutes,
            lockOnHide: session.lockOnHide,
            spellcheck: session.spellcheck,
            saveMethod: session.saveMethod
          })
        );
      }
    } catch (_) {
      // Ignore storage restrictions
    }
  }

  function loadUiPrefs() {
    try {
      if (!window.localStorage) return;
      const raw = window.localStorage.getItem(UI_PREFS_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        if (parsed.theme === 'light' || parsed.theme === 'dark' || parsed.theme === 'system') {
          session.theme = parsed.theme;
        }
        const sizeNum = Number(parsed.fontSize);
        if (FONT_SIZES.indexOf(sizeNum) !== -1) {
          session.fontSize = sizeNum;
        }
        if (parsed.entrySort === 'newest' || parsed.entrySort === 'alpha') {
          session.entrySort = parsed.entrySort;
        }
        const lockMins = Number(parsed.autoLockMinutes);
        if ([1, 2, 5, 10, 15, 30].indexOf(lockMins) !== -1) {
          session.autoLockMinutes = lockMins;
        }
        session.lockOnHide = parsed.lockOnHide === true;
        session.spellcheck = parsed.spellcheck === true;
        if (parsed.saveMethod === 'share' || parsed.saveMethod === 'download') {
          session.saveMethod = parsed.saveMethod;
        }
      }
    } catch (_) {
      // Ignore malformed or blocked storage
    }
  }

  function applyEntrySort(sortMode, persist) {
    const valid = sortMode === 'alpha' ? 'alpha' : 'newest';
    session.entrySort = valid;

    const sortBtns = document.querySelectorAll('.entry-sort-btn');
    for (let i = 0; i < sortBtns.length; i++) {
      const btn = sortBtns[i];
      const active = btn.dataset.sortValue === valid;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-checked', String(active));
    }

    if (persist) {
      saveUiPrefs();
    }
    if (session.unlocked) {
      renderDiarySidebar();
    }
  }

  function updateThemeColorMeta() {
    if (!el.themeColorMeta) return;
    const isDark =
      session.theme === 'dark' ||
      (session.theme === 'system' &&
        window.matchMedia &&
        window.matchMedia('(prefers-color-scheme: dark)').matches);
    el.themeColorMeta.setAttribute('content', isDark ? '#13161a' : '#f6f5f2');
  }

  function applyTheme(themeName, persist) {
    const valid = themeName === 'light' || themeName === 'dark' ? themeName : 'system';
    session.theme = valid;

    if (valid === 'system') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.setAttribute('data-theme', valid);
    }

    const labelMap = { system: 'Theme: Auto', light: 'Theme: Light', dark: 'Theme: Dark' };
    if (el.lockThemeBtn) {
      el.lockThemeBtn.textContent = labelMap[valid];
    }

    const choiceBtns = document.querySelectorAll('.theme-choice-btn');
    for (let i = 0; i < choiceBtns.length; i++) {
      const btn = choiceBtns[i];
      const active = btn.dataset.themeValue === valid;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-checked', String(active));
    }

    updateThemeColorMeta();
    if (persist) {
      saveUiPrefs();
    }
  }

  function cycleTheme() {
    const order = ['system', 'light', 'dark'];
    const next = order[(order.indexOf(session.theme) + 1) % order.length];
    applyTheme(next, true);
  }

  function applyFontSize(sizePx, persist) {
    const num = Number(sizePx);
    const chosen = FONT_SIZES.indexOf(num) !== -1 ? num : DEFAULT_FONT_SIZE;
    session.fontSize = chosen;

    document.documentElement.style.setProperty('--editor-font-size', chosen + 'px');

    if (el.fontSizeSelect) {
      el.fontSizeSelect.value = String(chosen);
    }

    const idx = FONT_SIZES.indexOf(chosen);
    const atMin = idx <= 0;
    const atMax = idx >= FONT_SIZES.length - 1;

    [el.editorFontDecBtn, el.settingsFontDecBtn].forEach(function (btn) {
      if (btn) btn.disabled = atMin;
    });
    [el.editorFontIncBtn, el.settingsFontIncBtn].forEach(function (btn) {
      if (btn) btn.disabled = atMax;
    });

    if (persist) {
      saveUiPrefs();
    }
  }

  function stepFontSize(delta) {
    recordActivity();
    const idx = FONT_SIZES.indexOf(session.fontSize);
    const currentIdx = idx === -1 ? FONT_SIZES.indexOf(DEFAULT_FONT_SIZE) : idx;
    const nextIdx = Math.max(0, Math.min(FONT_SIZES.length - 1, currentIdx + delta));
    applyFontSize(FONT_SIZES[nextIdx], true);
  }

  function bindBackdropDismiss(overlayEl, closeFn) {
    if (!overlayEl || typeof closeFn !== 'function') return;
    let pointerStartedOnBackdrop = false;

    overlayEl.addEventListener('pointerdown', function (e) {
      pointerStartedOnBackdrop = e.target === overlayEl;
    });

    overlayEl.addEventListener('click', function (e) {
      if (pointerStartedOnBackdrop && e.target === overlayEl) {
        closeFn();
      }
      pointerStartedOnBackdrop = false;
    });
  }

  /* ------------------------------------------------------------------------
   * Fullscreen Support (Native Fullscreen API + Mobile Zen Fallback)
   * ---------------------------------------------------------------------- */

  function getFullscreenElement() {
    return (
      document.fullscreenElement ||
      document.webkitFullscreenElement ||
      document.msFullscreenElement ||
      null
    );
  }

  function isFullscreenActive() {
    return Boolean(getFullscreenElement()) || session.expandedView;
  }

  function setExpandedView(active) {
    session.expandedView = Boolean(active);
    document.documentElement.classList.toggle('app-expanded-view', session.expandedView);
    syncFullscreenUI();
  }

  function syncFullscreenUI() {
    const active = isFullscreenActive();
    [el.fullscreenBtn, el.lockFullscreenBtn].forEach(function (btn) {
      if (!btn) return;
      btn.setAttribute('aria-pressed', String(active));
      btn.textContent = active ? '⤢' : '⛶';
      btn.title = active ? 'Exit full screen' : 'Enter full screen';
      btn.setAttribute('aria-label', active ? 'Exit full screen' : 'Enter full screen');
    });
    if (el.settingsFullscreenBtn) {
      el.settingsFullscreenBtn.textContent = active ? 'Exit Full Screen' : 'Enter Full Screen';
    }
  }

  async function enterFullscreen() {
    const root = document.documentElement;
    const req =
      root.requestFullscreen ||
      root.webkitRequestFullscreen ||
      root.msRequestFullscreen;

    if (typeof req === 'function') {
      try {
        // navigationUI: 'hide' requests Android Chrome to hide navigation & status bars
        const result = req.call(root, { navigationUI: 'hide' });
        if (result && typeof result.then === 'function') {
          await result;
        }
        syncFullscreenUI();
        return;
      } catch (_) {
        // Vendor implementations without options object or blocked by browser policy
        try {
          const fallbackCall = req.call(root);
          if (fallbackCall && typeof fallbackCall.then === 'function') {
            await fallbackCall;
          }
          syncFullscreenUI();
          return;
        } catch (err2) {
          // Fall through to in-app expanded view
        }
      }
    }

    // Fallback for browsers without Fullscreen API (e.g. iPhone Safari)
    if (session.unlocked) {
      setExpandedView(true);
      showToast('Expanded full-screen view. Tip: use "Add to Home Screen" to hide browser bars.');
    } else {
      showToast('Browser full-screen is restricted on this device. Try "Add to Home Screen".');
    }
  }

  async function exitFullscreen() {
    if (session.expandedView) {
      setExpandedView(false);
    }
    if (getFullscreenElement()) {
      const exitFn =
        document.exitFullscreen ||
        document.webkitExitFullscreen ||
        document.msExitFullscreen;
      if (typeof exitFn === 'function') {
        try {
          const res = exitFn.call(document);
          if (res && typeof res.then === 'function') {
            await res;
          }
        } catch (_) {
          // Ignore
        }
      }
    }
    syncFullscreenUI();
  }

  function toggleFullscreen() {
    recordActivity();
    if (isFullscreenActive()) {
      exitFullscreen();
    } else {
      enterFullscreen();
    }
  }

  /* ------------------------------------------------------------------------
   * Dirty State & Auto-Lock Activity Tracking
   * ---------------------------------------------------------------------- */

  function markDirty(dirty) {
    if (dirty) {
      session.editRev += 1;
    }
    session.isDirty = Boolean(dirty);
    el.unsavedIndicator.hidden = !session.isDirty;
    el.saveBtn.classList.toggle('btn-dirty', session.isDirty);
    el.saveBtn.title = session.isDirty
      ? 'Save unsaved changes to .vault.json'
      : 'Save vault to .vault.json';
  }

  function recordActivity() {
    if (!session.unlocked) return;
    session.lastActivityAt = Date.now();
  }

  let lastActivityTouch = 0;
  function onUserActivity() {
    if (!session.unlocked) return;
    const now = Date.now();
    if (now - lastActivityTouch >= 1000) {
      lastActivityTouch = now;
      session.lastActivityAt = now;
    }
  }

  function checkAutoLockTimeout() {
    if (!session.unlocked) return;
    const timeoutMs = session.autoLockMinutes * 60 * 1000;
    const elapsed = Date.now() - session.lastActivityAt;
    const remainingMs = Math.max(0, timeoutMs - elapsed);

    if (!el.settingsModal.hidden) {
      const totalSec = Math.ceil(remainingMs / 1000);
      const mins = Math.floor(totalSec / 60);
      const secs = String(totalSec % 60).padStart(2, '0');
      el.autoLockCountdown.textContent = 'Auto-locks in ' + mins + ':' + secs;
    }

    if (elapsed >= timeoutMs) {
      lockVault('Vault locked automatically after ' + session.autoLockMinutes + ' minute(s) of inactivity.');
    }
  }

  function startAutoLockMonitor() {
    stopAutoLockMonitor();
    session.lastActivityAt = Date.now();
    session.lockCheckIntervalId = window.setInterval(checkAutoLockTimeout, 1000);
  }

  function stopAutoLockMonitor() {
    if (session.lockCheckIntervalId) {
      clearInterval(session.lockCheckIntervalId);
      session.lockCheckIntervalId = null;
    }
  }

  /* ------------------------------------------------------------------------
   * Clipboard Copy & 30-Second Auto-Clear
   * ---------------------------------------------------------------------- */

  function stopClipboardTimer() {
    if (session.clipboardIntervalId) {
      clearInterval(session.clipboardIntervalId);
      session.clipboardIntervalId = null;
    }
    session.clipboardRemainingSec = 0;
    session.clipboardNeedsManualClear = false;
  }

  async function writeClipboardText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
    // Fallback for restricted contexts
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } finally {
      document.body.removeChild(ta);
    }
    if (!ok) {
      throw new Error('Clipboard write failed.');
    }
    return true;
  }

  async function attemptClearClipboard(silent) {
    stopClipboardTimer();
    try {
      await writeClipboardText('');
      el.clipboardBanner.hidden = true;
      if (!silent) {
        showToast('Clipboard cleared.');
      }
    } catch (_) {
      if (!silent && session.unlocked) {
        session.clipboardNeedsManualClear = true;
        el.clipboardBannerText.textContent =
          'Auto-clear blocked while tab was inactive. Tap to clear clipboard.';
        el.clearClipboardNowBtn.textContent = 'Clear Clipboard';
        el.clipboardBanner.hidden = false;
      }
    }
  }

  async function copySecretWithCountdown(secretValue, label) {
    try {
      await writeClipboardText(secretValue);
    } catch (_) {
      showToast('Could not copy to clipboard on this browser.', true);
      return;
    }

    stopClipboardTimer();
    session.clipboardRemainingSec = CLIPBOARD_CLEAR_SECONDS;
    el.clearClipboardNowBtn.textContent = 'Clear Now';
    el.clipboardBannerText.textContent =
      'Copied "' + label + '" · Clearing clipboard in ' + session.clipboardRemainingSec + 's';
    el.clipboardBanner.hidden = false;

    session.clipboardIntervalId = window.setInterval(function () {
      session.clipboardRemainingSec -= 1;
      if (session.clipboardRemainingSec <= 0) {
        attemptClearClipboard(false);
      } else {
        el.clipboardBannerText.textContent =
          'Copied "' + label + '" · Clearing clipboard in ' + session.clipboardRemainingSec + 's';
      }
    }, 1000);
  }

  /* ------------------------------------------------------------------------
   * Lock, DOM Wipe & View Switching
   * ---------------------------------------------------------------------- */

  function clearDecryptedDom() {
    clearAllHashili();
    // Diary DOM
    el.entrySearchInput.value = '';
    el.tagFilterBar.textContent = '';
    el.entryList.textContent = '';
    el.entryCountBadge.textContent = '0';
    el.entryTimestamp.value = '';
    el.entryWordCount.textContent = formatWordCount(0);
    el.entryTitle.value = '';
    el.editorTagsRow.hidden = true;
    el.toggleTagsBtn.setAttribute('aria-expanded', 'false');
    el.toggleTagsBtn.classList.remove('has-tags');
    el.toggleTagsBtn.textContent = '#';
    el.entryTagChips.textContent = '';
    el.entryTagInput.value = '';
    el.entryBody.value = '';

    // Secrets DOM
    el.secretSearchInput.value = '';
    el.secretsList.textContent = '';

    // Modals & sensitive inputs
    el.secretLabelInput.value = '';
    el.secretNoteInput.value = '';
    el.secretValueInput.value = '';
    el.secretValueInput.type = 'password';
    el.toggleSecretModalVal.textContent = 'Show';

    el.exportPassphrase.value = '';
    el.currentPassInput.value = '';
    el.newPassInput.value = '';
    el.confirmNewPassInput.value = '';

    el.secretModal.hidden = true;
    el.settingsModal.hidden = true;
    el.exportModal.hidden = true;
    el.changePassModal.hidden = true;
    el.confirmModal.hidden = true;
    el.clipboardBanner.hidden = true;
  }

  function renderRememberedVaultUI() {
    const ref = session.rememberedRef;
    if (!ref || !ref.fileName) {
      el.rememberedVaultBox.hidden = true;
      el.openVaultBtn.className = 'btn btn-primary btn-block';
      el.openVaultBtn.textContent = 'Open .vault.json File';
      return;
    }

    el.rememberedVaultBox.hidden = false;
    el.rememberedFileName.textContent = ref.fileName;

    if (ref.canReopenDirect) {
      el.rememberedHint.textContent =
        'Saved file location remembered. Tap below to reopen directly without browsing folders.';
      el.reopenVaultBtn.textContent = 'Reopen ' + ref.fileName;
      el.openVaultBtn.className = 'btn btn-secondary btn-block';
      el.openVaultBtn.textContent = 'Open Another .vault.json…';
    } else {
      el.rememberedHint.textContent =
        'Last vault filename remembered. Mobile & non-FSA browsers require picking the file again for security.';
      el.reopenVaultBtn.textContent = 'Select ' + ref.fileName + '…';
      el.openVaultBtn.className = 'btn btn-secondary btn-block';
      el.openVaultBtn.textContent = 'Open Another .vault.json…';
    }
  }

  function showLockPanel(panelName) {
    clearAllHashili();
    el.welcomePanel.hidden = panelName !== 'welcome';
    el.unlockPanel.hidden = panelName !== 'unlock';
    el.createPanel.hidden = panelName !== 'create';
    setAlert(el.lockAlert, '');

    if (panelName === 'welcome') {
      renderRememberedVaultUI();
    } else if (panelName === 'unlock') {
      el.unlockFileName.textContent = session.fileName;
      el.unlockSealedNotice.hidden = !session.isDirty;
      renderUnlockSavedAt();
      setSealingUI(session.sealing);
      el.unlockPassphrase.value = '';
      el.unlockPassphrase.type = 'password';
      el.toggleUnlockPass.textContent = 'Show';
      window.setTimeout(function () {
        el.unlockPassphrase.focus();
      }, 30);
    } else if (panelName === 'create') {
      el.createFileName.value = session.fileName || 'my.vault.json';
      el.createPassphrase.value = '';
      el.createPassphraseConfirm.value = '';
      el.createPassphrase.type = 'password';
      el.createPassphraseConfirm.type = 'password';
      el.toggleCreatePass.textContent = 'Show';
      updateEntropyReadout('', el.createEntropyMeter);
      window.setTimeout(function () {
        el.createPassphrase.focus();
      }, 30);
    }
  }

  function renderUnlockSavedAt() {
    const env = session.lastEnvelope;
    if (!env || session.isDirty || !env.savedAt) {
      el.unlockSavedAt.hidden = true;
      return;
    }
    el.unlockSavedAt.textContent = 'Last saved ' + formatDisplayDate(env.savedAt);
    el.unlockSavedAt.hidden = false;
  }

  function setSealingUI(active) {
    el.unlockSubmitBtn.disabled = active;
    el.unlockSubmitBtn.textContent = active ? 'Sealing vault…' : 'Unlock Vault';
    el.switchVaultBtn.disabled = active;
  }

  function lockVault(reasonMessage) {
    const hadClipboardActive = Boolean(session.clipboardIntervalId) || session.clipboardNeedsManualClear;

    // Capture local snapshot ONLY if unsaved changes need to be sealed into ciphertext-only RAM envelope
    const shouldSealDirty = Boolean(session.unlocked && session.isDirty && session.vault && session.keyMaterial);
    const dirtySnapshot = shouldSealDirty ? session.vault : null;
    const sealKey = shouldSealDirty ? session.keyMaterial : null;
    const vaultToken = session.vaultToken;

    // Invalidate any in-flight save/export/re-key so it cannot restore keys after the lock
    session.unlockToken += 1;
    if (sidebarRenderTimer) {
      clearTimeout(sidebarRenderTimer);
      sidebarRenderTimer = null;
    }

    // 1. Immediately hide workspace & wipe DOM before anything else
    if (session.expandedView) {
      setExpandedView(false);
    }
    el.appView.hidden = true;
    el.lockView.hidden = false;
    clearDecryptedDom();

    // 2. Discard all plaintext, passphrase, and CryptoKey references from session
    session.unlocked = false;
    session.vault = null;
    session.keyMaterial = null;
    session.selectedEntryId = null;
    session.searchQuery = '';
    session.activeTag = null;
    session.secretSearchQuery = '';
    session.drawerOpenMobile = false;
    session.tagsEditorOpen = false;
    session.revealedSecretIds.clear();
    session.editingSecretId = null;
    session.confirmCallback = null;
    session.confirmAltCallback = null;
    if (shouldSealDirty) {
      session.sealing = true;
    }

    stopAutoLockMonitor();

    if (hadClipboardActive) {
      attemptClearClipboard(true);
    }

    if (session.lastEnvelope || shouldSealDirty) {
      showLockPanel('unlock');
    } else {
      showLockPanel('welcome');
    }

    if (reasonMessage) {
      setAlert(el.lockAlert, reasonMessage, 'info');
    }

    // 3. If user had unsaved edits when auto-lock/manual lock fired, seal them
    //    into ciphertext-only lastEnvelope (fresh IV) so no draft is lost
    //    while no plaintext or key remains referenced afterwards.
    if (shouldSealDirty) {
      setSealingUI(true);
      Crypto.encryptWithKey(dirtySnapshot, sealKey)
        .then(function (envelope) {
          if (session.vaultToken === vaultToken) {
            session.lastEnvelope = envelope;
          }
        })
        .catch(function () {
          if (session.vaultToken === vaultToken) {
            session.isDirty = false;
            el.unlockSealedNotice.hidden = true;
            setAlert(
              el.lockAlert,
              'Could not seal your unsaved edits in memory, so they were discarded. The last saved version is still available.',
              'error'
            );
          }
        })
        .finally(function () {
          session.sealing = false;
          setSealingUI(false);
          renderUnlockSavedAt();
        });
    }
  }

  function closeVaultCompletely() {
    session.vaultToken += 1;
    session.lastEnvelope = null;
    session.fileHandle = null;
    session.fileLastModified = null;
    session.fileName = (session.rememberedRef && session.rememberedRef.fileName) || 'my.vault.json';
    session.isDirty = false;
    showLockPanel('welcome');
  }

  function enterUnlockedWorkspace() {
    el.lockView.hidden = true;
    el.appView.hidden = false;
    setAlert(el.lockAlert, '');
    startAutoLockMonitor();
    markDirty(session.isDirty);
    applySpellcheck();

    // Select most recent diary entry automatically if available
    const sorted = getSortedEntries();
    session.selectedEntryId = sorted.length > 0 ? sorted[0].id : null;
    session.activeTab = 'diary';
    session.drawerOpenMobile = false;

    applyTabUI();
    applySidebarUI();
    renderDiarySidebar();
    renderEditor();
    renderSecrets();
  }

  /* ------------------------------------------------------------------------
   * Vault Open, Create, Unlock & Save Flows
   * ---------------------------------------------------------------------- */

  async function persistLastVaultRef(fileName, handle) {
    session.rememberedRef = await Storage.rememberVaultRef(fileName, handle);
  }

  // Tells the user which copy was opened when several were selected
  function describePickedCopy(opened) {
    if (!opened || !opened.candidateCount || opened.candidateCount < 2) return '';
    let msg = 'Opened the newest of ' + opened.candidateCount + ' files: "' + opened.fileName + '"';
    if (opened.envelope && opened.envelope.savedAt) {
      msg += ', saved ' + formatDisplayDate(opened.envelope.savedAt);
    }
    msg += '.';
    if (opened.unreadableCount) {
      msg += ' ' + opened.unreadableCount + ' file(s) were not vaults and were skipped.';
    }
    return msg;
  }

  async function handleOpenVaultClick() {
    if (session.isBusy || session.sealing) return;
    setAlert(el.lockAlert, '');

    try {
      const startInHandle = session.fileHandle || (session.rememberedRef && session.rememberedRef.handle) || null;
      const opened = await Storage.openVaultFile(el.fileInput, startInHandle);
      if (!opened) return; // User canceled picker

      // Validate envelope schema up front before prompting for passphrase
      Crypto.validateEnvelope(opened.envelope);

      session.vaultToken += 1;
      session.lastEnvelope = opened.envelope;
      session.fileHandle = opened.handle;
      session.fileLastModified = opened.lastModified;
      session.fileName = opened.fileName;
      session.isDirty = false;
      await persistLastVaultRef(opened.fileName, opened.handle);

      const pickedMsg = describePickedCopy(opened);
      if (session.unlocked) {
        lockVault(pickedMsg || 'Loaded "' + opened.fileName + '". Enter passphrase to unlock.');
      } else {
        showLockPanel('unlock');
        if (pickedMsg) setAlert(el.lockAlert, pickedMsg, 'info');
      }
    } catch (err) {
      const msg = err && err.message ? err.message : 'Could not open vault file.';
      if (session.unlocked) {
        showToast(msg, true);
      } else {
        setAlert(el.lockAlert, msg, 'error');
      }
    }
  }

  async function handleReopenRememberedClick() {
    if (session.isBusy || session.sealing) return;
    setAlert(el.lockAlert, '');

    const ref = session.rememberedRef;
    if (!ref) {
      handleOpenVaultClick();
      return;
    }

    if (!ref.canReopenDirect || !ref.handle) {
      handleOpenVaultClick();
      return;
    }

    try {
      const opened = await Storage.openFromHandle(ref.handle, { interactive: true });
      if (opened.needsPermission) {
        setAlert(el.lockAlert, 'File access permission was not granted. Use "Open Another" to select the file.', 'error');
        return;
      }

      Crypto.validateEnvelope(opened.envelope);
      session.vaultToken += 1;
      session.lastEnvelope = opened.envelope;
      session.fileHandle = opened.handle;
      session.fileLastModified = opened.lastModified;
      session.fileName = opened.fileName;
      session.isDirty = false;
      showLockPanel('unlock');
      if (opened.readOnly) {
        setAlert(el.lockAlert, 'Opened in read-only mode; Save will ask where to write updates.', 'info');
      }
    } catch (err) {
      // File may have been moved or deleted on disk
      const detail = err && err.name === 'NotFoundError'
        ? 'The remembered file "' + ref.fileName + '" was moved or deleted. Please locate it again.'
        : (err && err.message ? err.message : 'Could not reopen remembered vault file.');
      setAlert(el.lockAlert, detail, 'error');
    }
  }

  async function handleForgetRememberedVault() {
    await Storage.forgetRememberedVaultRef();
    session.rememberedRef = null;
    if (!session.unlocked && !session.lastEnvelope) {
      session.fileName = 'my.vault.json';
      renderRememberedVaultUI();
    }
    el.forgetVaultSettingsBtn.hidden = true;
    showToast('Remembered vault reference cleared.');
  }

  async function handleUnlockSubmit(evt) {
    evt.preventDefault();
    if (session.isBusy || session.sealing) return;

    const passphrase = el.unlockPassphrase.value;
    if (!passphrase) {
      setAlert(el.lockAlert, 'Enter your master passphrase.', 'error');
      return;
    }
    if (!session.lastEnvelope) {
      setAlert(el.lockAlert, 'No vault file is loaded. Open or create a vault first.', 'error');
      return;
    }

    session.isBusy = true;
    el.unlockSubmitBtn.disabled = true;
    el.unlockSubmitBtn.textContent = 'Deriving key…';
    setAlert(el.lockAlert, '');

    try {
      await nextPaint();
      const vaultToken = session.vaultToken;
      const envelope = session.lastEnvelope;
      const result = await Crypto.openVault(envelope, passphrase);
      if (session.vaultToken !== vaultToken || session.lastEnvelope !== envelope) {
        return; // A different vault was loaded meanwhile
      }

      // Only mutate session state AFTER decryption & payload validation succeed.
      // The passphrase is not kept: later saves reuse the derived key.
      session.vault = normalizeLoadedVault(result.payload);
      session.keyMaterial = result.keyMaterial;
      session.unlocked = true;

      el.unlockPassphrase.value = '';
      enterUnlockedWorkspace();
    } catch (err) {
      // Explicit failure guard: do NOT alter or wipe any in-memory state on failure
      setAlert(
        el.lockAlert,
        err && err.message ? err.message : 'Decryption failed.',
        'error'
      );
      el.unlockPassphrase.select();
    } finally {
      session.isBusy = false;
      setSealingUI(session.sealing);
    }
  }

  async function handleCreateSubmit(evt) {
    evt.preventDefault();
    if (session.isBusy) return;

    const pass1 = el.createPassphrase.value;
    const pass2 = el.createPassphraseConfirm.value;
    const rawName = el.createFileName.value.trim();

    if (!pass1) {
      setAlert(el.lockAlert, 'Choose a master passphrase.', 'error');
      return;
    }
    if (pass1.trim() !== pass2.trim()) {
      setAlert(el.lockAlert, 'Passphrases do not match.', 'error');
      return;
    }

    session.isBusy = true;
    el.createSubmitBtn.disabled = true;
    el.createSubmitBtn.textContent = 'Deriving key…';
    setAlert(el.lockAlert, '');

    try {
      await nextPaint();
      const keyMaterial = await Crypto.createKeyMaterial(pass1);
      const newVault = Crypto.createEmptyVault();

      // Start with one ready-to-write entry so phone users can start typing immediately
      const firstEntry = createEntryObject();
      newVault.entries.push(firstEntry);

      const envelope = await Crypto.encryptWithKey(newVault, keyMaterial);

      session.vaultToken += 1;
      session.vault = newVault;
      session.keyMaterial = keyMaterial;
      session.lastEnvelope = envelope;
      session.fileHandle = null;
      session.fileLastModified = null;
      session.fileName = Storage.ensureVaultFilename(rawName || 'my.vault.json');
      session.isDirty = true;
      session.unlocked = true;

      el.createPassphrase.value = '';
      el.createPassphraseConfirm.value = '';

      enterUnlockedWorkspace();
      // Ask right away; the tap on "Save Now" lets the browser show its file picker
      openConfirm(
        'Save Your New Vault',
        'Your new vault exists only in this browser tab until it is saved to a file. Save ' + session.fileName + ' now?',
        'Save Now',
        function () { handleSaveVault(false); },
        { primary: true }
      );
    } catch (err) {
      setAlert(
        el.lockAlert,
        err && err.message ? err.message : 'Could not create vault.',
        'error'
      );
    } finally {
      session.isBusy = false;
      el.createSubmitBtn.disabled = false;
      el.createSubmitBtn.textContent = 'Create & Unlock';
    }
  }

  function describeSaveMethod() {
    if (Storage.supportsFileSystemAccess()) {
      return 'Direct file save (File System Access API)';
    }
    if (session.saveMethod === 'share' && Storage.canShareVaultFile()) {
      return 'Share sheet (choose "Save to Files" or a cloud drive)';
    }
    return 'Download (a new copy goes to your Downloads folder on each save)';
  }

  async function handleSaveVault(forceSaveAs, skipConflictCheck) {
    if (!session.unlocked || !session.vault || !session.keyMaterial || session.isBusy) return;
    recordActivity();

    const vaultToken = session.vaultToken;
    const unlockToken = session.unlockToken;
    const vault = session.vault;
    const keyMaterial = session.keyMaterial;
    const revAtStart = session.editRev;
    const fileName = session.fileName;
    const useFsa = Storage.supportsFileSystemAccess();
    const startInHandle = session.fileHandle || (session.rememberedRef && session.rememberedRef.handle) || null;

    session.isBusy = true;
    const originalText = el.saveBtn.dataset.label || 'Save';
    el.saveBtn.disabled = true;
    el.saveBtn.querySelector('.save-label').textContent = 'Saving…';

    try {
      let handle = null;
      let savedName = fileName;
      let lastModified = null;
      let method;

      if (useFsa) {
        handle = forceSaveAs ? null : session.fileHandle;
        if (!handle) {
          // Picker FIRST, while the tap still counts as a user gesture
          handle = await Storage.pickSaveHandle({ fileName, startInHandle });
          if (!handle) {
            return; // User canceled Save As dialog
          }
        } else if (!skipConflictCheck && session.fileLastModified) {
          const diskModified = await Storage.getHandleLastModified(handle);
          if (diskModified && diskModified !== session.fileLastModified) {
            openConfirm(
              'File Changed on Disk',
              '"' + fileName + '" was modified after you opened it here (for example by cloud sync from another device). Saving now will overwrite those changes.',
              'Overwrite',
              function () { handleSaveVault(false, true); },
              { alt: { label: 'Save As…', fn: function () { handleSaveVault(true); } } }
            );
            return;
          }
        }
        savedName = handle.name || fileName;
      }

      vault.updatedAt = new Date().toISOString();
      // Fast: reuses the key derived at unlock; fresh 12-byte IV on every save
      const envelope = await Crypto.encryptWithKey(vault, keyMaterial);
      const jsonText = Storage.serializeEnvelope(envelope);

      if (useFsa) {
        try {
          lastModified = await Storage.writeToHandle(handle, jsonText);
        } catch (writeErr) {
          if (handle === session.fileHandle && !forceSaveAs) {
            openConfirm(
              'Could Not Write File',
              'The vault file could not be written (it may have been moved, or permission was withdrawn). Choose where to save it?',
              'Save As…',
              function () { handleSaveVault(true); },
              { primary: true }
            );
            return;
          }
          throw writeErr;
        }
        method = 'fsa';
      } else if (session.saveMethod === 'share' && Storage.canShareVaultFile()) {
        let outcome = null;
        try {
          outcome = await Storage.shareVaultFile(jsonText, fileName);
        } catch (_) {
          outcome = null; // Share not allowed here; fall back to download
        }
        if (outcome === 'canceled') {
          showToast('Share canceled; the vault was not saved.', true);
          return;
        }
        if (outcome === 'shared') {
          method = 'share';
        } else {
          Storage.downloadVaultFile(jsonText, fileName);
          method = 'download';
        }
      } else {
        Storage.downloadVaultFile(jsonText, fileName);
        method = 'download';
      }

      // Results apply only to the same vault; key state only to the same unlock
      if (session.vaultToken === vaultToken) {
        session.fileHandle = useFsa ? handle : null;
        session.fileName = savedName;
        session.fileLastModified = lastModified;
        await persistLastVaultRef(savedName, session.fileHandle);
        if (session.unlockToken === unlockToken) {
          session.lastEnvelope = envelope;
          // Edits typed while the file was being written stay marked unsaved
          if (session.editRev === revAtStart) {
            markDirty(false);
          }
        }
      }

      if (method === 'fsa') {
        showToast('Encrypted & saved to ' + savedName);
      } else if (method === 'share') {
        showToast('Encrypted ' + savedName + ' sent to the share sheet.');
      } else {
        showToast('Encrypted & downloaded ' + savedName);
      }
    } catch (err) {
      showToast(
        'Save failed: ' + (err && err.message ? err.message : 'Unknown error'),
        true
      );
    } finally {
      session.isBusy = false;
      el.saveBtn.disabled = false;
      el.saveBtn.querySelector('.save-label').textContent = originalText;
    }
  }

  function normalizeLoadedVault(payload) {
    const entries = Array.isArray(payload.entries)
      ? payload.entries.map(function (item) {
          return {
            id: typeof item.id === 'string' && item.id ? item.id : generateId('e'),
            title: typeof item.title === 'string' ? item.title : '',
            body: typeof item.body === 'string' ? item.body : '',
            timestamp: typeof item.timestamp === 'string' && item.timestamp ? item.timestamp : new Date().toISOString(),
            tags: Array.isArray(item.tags)
              ? item.tags.filter(function (t) { return typeof t === 'string' && t.trim(); })
              : []
          };
        })
      : [];

    const secrets = Array.isArray(payload.secrets)
      ? payload.secrets.map(function (item) {
          return {
            id: typeof item.id === 'string' && item.id ? item.id : generateId('s'),
            label: typeof item.label === 'string' ? item.label : 'Untitled Secret',
            note: typeof item.note === 'string' ? item.note : '',
            value: typeof item.value === 'string' ? item.value : '',
            updatedAt: typeof item.updatedAt === 'string' ? item.updatedAt : new Date().toISOString()
          };
        })
      : [];

    return {
      schemaVersion: payload.schemaVersion || 1,
      createdAt: payload.createdAt || new Date().toISOString(),
      updatedAt: payload.updatedAt || new Date().toISOString(),
      entries,
      secrets
    };
  }

  /* ------------------------------------------------------------------------
   * Responsive Layout & Tab Navigation
   * ---------------------------------------------------------------------- */

  function applyTabUI() {
    const isDiary = session.activeTab === 'diary';
    el.tabDiaryBtn.classList.toggle('active', isDiary);
    el.tabDiaryBtn.setAttribute('aria-selected', String(isDiary));
    el.tabSecretsBtn.classList.toggle('active', !isDiary);
    el.tabSecretsBtn.setAttribute('aria-selected', String(!isDiary));

    el.diarySection.hidden = !isDiary;
    el.secretsSection.hidden = isDiary;
    el.toggleSidebarBtn.hidden = !isDiary;

    if (!isDiary) {
      setMobileDrawer(false);
    }
  }

  function setMobileDrawer(open) {
    session.drawerOpenMobile = Boolean(open);
    applySidebarUI();
  }

  function applySidebarUI() {
    if (isNarrowScreen()) {
      el.entrySidebar.classList.remove('desktop-collapsed');
      el.entrySidebar.classList.toggle('drawer-open', session.drawerOpenMobile);
      el.drawerBackdrop.hidden = !session.drawerOpenMobile;
      el.toggleSidebarBtn.setAttribute('aria-expanded', String(session.drawerOpenMobile));
    } else {
      el.entrySidebar.classList.remove('drawer-open');
      el.drawerBackdrop.hidden = true;
      el.entrySidebar.classList.toggle('desktop-collapsed', session.sidebarHiddenDesktop);
      el.toggleSidebarBtn.setAttribute('aria-expanded', String(!session.sidebarHiddenDesktop));
    }
  }

  function handleToggleSidebar() {
    recordActivity();
    if (isNarrowScreen()) {
      setMobileDrawer(!session.drawerOpenMobile);
    } else {
      session.sidebarHiddenDesktop = !session.sidebarHiddenDesktop;
      applySidebarUI();
    }
  }

  /* ------------------------------------------------------------------------
   * Diary Entries Management & Rendering
   * ---------------------------------------------------------------------- */

  function createEntryObject() {
    return {
      id: generateId('entry'),
      title: '',
      body: '',
      timestamp: new Date().toISOString(),
      tags: []
    };
  }

  function getSortedEntries() {
    if (!session.vault) return [];
    const list = session.vault.entries.slice();
    if (session.entrySort === 'alpha') {
      return list.sort(function (a, b) {
        const aTitled = Boolean(a.title && a.title.trim());
        const bTitled = Boolean(b.title && b.title.trim());
        if (aTitled !== bTitled) {
          return aTitled ? -1 : 1;
        }
        const cmp = deriveEntryTitle(a).localeCompare(
          deriveEntryTitle(b),
          undefined,
          { sensitivity: 'base', numeric: true }
        );
        if (cmp !== 0) return cmp;
        return new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
      });
    }
    return list.sort(function (a, b) {
      return new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
    });
  }

  function getFilteredEntries() {
    const q = session.searchQuery.trim().toLowerCase();
    const tag = session.activeTag;

    return getSortedEntries().filter(function (entry) {
      if (tag && entry.tags.indexOf(tag) === -1) {
        return false;
      }
      if (!q) return true;
      const haystack = (
        (entry.title || '') + ' ' +
        (entry.body || '') + ' ' +
        entry.tags.join(' ')
      ).toLowerCase();
      return haystack.indexOf(q) !== -1;
    });
  }

  function getAllUniqueTags() {
    if (!session.vault) return [];
    const counts = new Map();
    for (let i = 0; i < session.vault.entries.length; i++) {
      const tags = session.vault.entries[i].tags;
      for (let j = 0; j < tags.length; j++) {
        counts.set(tags[j], (counts.get(tags[j]) || 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .sort(function (a, b) { return a[0].localeCompare(b[0]); });
  }

  function getSelectedEntry() {
    if (!session.vault || !session.selectedEntryId) return null;
    for (let i = 0; i < session.vault.entries.length; i++) {
      if (session.vault.entries[i].id === session.selectedEntryId) {
        return session.vault.entries[i];
      }
    }
    return null;
  }

  function renderDiarySidebar() {
    if (!session.vault) return;

    el.entryCountBadge.textContent = String(session.vault.entries.length);

    // Render tag filter pills
    const tags = getAllUniqueTags();
    el.tagFilterBar.textContent = '';

    if (session.activeTag && !tags.some(function (t) { return t[0] === session.activeTag; })) {
      session.activeTag = null;
    }

    if (tags.length > 0) {
      const allBtn = document.createElement('button');
      allBtn.type = 'button';
      allBtn.className = 'tag-pill' + (session.activeTag === null ? ' active' : '');
      allBtn.textContent = 'All';
      allBtn.addEventListener('click', function () {
        recordActivity();
        session.activeTag = null;
        renderDiarySidebar();
      });
      el.tagFilterBar.appendChild(allBtn);

      tags.forEach(function (pair) {
        const tagName = pair[0];
        const count = pair[1];
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'tag-pill' + (session.activeTag === tagName ? ' active' : '');
        btn.textContent = '#' + tagName + ' (' + count + ')';
        btn.addEventListener('click', function () {
          recordActivity();
          session.activeTag = session.activeTag === tagName ? null : tagName;
          renderDiarySidebar();
        });
        el.tagFilterBar.appendChild(btn);
      });
    }

    // Render chronological entry list
    const filtered = getFilteredEntries();
    el.entryList.textContent = '';

    if (filtered.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'list-empty';
      empty.textContent = session.vault.entries.length === 0
        ? 'No diary entries yet.'
        : 'No entries match your search or tag filter.';
      el.entryList.appendChild(empty);
      return;
    }

    filtered.forEach(function (entry) {
      const item = document.createElement('button');
      item.type = 'button';
      item.className = 'entry-item' + (entry.id === session.selectedEntryId ? ' active' : '');
      item.dataset.entryId = entry.id;

      const hasTitle = Boolean(entry.title && entry.title.trim());

      const titleDiv = document.createElement('div');
      titleDiv.className = 'entry-item-title' + (hasTitle ? '' : ' is-untitled');
      titleDiv.textContent = deriveEntryTitle(entry);

      const snippetDiv = document.createElement('div');
      snippetDiv.className = 'entry-item-snippet';
      snippetDiv.textContent = deriveEntrySnippet(entry);

      const metaDiv = document.createElement('div');
      metaDiv.className = 'entry-item-date';
      metaDiv.textContent = formatDisplayDate(entry.timestamp);

      item.appendChild(titleDiv);
      item.appendChild(snippetDiv);
      item.appendChild(metaDiv);

      if (entry.tags.length > 0) {
        const tagsWrap = document.createElement('div');
        tagsWrap.className = 'entry-item-tags';
        entry.tags.forEach(function (t) {
          const span = document.createElement('span');
          span.className = 'mini-tag';
          span.textContent = '#' + t;
          tagsWrap.appendChild(span);
        });
        item.appendChild(tagsWrap);
      }

      item.addEventListener('click', function () {
        recordActivity();
        session.selectedEntryId = entry.id;
        renderDiarySidebar();
        renderEditor();
        if (isNarrowScreen()) {
          setMobileDrawer(false);
        }
      });

      el.entryList.appendChild(item);
    });
  }

  // Typing must not rebuild the whole list on every keystroke (lag on phones
  // with many entries): update the active item now, re-render later only when
  // sorting or filtering could change.
  let sidebarRenderTimer = null;

  function scheduleSidebarRender() {
    if (sidebarRenderTimer) {
      clearTimeout(sidebarRenderTimer);
    }
    sidebarRenderTimer = setTimeout(function () {
      sidebarRenderTimer = null;
      renderDiarySidebar();
    }, 500);
  }

  function updateEntryListItem(entry) {
    const items = el.entryList.querySelectorAll('.entry-item');
    for (let i = 0; i < items.length; i++) {
      if (items[i].dataset.entryId !== entry.id) continue;
      const titleDiv = items[i].querySelector('.entry-item-title');
      const snippetDiv = items[i].querySelector('.entry-item-snippet');
      if (titleDiv) {
        titleDiv.textContent = deriveEntryTitle(entry);
        titleDiv.classList.toggle('is-untitled', !(entry.title && entry.title.trim()));
      }
      if (snippetDiv) {
        snippetDiv.textContent = deriveEntrySnippet(entry);
      }
      return;
    }
  }

  function applySpellcheck() {
    el.entryBody.spellcheck = session.spellcheck;
    el.entryTitle.spellcheck = session.spellcheck;
  }

  function syncTagsDrawerUI(entry) {
    const count = entry && Array.isArray(entry.tags) ? entry.tags.length : 0;
    el.editorTagsRow.hidden = !session.tagsEditorOpen;
    el.toggleTagsBtn.setAttribute('aria-expanded', String(session.tagsEditorOpen));
    el.toggleTagsBtn.classList.toggle('has-tags', count > 0);
    el.toggleTagsBtn.textContent = count > 0 ? '#' + count : '#';
  }

  function renderEditorTags(entry) {
    el.entryTagChips.textContent = '';
    syncTagsDrawerUI(entry);
    entry.tags.forEach(function (tag) {
      const chip = document.createElement('span');
      chip.className = 'tag-chip';

      const label = document.createElement('span');
      label.textContent = '#' + tag;

      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'tag-chip-remove';
      removeBtn.setAttribute('aria-label', 'Remove tag ' + tag);
      removeBtn.textContent = '×';
      removeBtn.addEventListener('click', function () {
        recordActivity();
        entry.tags = entry.tags.filter(function (t) { return t !== tag; });
        markDirty(true);
        renderEditorTags(entry);
        renderDiarySidebar();
      });

      chip.appendChild(label);
      chip.appendChild(removeBtn);
      el.entryTagChips.appendChild(chip);
    });
  }

  function renderEditor() {
    const entry = getSelectedEntry();
    if (!entry) {
      el.editorEmptyState.hidden = false;
      el.editorFormWrap.hidden = true;
      return;
    }

    el.editorEmptyState.hidden = true;
    el.editorFormWrap.hidden = false;

    el.entryTimestamp.value = formatLocalDatetimeInput(entry.timestamp);
    el.entryTitle.value = entry.title;
    el.entryBody.value = entry.body;
    el.entryTagInput.value = '';
    const words = countWords(entry.body);
    el.entryWordCount.textContent = formatWordCount(words);
    renderEditorTags(entry);
  }

  function handleNewEntry() {
    if (!session.vault) return;
    recordActivity();

    const entry = createEntryObject();
    session.vault.entries.unshift(entry);
    session.selectedEntryId = entry.id;
    session.activeTag = null;
    session.searchQuery = '';
    el.entrySearchInput.value = '';

    markDirty(true);
    renderDiarySidebar();
    renderEditor();

    if (isNarrowScreen()) {
      setMobileDrawer(false);
    }
    el.entryTitle.focus();
  }

  function commitTagsFromInput() {
    const entry = getSelectedEntry();
    if (!entry) return;
    const raw = el.entryTagInput.value;
    if (!raw.trim()) return;

    const parts = raw.split(',');
    let added = false;
    for (let i = 0; i < parts.length; i++) {
      const cleaned = parts[i].trim().replace(/^#+/, '').toLowerCase();
      if (cleaned && entry.tags.indexOf(cleaned) === -1) {
        entry.tags.push(cleaned);
        added = true;
      }
    }

    el.entryTagInput.value = '';
    if (added) {
      markDirty(true);
      renderEditorTags(entry);
      renderDiarySidebar();
    }
  }

  function handleDeleteCurrentEntry() {
    const entry = getSelectedEntry();
    if (!entry) return;
    recordActivity();

    openConfirm(
      'Delete Diary Entry',
      'Delete "' + deriveEntryTitle(entry) + '"? This will take effect when you save the vault.',
      'Delete Entry',
      function () {
        session.vault.entries = session.vault.entries.filter(function (e) {
          return e.id !== entry.id;
        });
        const remaining = getSortedEntries();
        session.selectedEntryId = remaining.length > 0 ? remaining[0].id : null;
        markDirty(true);
        renderDiarySidebar();
        renderEditor();
        showToast('Entry deleted.');
      }
    );
  }

  /* ------------------------------------------------------------------------
   * Static Secrets Management & Rendering
   * ---------------------------------------------------------------------- */

  function getFilteredSecrets() {
    if (!session.vault) return [];
    const q = session.secretSearchQuery.trim().toLowerCase();
    return session.vault.secrets.filter(function (s) {
      if (!q) return true;
      return (
        (s.label || '').toLowerCase().indexOf(q) !== -1 ||
        (s.note || '').toLowerCase().indexOf(q) !== -1
      );
    });
  }

  function renderSecrets() {
    if (!session.vault) return;
    const list = getFilteredSecrets();
    el.secretsList.textContent = '';

    if (list.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'secrets-empty';
      empty.textContent = session.vault.secrets.length === 0
        ? 'No static secrets saved yet. Tap "+ Add Secret" to store recovery keys, PINs, or account credentials.'
        : 'No secrets match your search.';
      el.secretsList.appendChild(empty);
      return;
    }

    list.forEach(function (secret) {
      const isRevealed = session.revealedSecretIds.has(secret.id);

      const card = document.createElement('article');
      card.className = 'secret-card';

      const head = document.createElement('div');
      head.className = 'secret-card-head';

      const info = document.createElement('div');
      info.className = 'secret-card-info';

      const labelEl = document.createElement('h3');
      labelEl.className = 'secret-label';
      labelEl.textContent = secret.label;
      info.appendChild(labelEl);

      if (secret.note) {
        const noteEl = document.createElement('p');
        noteEl.className = 'secret-note';
        noteEl.textContent = secret.note;
        info.appendChild(noteEl);
      }

      const cardTools = document.createElement('div');
      cardTools.className = 'secret-card-tools';

      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'btn btn-ghost btn-sm';
      editBtn.textContent = 'Edit';
      editBtn.addEventListener('click', function () {
        recordActivity();
        openSecretModal(secret);
      });

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn btn-ghost btn-danger-text btn-sm';
      delBtn.textContent = 'Delete';
      delBtn.addEventListener('click', function () {
        recordActivity();
        openConfirm(
          'Delete Secret',
          'Delete "' + secret.label + '" from your vault?',
          'Delete Secret',
          function () {
            session.vault.secrets = session.vault.secrets.filter(function (item) {
              return item.id !== secret.id;
            });
            session.revealedSecretIds.delete(secret.id);
            markDirty(true);
            renderSecrets();
            showToast('Secret deleted.');
          }
        );
      });

      cardTools.appendChild(editBtn);
      cardTools.appendChild(delBtn);

      head.appendChild(info);
      head.appendChild(cardTools);

      const valueRow = document.createElement('div');
      valueRow.className = 'secret-value-row';

      const valueBox = document.createElement('code');
      valueBox.className = 'secret-value' + (isRevealed ? ' revealed' : '');
      valueBox.textContent = isRevealed ? secret.value : '••••••••••••••••';

      const valueActions = document.createElement('div');
      valueActions.className = 'secret-value-actions';

      const revealBtn = document.createElement('button');
      revealBtn.type = 'button';
      revealBtn.className = 'btn btn-secondary btn-sm';
      revealBtn.textContent = isRevealed ? 'Hide' : 'Show';
      revealBtn.addEventListener('click', function () {
        recordActivity();
        if (session.revealedSecretIds.has(secret.id)) {
          session.revealedSecretIds.delete(secret.id);
        } else {
          session.revealedSecretIds.add(secret.id);
        }
        renderSecrets();
      });

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-primary btn-sm';
      copyBtn.textContent = 'Copy';
      copyBtn.addEventListener('click', function () {
        recordActivity();
        copySecretWithCountdown(secret.value, secret.label);
      });

      valueActions.appendChild(revealBtn);
      valueActions.appendChild(copyBtn);

      valueRow.appendChild(valueBox);
      valueRow.appendChild(valueActions);

      card.appendChild(head);
      card.appendChild(valueRow);
      el.secretsList.appendChild(card);
    });
  }

  function openSecretModal(existingSecret) {
    session.editingSecretId = existingSecret ? existingSecret.id : null;
    el.secretModalTitle.textContent = existingSecret ? 'Edit Static Secret' : 'Add Static Secret';
    el.secretLabelInput.value = existingSecret ? existingSecret.label : '';
    el.secretNoteInput.value = existingSecret ? existingSecret.note : '';
    el.secretValueInput.value = existingSecret ? existingSecret.value : '';
    el.secretValueInput.type = 'password';
    el.toggleSecretModalVal.textContent = 'Show';
    el.secretModal.hidden = false;
    el.secretLabelInput.focus();
  }

  function closeSecretModal() {
    el.secretModal.hidden = true;
    el.secretLabelInput.value = '';
    el.secretNoteInput.value = '';
    el.secretValueInput.value = '';
    session.editingSecretId = null;
  }

  function handleSecretFormSubmit(evt) {
    evt.preventDefault();
    if (!session.vault) return;
    recordActivity();

    const label = el.secretLabelInput.value.trim();
    const note = el.secretNoteInput.value.trim();
    const value = el.secretValueInput.value;

    if (!label || !value) {
      showToast('Label and secret value are required.', true);
      return;
    }

    const now = new Date().toISOString();
    if (session.editingSecretId) {
      for (let i = 0; i < session.vault.secrets.length; i++) {
        if (session.vault.secrets[i].id === session.editingSecretId) {
          session.vault.secrets[i].label = label;
          session.vault.secrets[i].note = note;
          session.vault.secrets[i].value = value;
          session.vault.secrets[i].updatedAt = now;
          break;
        }
      }
      showToast('Secret updated.');
    } else {
      session.vault.secrets.unshift({
        id: generateId('sec'),
        label,
        note,
        value,
        updatedAt: now
      });
      showToast('Secret added.');
    }

    markDirty(true);
    closeSecretModal();
    renderSecrets();
  }

  /* ------------------------------------------------------------------------
   * Settings, Passphrase-Gated Markdown Export & Passphrase Change
   * ---------------------------------------------------------------------- */

  function openSettingsModal() {
    recordActivity();
    el.settingsFileName.textContent = session.fileName;
    el.settingsStorageMode.textContent = describeSaveMethod();
    el.autoLockSelect.value = String(session.autoLockMinutes);
    el.lockOnHideCheck.checked = session.lockOnHide;
    el.spellcheckCheck.checked = session.spellcheck;
    el.saveMethodField.hidden = Storage.supportsFileSystemAccess() || !Storage.canShareVaultFile();
    el.saveMethodSelect.value = session.saveMethod;
    el.forgetVaultSettingsBtn.hidden = !session.rememberedRef;
    el.settingsModal.hidden = false;
    checkAutoLockTimeout();
  }

  function closeSettingsModal() {
    el.settingsModal.hidden = true;
  }

  function buildDiaryMarkdown(entries) {
    const chronological = entries.slice().sort(function (a, b) {
      return new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
    });

    const lines = [
      '# Personal Diary Export',
      '',
      '_Exported: ' + new Date().toLocaleString() + '_',
      '_Entries: ' + chronological.length + '_',
      '',
      '---',
      ''
    ];

    chronological.forEach(function (entry) {
      lines.push('## ' + deriveEntryTitle(entry));
      lines.push('');
      lines.push('**Date:** ' + formatDisplayDate(entry.timestamp));
      if (entry.tags && entry.tags.length > 0) {
        lines.push('**Tags:** ' + entry.tags.map(function (t) { return '#' + t; }).join(', '));
      }
      lines.push('');
      lines.push(entry.body || '');
      lines.push('');
      lines.push('---');
      lines.push('');
    });

    return lines.join('\n');
  }

  function openExportModal() {
    closeSettingsModal();
    setAlert(el.exportAlert, '');
    el.exportPassphrase.value = '';
    el.exportModal.hidden = false;
    el.exportPassphrase.focus();
  }

  function closeExportModal() {
    clearAllHashili();
    el.exportModal.hidden = true;
    el.exportPassphrase.value = '';
    setAlert(el.exportAlert, '');
  }

  async function handleExportSubmit(evt) {
    evt.preventDefault();
    if (!session.unlocked || !session.vault || session.isBusy) return;
    recordActivity();

    const enteredPass = el.exportPassphrase.value;
    if (!enteredPass) {
      setAlert(el.exportAlert, 'Re-enter your master passphrase to export.', 'error');
      return;
    }

    session.isBusy = true;
    el.exportSubmitBtn.disabled = true;
    el.exportSubmitBtn.textContent = 'Verifying…';
    setAlert(el.exportAlert, '');

    try {
      await nextPaint();

      // Cryptographic check against the current key (no stored passphrase)
      const unlockToken = session.unlockToken;
      const ok = await Crypto.verifyPassphrase(enteredPass, session.keyMaterial);
      if (session.unlockToken !== unlockToken || !session.vault) {
        return; // Vault locked meanwhile
      }
      if (!ok) {
        throw new Error('Incorrect passphrase.');
      }

      const md = buildDiaryMarkdown(session.vault.entries);
      const stamp = new Date().toISOString().slice(0, 10);
      Storage.downloadMarkdown(md, 'diary-export-' + stamp + '.md');

      closeExportModal();
      showToast('Plaintext diary exported as Markdown.');
    } catch (err) {
      setAlert(
        el.exportAlert,
        err && err.message ? err.message : 'Passphrase verification failed.',
        'error'
      );
      el.exportPassphrase.select();
    } finally {
      session.isBusy = false;
      el.exportSubmitBtn.disabled = false;
      el.exportSubmitBtn.textContent = 'Verify & Export .md';
    }
  }

  function openChangePassModal() {
    closeSettingsModal();
    setAlert(el.changePassAlert, '');
    el.currentPassInput.value = '';
    el.newPassInput.value = '';
    el.confirmNewPassInput.value = '';
    updateEntropyReadout('', el.changePassEntropyMeter);
    el.changePassModal.hidden = false;
    el.currentPassInput.focus();
  }

  function closeChangePassModal() {
    clearAllHashili();
    el.changePassModal.hidden = true;
    el.currentPassInput.value = '';
    el.newPassInput.value = '';
    el.confirmNewPassInput.value = '';
    setAlert(el.changePassAlert, '');
  }

  async function handleChangePassSubmit(evt) {
    evt.preventDefault();
    if (!session.unlocked || !session.vault || session.isBusy) return;
    recordActivity();

    const currentPass = el.currentPassInput.value;
    const newPass = el.newPassInput.value;
    const confirmPass = el.confirmNewPassInput.value;

    if (!currentPass || !newPass) {
      setAlert(el.changePassAlert, 'Fill out all passphrase fields.', 'error');
      return;
    }
    if (newPass.trim() !== confirmPass.trim()) {
      setAlert(el.changePassAlert, 'New passphrases do not match.', 'error');
      return;
    }

    session.isBusy = true;
    el.changePassSubmitBtn.disabled = true;
    el.changePassSubmitBtn.textContent = 'Re-keying…';
    setAlert(el.changePassAlert, '');

    try {
      await nextPaint();
      const unlockToken = session.unlockToken;
      const ok = await Crypto.verifyPassphrase(currentPass, session.keyMaterial);
      if (session.unlockToken !== unlockToken) return;
      if (!ok) {
        throw new Error('Current passphrase is incorrect.');
      }

      // New salt + new key; nothing is committed if the vault locks meanwhile
      const newKeyMaterial = await Crypto.createKeyMaterial(newPass);
      if (session.unlockToken !== unlockToken || !session.vault) return;
      const envelope = await Crypto.encryptWithKey(session.vault, newKeyMaterial);
      if (session.unlockToken !== unlockToken) return;

      session.keyMaterial = newKeyMaterial;
      session.lastEnvelope = envelope;
      markDirty(true);

      closeChangePassModal();
      openConfirm(
        'Save With New Passphrase',
        'The file on disk still uses the old passphrase until you save. Save now?',
        'Save Now',
        function () { handleSaveVault(false); },
        { primary: true }
      );
    } catch (err) {
      setAlert(
        el.changePassAlert,
        err && err.message ? err.message : 'Could not update passphrase.',
        'error'
      );
    } finally {
      session.isBusy = false;
      el.changePassSubmitBtn.disabled = false;
      el.changePassSubmitBtn.textContent = 'Update Passphrase';
    }
  }

  /* ------------------------------------------------------------------------
   * Event Binding & Initialization
   * ---------------------------------------------------------------------- */

  function bindEvents() {
    // Lock screen navigation
    el.reopenVaultBtn.addEventListener('click', handleReopenRememberedClick);
    el.forgetVaultBtn.addEventListener('click', handleForgetRememberedVault);
    el.openVaultBtn.addEventListener('click', handleOpenVaultClick);
    el.showCreateBtn.addEventListener('click', function () {
      showLockPanel('create');
    });
    el.cancelCreateBtn.addEventListener('click', function () {
      showLockPanel(session.lastEnvelope ? 'unlock' : 'welcome');
    });
    el.switchVaultBtn.addEventListener('click', function () {
      if (session.sealing) return;
      if (session.isDirty) {
        openConfirm(
          'Discard Unsaved Changes?',
          'This locked vault has unsaved edits in memory. Switching vaults will permanently discard them.',
          'Discard & Switch',
          closeVaultCompletely
        );
      } else {
        closeVaultCompletely();
      }
    });

    // Drag & drop .vault.json on lock screen
    el.dropZone.addEventListener('dragover', function (e) {
      e.preventDefault();
      el.dropZone.classList.add('drag-over');
    });
    el.dropZone.addEventListener('dragleave', function () {
      el.dropZone.classList.remove('drag-over');
    });
    el.dropZone.addEventListener('drop', async function (e) {
      e.preventDefault();
      el.dropZone.classList.remove('drag-over');
      const items = e.dataTransfer && e.dataTransfer.items;
      let handlePromise = null;
      if (items && items.length > 0 && typeof items[0].getAsFileSystemHandle === 'function') {
        handlePromise = items[0].getAsFileSystemHandle().catch(function () { return null; });
      }
      const dropped = e.dataTransfer && e.dataTransfer.files;
      const file = dropped && dropped[0];
      if (!file || session.isBusy || session.sealing) return;
      try {
        let opened;
        if (dropped.length > 1) {
          opened = await Storage.readDroppedFiles(dropped);
        } else {
          const maybeHandle = handlePromise ? await handlePromise : null;
          opened = await Storage.readDroppedFile(file, maybeHandle);
        }
        Crypto.validateEnvelope(opened.envelope);
        session.vaultToken += 1;
        session.lastEnvelope = opened.envelope;
        session.fileHandle = opened.handle;
        session.fileLastModified = opened.lastModified;
        session.fileName = opened.fileName;
        session.isDirty = false;
        await persistLastVaultRef(opened.fileName, opened.handle);
        showLockPanel('unlock');
        const pickedMsg = describePickedCopy(opened);
        if (pickedMsg) setAlert(el.lockAlert, pickedMsg, 'info');
      } catch (err) {
        setAlert(el.lockAlert, err && err.message ? err.message : 'Invalid vault file.', 'error');
      }
    });

    // Lock screen forms & toggles
    el.unlockForm.addEventListener('submit', handleUnlockSubmit);
    el.createForm.addEventListener('submit', handleCreateSubmit);
    el.toggleUnlockPass.addEventListener('click', function () {
      togglePasswordVisibility(el.unlockPassphrase, el.toggleUnlockPass);
    });
    el.toggleCreatePass.addEventListener('click', function () {
      const showing = el.createPassphrase.type === 'password';
      el.createPassphrase.type = showing ? 'text' : 'password';
      el.createPassphraseConfirm.type = showing ? 'text' : 'password';
      el.toggleCreatePass.textContent = showing ? 'Hide' : 'Show';
    });
    el.createPassphrase.addEventListener('input', function () {
      updateEntropyReadout(el.createPassphrase.value, el.createEntropyMeter);
    });

    // Top bar
    el.toggleSidebarBtn.addEventListener('click', handleToggleSidebar);
    el.closeDrawerBtn.addEventListener('click', function () {
      setMobileDrawer(false);
    });
    el.drawerBackdrop.addEventListener('click', function () {
      setMobileDrawer(false);
    });

    el.tabDiaryBtn.addEventListener('click', function () {
      recordActivity();
      session.activeTab = 'diary';
      applyTabUI();
    });
    el.tabSecretsBtn.addEventListener('click', function () {
      recordActivity();
      session.activeTab = 'secrets';
      applyTabUI();
      renderSecrets();
    });

    el.saveBtn.addEventListener('click', function () {
      handleSaveVault(false);
    });
    el.fullscreenBtn.addEventListener('click', toggleFullscreen);
    el.lockFullscreenBtn.addEventListener('click', toggleFullscreen);
    el.exitExpandedBtn.addEventListener('click', exitFullscreen);
    el.settingsFullscreenBtn.addEventListener('click', function () {
      closeSettingsModal();
      toggleFullscreen();
    });
    el.settingsBtn.addEventListener('click', openSettingsModal);
    el.lockBtn.addEventListener('click', function () {
      lockVault('Vault locked.');
    });

    // Diary sidebar & editor
    el.newEntryBtn.addEventListener('click', handleNewEntry);
    document.querySelectorAll('.entry-sort-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        recordActivity();
        applyEntrySort(btn.dataset.sortValue, true);
      });
    });
    el.emptyNewEntryBtn.addEventListener('click', handleNewEntry);
    el.deleteEntryBtn.addEventListener('click', handleDeleteCurrentEntry);

    el.entrySearchInput.addEventListener('input', function () {
      recordActivity();
      session.searchQuery = el.entrySearchInput.value;
      renderDiarySidebar();
    });

    el.entryTimestamp.addEventListener('change', function () {
      const entry = getSelectedEntry();
      if (!entry) return;
      recordActivity();
      entry.timestamp = parseLocalDatetimeInput(el.entryTimestamp.value);
      markDirty(true);
      renderDiarySidebar();
    });

    el.entryTitle.addEventListener('input', function () {
      const entry = getSelectedEntry();
      if (!entry) return;
      recordActivity();
      entry.title = el.entryTitle.value;
      markDirty(true);
      updateEntryListItem(entry);
      if (session.entrySort === 'alpha' || session.searchQuery.trim()) {
        scheduleSidebarRender();
      }
    });

    el.entryBody.addEventListener('input', function () {
      const entry = getSelectedEntry();
      if (!entry) return;
      recordActivity();
      entry.body = el.entryBody.value;
      const words = countWords(entry.body);
      el.entryWordCount.textContent = formatWordCount(words);
      markDirty(true);
      updateEntryListItem(entry);
      if (session.searchQuery.trim()) {
        scheduleSidebarRender();
      }
    });

    el.toggleTagsBtn.addEventListener('click', function () {
      const entry = getSelectedEntry();
      if (!entry) return;
      recordActivity();
      session.tagsEditorOpen = !session.tagsEditorOpen;
      syncTagsDrawerUI(entry);
      if (session.tagsEditorOpen) {
        el.entryTagInput.focus();
      }
    });

    el.entryTagInput.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ',') {
        e.preventDefault();
        commitTagsFromInput();
      }
    });
    el.entryTagInput.addEventListener('blur', commitTagsFromInput);
    el.addTagBtn.addEventListener('click', commitTagsFromInput);

    // Static Secrets
    el.secretSearchInput.addEventListener('input', function () {
      recordActivity();
      session.secretSearchQuery = el.secretSearchInput.value;
      renderSecrets();
    });
    el.newSecretBtn.addEventListener('click', function () {
      recordActivity();
      openSecretModal(null);
    });
    el.secretForm.addEventListener('submit', handleSecretFormSubmit);
    el.cancelSecretModalBtn.addEventListener('click', closeSecretModal);
    el.toggleSecretModalVal.addEventListener('click', function () {
      togglePasswordVisibility(el.secretValueInput, el.toggleSecretModalVal);
    });
    el.clearClipboardNowBtn.addEventListener('click', function () {
      attemptClearClipboard(false);
    });

    // Settings & Actions Modal
    el.closeSettingsBtn.addEventListener('click', closeSettingsModal);
    el.autoLockSelect.addEventListener('change', function () {
      const mins = Number(el.autoLockSelect.value);
      if (Number.isFinite(mins) && mins >= 1 && mins <= 60) {
        session.autoLockMinutes = mins;
        saveUiPrefs();
        recordActivity();
        checkAutoLockTimeout();
        showToast('Auto-lock timer set to ' + mins + ' minute(s).');
      }
    });
    el.lockOnHideCheck.addEventListener('change', function () {
      recordActivity();
      session.lockOnHide = el.lockOnHideCheck.checked;
      saveUiPrefs();
    });
    el.spellcheckCheck.addEventListener('change', function () {
      recordActivity();
      session.spellcheck = el.spellcheckCheck.checked;
      applySpellcheck();
      saveUiPrefs();
    });
    el.saveMethodSelect.addEventListener('change', function () {
      recordActivity();
      session.saveMethod = el.saveMethodSelect.value === 'download' ? 'download' : 'share';
      el.settingsStorageMode.textContent = describeSaveMethod();
      saveUiPrefs();
    });
    el.saveAsBtn.addEventListener('click', function () {
      closeSettingsModal();
      handleSaveVault(true);
    });
    el.openExportModalBtn.addEventListener('click', openExportModal);
    el.openChangePassBtn.addEventListener('click', openChangePassModal);
    el.openOtherVaultBtn.addEventListener('click', function () {
      closeSettingsModal();
      if (session.isDirty) {
        openConfirm(
          'Open Different Vault?',
          'You have unsaved changes. Opening another vault will discard unsaved edits.',
          'Continue',
          handleOpenVaultClick
        );
      } else {
        handleOpenVaultClick();
      }
    });
    el.forgetVaultSettingsBtn.addEventListener('click', function () {
      closeSettingsModal();
      handleForgetRememberedVault();
    });

    // Export Modal
    el.exportForm.addEventListener('submit', handleExportSubmit);
    el.cancelExportBtn.addEventListener('click', closeExportModal);

    // Change Passphrase Modal
    el.changePassForm.addEventListener('submit', handleChangePassSubmit);
    el.cancelChangePassBtn.addEventListener('click', closeChangePassModal);
    el.newPassInput.addEventListener('input', function () {
      updateEntropyReadout(el.newPassInput.value, el.changePassEntropyMeter);
    });

    // Confirm Modal
    el.confirmCancelBtn.addEventListener('click', closeConfirm);
    el.confirmAcceptBtn.addEventListener('click', function () {
      const cb = session.confirmCallback;
      closeConfirm();
      if (typeof cb === 'function') {
        cb();
      }
    });
    el.confirmAltBtn.addEventListener('click', function () {
      const cb = session.confirmAltCallback;
      closeConfirm();
      if (typeof cb === 'function') {
        cb();
      }
    });

    // Tap / click outside any dialog card to dismiss
    bindBackdropDismiss(el.secretModal, closeSecretModal);
    bindBackdropDismiss(el.settingsModal, closeSettingsModal);
    bindBackdropDismiss(el.exportModal, closeExportModal);
    bindBackdropDismiss(el.changePassModal, closeChangePassModal);
    bindBackdropDismiss(el.confirmModal, closeConfirm);

    // Theme & Font Size controls
    el.lockThemeBtn.addEventListener('click', cycleTheme);
    document.querySelectorAll('.theme-choice-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        recordActivity();
        applyTheme(btn.dataset.themeValue, true);
      });
    });

    el.fontSizeSelect.addEventListener('change', function () {
      recordActivity();
      applyFontSize(el.fontSizeSelect.value, true);
    });
    el.editorFontDecBtn.addEventListener('click', function () {
      stepFontSize(-1);
    });
    el.editorFontIncBtn.addEventListener('click', function () {
      stepFontSize(1);
    });
    el.settingsFontDecBtn.addEventListener('click', function () {
      stepFontSize(-1);
    });
    el.settingsFontIncBtn.addEventListener('click', function () {
      stepFontSize(1);
    });

    if (window.matchMedia) {
      const darkMedia = window.matchMedia('(prefers-color-scheme: dark)');
      if (typeof darkMedia.addEventListener === 'function') {
        darkMedia.addEventListener('change', updateThemeColorMeta);
      }
    }

    // Global keyboard shortcuts (Ctrl/Cmd+S to save, Escape to close modals/drawer)
    document.addEventListener('keydown', function (e) {
      if (!session.unlocked) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        handleSaveVault(false);
      } else if (e.key === 'Escape') {
        if (!el.confirmModal.hidden) closeConfirm();
        else if (!el.secretModal.hidden) closeSecretModal();
        else if (!el.exportModal.hidden) closeExportModal();
        else if (!el.changePassModal.hidden) closeChangePassModal();
        else if (!el.settingsModal.hidden) closeSettingsModal();
        else if (session.drawerOpenMobile) setMobileDrawer(false);
        else if (session.expandedView) setExpandedView(false);
      }
    });

    // Activity listeners for auto-lock
    ['pointerdown', 'keydown', 'input', 'touchstart', 'scroll'].forEach(function (evName) {
      document.addEventListener(evName, onUserActivity, { passive: true, capture: true });
    });

    // Sync fullscreen button state when user exits via Android gesture, status bar, or Esc
    ['fullscreenchange', 'webkitfullscreenchange', 'MSFullscreenChange'].forEach(function (evName) {
      document.addEventListener(evName, syncFullscreenUI);
    });

    // Critical for mobile phones: hide content from the app-switcher snapshot,
    // optionally lock when backgrounded, and re-check the wall-clock timeout on wake
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'hidden') {
        if (session.unlocked) {
          document.documentElement.classList.add('privacy-curtain');
          // Pickers and share sheets also hide the page; don't lock in the middle of a save
          if (session.lockOnHide && !session.isBusy) {
            lockVault('Vault locked when the app went to the background.');
          }
        }
      } else {
        document.documentElement.classList.remove('privacy-curtain');
        checkAutoLockTimeout();
        syncFullscreenUI();
      }
    });

    // Responsive resize sync
    window.addEventListener('resize', function () {
      applySidebarUI();
      const entry = getSelectedEntry();
      if (entry) {
        el.entryWordCount.textContent = formatWordCount(countWords(entry.body));
      }
    });

    // Warn before losing unsaved changes on tab close
    window.addEventListener('beforeunload', function (e) {
      if (session.isDirty) {
        e.preventDefault();
        e.returnValue = '';
      }
    });

    // Fully lock on page teardown. If the browser later restores this page from
    // its back/forward cache, it comes back locked (unsaved edits sealed).
    window.addEventListener('pagehide', function () {
      if (session.unlocked) {
        lockVault('Vault locked when the page was left.');
      }
    });
  }

  function registerServiceWorker() {
    // Offline use & updates when hosted (not available for file:// pages)
    const secureHost =
      location.protocol === 'https:' ||
      location.hostname === 'localhost' ||
      location.hostname === '127.0.0.1';
    if ('serviceWorker' in navigator && secureHost) {
      navigator.serviceWorker.register('sw.js').catch(function () {
        // Offline support is optional
      });
    }
  }

  // Keep dialogs inside the visible area when the on-screen keyboard is open
  function bindVisualViewport() {
    const vv = window.visualViewport;
    if (!vv) return;
    const root = document.documentElement;
    function sync() {
      root.style.setProperty('--vv-top', vv.offsetTop + 'px');
      root.style.setProperty('--vv-height', vv.height + 'px');
    }
    vv.addEventListener('resize', sync);
    vv.addEventListener('scroll', sync);
    sync();
    // Bring the focused field into view inside a scrolling dialog
    document.addEventListener('focusin', function (e) {
      const t = e.target;
      if (t && t.closest && t.closest('.modal-card')) {
        window.setTimeout(function () {
          t.scrollIntoView({ block: 'nearest' });
        }, 250);
      }
    });
  }

  async function init() {
    registerServiceWorker();
    bindVisualViewport();
    [
      el.unlockPassphrase,
      el.createPassphrase,
      el.createPassphraseConfirm,
      el.exportPassphrase,
      el.currentPassInput,
      el.newPassInput,
      el.confirmNewPassInput
    ].forEach(bindHashili);
    loadUiPrefs();
    applyTheme(session.theme, false);
    applyFontSize(session.fontSize, false);
    applyEntrySort(session.entrySort, false);
    bindEvents();
    showLockPanel('welcome');

    try {
      Crypto.assertEnvironment();
    } catch (err) {
      setAlert(el.lockAlert, err && err.message ? err.message : 'Crypto initialization error.', 'error');
      return;
    }

    try {
      const ref = await Storage.loadRememberedVaultRef();
      if (!ref) return;

      session.rememberedRef = ref;
      session.fileName = ref.fileName;

      // If browser still holds granted permission for the remembered file handle,
      // jump straight to the passphrase unlock screen without folder navigation.
      if (ref.canReopenDirect && ref.handle) {
        const autoOpened = await Storage.openFromHandle(ref.handle, { interactive: false });
        if (autoOpened && !autoOpened.needsPermission && autoOpened.envelope) {
          Crypto.validateEnvelope(autoOpened.envelope);
          session.vaultToken += 1;
          session.lastEnvelope = autoOpened.envelope;
          session.fileHandle = autoOpened.handle;
          session.fileLastModified = autoOpened.lastModified;
          session.fileName = autoOpened.fileName;
          session.isDirty = false;
          showLockPanel('unlock');
          return;
        }
      }

      renderRememberedVaultUI();
    } catch (_) {
      // Ignore stale or inaccessible remembered file handles; keep Welcome view clean
      renderRememberedVaultUI();
    }
  }

  init();
})();
