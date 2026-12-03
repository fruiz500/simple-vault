# Personal Vault — Encrypted Diary & Static Secrets

Zero-server, offline-first personal diary and static secrets vault built with vanilla HTML, CSS, JavaScript, the native Web Crypto API (`crypto.subtle`), and WiseHash (English dictionary only). Designed mainly for phones; everything stays in one encrypted `.vault.json` file that you may keep local or sync to a cloud drive.

## Folder Structure

- `index.html` — Entry point (classic `<script defer>` tags; works from local files or a web server, no build step)
- `styles.css` — Mobile-first responsive styles (full-width editor + slide-out drawer below 768px; two-pane layout on wider screens)
- `crypto.js` — Isolated cryptography module (no DOM or storage access; easy to audit)
- `storage.js` — File open/save: File System Access API where available, otherwise the share sheet or a download; non-secret last-file reference memory
- `app.js` — UI, volatile session state, auto-lock, secrets manager, Markdown export
- `lib/` — WiseHash English dictionary (`dictionary_en.js`) and the WiseHash / native PBKDF2 adapter (`wisehash.js`)
- `sw.js`, `manifest.webmanifest`, `icons/` — Offline use and "Add to Home Screen" when the app is served over HTTPS

## Installing on a Phone

Phones cannot run the app from a local `index.html`, so put the folder on any HTTPS web server (GitHub Pages, your own site, etc.), open it in the phone's browser and use **Add to Home Screen** / **Install app**. The service worker then keeps a copy for offline use. When online, each launch checks the server for newer app files, so updates arrive on the next launch.

The app never contacts any server for your data: a Content-Security-Policy with `connect-src 'none'` blocks network requests from the page.

## Saving on Different Devices

- **Chrome/Edge on computers (and other browsers with the File System Access API):** Save writes directly to the file you opened. The app remembers the file location (not its contents). If the file was changed on disk since you opened it (for example by cloud sync from another device), Save warns you and offers **Save As**.
- **iPhone/iPad Safari:** Save opens the share sheet; choose **Save to Files** (iCloud Drive, Google Drive, etc.).
- **Other browsers:** Save downloads a new copy of the file. In **Vault Settings → Save Method** you can switch between the share sheet and downloads where both are available.

The unlock screen shows when the loaded file was last saved.

**Several copies of the same vault:** where Save cannot overwrite the original (Android, iPhone), each save makes a new file, and cloud drives such as Google Drive happily keep several files with the same name. When opening, you can select all the copies at once (on Android, long-press one file, then tap the others); the app opens the one saved most recently and tells you which one it was. Delete the older copies now and then to keep things tidy.

## Security Architecture

- **Encryption:** AES-256-GCM (native `crypto.subtle`, 128-bit authentication tag), fresh 12-byte random IV on every save.
- **Key derivation:** PBKDF2-HMAC-SHA256 with WiseHash entropy-adaptive iteration counts. WiseHash rates the passphrase against `dictionary_en.js` (leetspeak, blacklist, wordlist, repeated groups) and scales iterations inversely: 4,096,000 iterations below 10 bits down to 128,000 at 80 bits and above. Weak passphrases stay allowed but are slow to unlock and to brute-force. The iteration count is never stored (an attacker computes it per guess anyway; storing it would only reveal the passphrase's strength tier).
- **Key derived once:** The key is derived when you unlock (or change the passphrase) and kept as a non-extractable `CryptoKey`. Saves reuse it, so they are instant. The passphrase is not kept in memory after derivation; export and passphrase change re-verify it against the key.
- **Salt:** Fresh 16-byte random salt for each new vault and each passphrase change.
- **Header integrity:** Envelope metadata (`format`, `version`, `cipher`, `kdf`, `kdfParams`, `salt`, `iv`, `savedAt`) is authenticated as AES-GCM Additional Authenticated Data.
- **Dictionary fingerprint:** `kdfParams.dictHash` holds a short SHA-256 fingerprint of the WiseHash dictionary. Since iteration counts depend on the dictionary, a vault refuses to open (with a clear message) in an app copy whose dictionary differs, instead of failing as a "wrong passphrase". Never edit `dictionary_en.js` or the WiseHash rules without a new format version.
- **Work-factor cap:** A vault file cannot demand more than 10,000,000 PBKDF2 iterations, so a damaged or malicious synced file cannot freeze the app.
- **Passphrase normalization:** Passphrases are Unicode NFC-normalized and trimmed of spaces at the start and end, so accented characters typed on different keyboards, or a stray space added by a phone keyboard, give the same key. Spaces inside the passphrase count.
- **Hashili (passphrase check code):** While you type a passphrase, a short pronounceable code (two syllables, e.g. "caro") appears under the field one second after you stop typing. Remember the code you get for your passphrase; it is meant to reassure you that you typed it correctly. The same passphrase always gives the same code, so a different code means a typo. It reveals about 13 bits of the passphrase's hash, and is cleared when you lock.
- **No secrets in browser storage:** Plaintext, ciphertext, passphrases and keys are never written to `localStorage`, `sessionStorage`, IndexedDB or cookies. Only a pointer to the last-opened file (file handle + name) and UI preferences are stored.
- **Locking:** Manual lock, inactivity auto-lock (wall-clock based, so phone sleep cannot bypass it), optional lock when the app goes to the background, and a full lock when the page is left. Unsaved edits are sealed (encrypted with the key) in memory at lock time and restored on unlock; save them before closing the tab.
- **Background privacy:** Decrypted content is hidden while the app is in the background, so the app-switcher snapshot does not show it.
- **Memory hygiene is best effort:** JavaScript cannot reliably erase strings, so decrypted text may linger in memory until the browser reuses it. Locking drops every reference the app holds.

### Limits worth knowing

- **Clipboard:** Copied secrets are cleared after 30 seconds, but keyboard clipboard history (such as Gboard's) or Apple's Universal Clipboard may keep a copy.
- **Spell check** in the diary is off by default; if you turn it on and your browser's online spelling service is enabled, typed text may be sent to it.
- **Markdown export** writes an unencrypted file. Static secrets are never included.

## Appearance & Ergonomics

- **Theme Switcher:** System, Light, or Dark, from the lock screen or **Vault Settings**.
- **Font Size Controls:** 14 px to 23 px via **A− / A+** above the editor or in **Vault Settings**.
- **Modal Dismissal:** Tap outside a dialog card (or press `Esc`) to close it.
- **Full Screen Mode:** Tap **`⛶`** in the top bar (or **Enter Full Screen** in **Vault Settings**), with a full-viewport fallback where the Fullscreen API is restricted.

## License

Copyright (C) 2026 Francisco Ruiz.

Personal Vault is free software, released under the **GNU General Public License, version 3 or (at your option) any later version** (GPL-3.0-or-later). See [LICENSE](LICENSE) for the full text. Every source file carries an SPDX identifier and license notice.

The app includes no third-party libraries; WiseHash and its English dictionary are part of this project under the same license.

There is no warranty. You may copy, change and share the app, including for commercial use, as long as you keep these notices and share your changes under the same license.
