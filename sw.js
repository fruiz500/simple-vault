/*
 * Personal Vault — Offline service worker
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
 * sw.js — Offline support for Personal Vault
 *
 * Network first, cache as fallback: when online, every load revalidates the
 * app files with the server (so updates arrive on the next launch); when
 * offline, the cached copy is used. Only the app's own files are handled.
 * Vault files are never seen here (they are opened from disk, not fetched).
 *
 * Bump CACHE_VERSION when the list of files below changes.
 * ========================================================================== */

const CACHE_VERSION = 'personal-vault-v8.6';

const APP_FILES = [
  './',
  'index.html',
  'styles.css',
  'app.js',
  'crypto.js',
  'storage.js',
  'lib/wisehash.js',
  'lib/dictionary_en.js',
  'manifest.webmanifest',
  'icons/icon-192.png',
  'icons/icon-512.png',
  'icons/icon-maskable-512.png',
  'icons/apple-touch-icon.png'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_VERSION)
      .then(function (cache) {
        return cache.addAll(APP_FILES.map(function (url) {
          return new Request(url, { cache: 'reload' });
        }));
      })
      .then(function () {
        return self.skipWaiting();
      })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys()
      .then(function (keys) {
        return Promise.all(keys
          .filter(function (key) { return key !== CACHE_VERSION; })
          .map(function (key) { return caches.delete(key); }));
      })
      .then(function () {
        return self.clients.claim();
      })
  );
});

self.addEventListener('fetch', function (event) {
  const request = event.request;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  event.respondWith(
    fetch(request, { cache: 'no-cache' })
      .then(function (response) {
        if (response && response.ok && response.type === 'basic') {
          const copy = response.clone();
          caches.open(CACHE_VERSION).then(function (cache) {
            cache.put(request, copy);
          });
        }
        return response;
      })
      .catch(function () {
        return caches.match(request, { ignoreSearch: true }).then(function (cached) {
          if (cached) return cached;
          if (request.mode === 'navigate') {
            return caches.match('index.html');
          }
          return Response.error();
        });
      })
  );
});
