// The web version as an installed app. Older phones only install an app that has this file.
// It keeps no pages, so that nobody works with an old version. It only says so when there is no connection.
const PAGE = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>Ease Service</title>
<style>body{font:17px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0;padding:24px;text-align:center}a{display:inline-block;margin-top:10px;padding:12px 22px;border-radius:12px;background:#5b46c8;color:#fff;text-decoration:none;font-weight:600}</style>
<div><h1>No connection</h1><p>Ease Service needs the internet here. Check the connection and try again.</p><a href="./">Try again</a></div></html>`;
self.addEventListener('install', () => { void self.skipWaiting(); });
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
self.addEventListener('fetch', event => {
  if (event.request.mode !== 'navigate') return;
  event.respondWith(fetch(event.request).catch(() => new Response(PAGE, { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } })));
});
