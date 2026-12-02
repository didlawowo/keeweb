// Dependency-free security/style lint; TypeScript's strict/noUnused checks run separately.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
const manifest = JSON.parse(readFileSync('manifest.json', 'utf8'));
assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'nativeMessaging', 'scripting']);
for (const key of ['host_permissions', 'optional_host_permissions', 'content_scripts', 'externally_connectable', 'web_accessible_resources', 'optional_permissions']) {
  assert.equal(Object.hasOwn(manifest, key), false, key);
}
assert.equal(manifest.manifest_version, 3);
for (const file of readdirSync('src').filter(name => name.endsWith('.ts'))) {
  const source = readFileSync('src/' + file, 'utf8');
  assert.doesNotMatch(source, /\b(?:any|eval|localStorage|sessionStorage|indexedDB|fetch|XMLHttpRequest|WebSocket|innerHTML|outerHTML)\b|\bchrome\.storage\b|\bconsole\./, file);
  assert.doesNotMatch(source, /[ \t]+$/m, file);
  assert.ok(source.endsWith('\n'), file);
}
assert.doesNotMatch(readFileSync('popup.html', 'utf8'), /https?:|\son\w+\s*=|<script(?![^>]*\bsrc=)/i);
