import { rmSync, mkdirSync, copyFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
rmSync('dist', { recursive: true, force: true });
mkdirSync('dist');
execFileSync(process.platform === 'win32' ? 'tsc.cmd' : 'tsc', [], { stdio: 'inherit', shell: process.platform === 'win32' });
for (const name of ['manifest.json', 'popup.html', 'popup.css']) copyFileSync(name, 'dist/' + name);
