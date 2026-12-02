export const codes = [
  'E_BAD_VERSION', 'E_UNAUTHENTICATED', 'E_APP_DOWN', 'E_LOCKED',
  'E_CONSENT_REQUIRED', 'E_DENIED', 'E_NOT_FOUND', 'E_INVALID',
  'E_TOO_LARGE', 'E_RATE_LIMITED', 'E_TIMEOUT', 'E_INTERNAL',
] as const;
export type ErrorCode = typeof codes[number];
export class ProtocolError extends Error {
  constructor(readonly code: ErrorCode) { super(code); }
}
export type Entry = { id: string; title: string; username: string };
export type Credentials = { username: string; password: string };
type State = 'locked' | 'unlocked';
export type RequestPayload = {
  hello: { client: 'extension'; contract: 1 };
  status: Record<string, never>;
  match_origin: { origin: string };
  reveal: { origin: string; entry_id: string };
  lock: Record<string, never>;
};
export type ReplyPayload = {
  hello: { app: string; contract: 1; state: State };
  status: { state: State; vault: string };
  match_origin: { entries: Entry[] };
  reveal: Credentials;
  lock: Record<string, never>;
};
export type Op = keyof RequestPayload;
export function exact(value: unknown, keys: string[]): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    && Object.keys(value).length === keys.length
    && keys.every(key => Object.hasOwn(value, key));
}
export function bytes(value: string): number { return new TextEncoder().encode(value).length; }
export function bounded(value: unknown, max: number): value is string {
  return typeof value === 'string' && value.length > 0 && bytes(value) <= max;
}
export function webOrigin(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
    return bounded(url.origin, 2048) ? url.origin : null;
  } catch { return null; }
}
export function sameOrigin(expected: unknown, url: unknown): boolean {
  return typeof expected === 'string' && webOrigin(expected) === expected && webOrigin(url) === expected;
}
export function isCode(value: unknown): value is ErrorCode {
  return codes.some(code => code === value);
}
export function isEntry(value: unknown): value is Entry {
  return exact(value, ['id', 'title', 'username']) && bounded(value.id, 128)
    && typeof value.title === 'string' && typeof value.username === 'string';
}
function entries(value: unknown): value is Entry[] {
  return Array.isArray(value) && value.every(isEntry)
    && new Set(value.map(entry => entry.id)).size === value.length;
}
function state(value: unknown): value is State { return value === 'locked' || value === 'unlocked'; }
export function request<K extends Op>(id: string, op: K, payload: RequestPayload[K]) {
  const origin = (value: unknown) => typeof value === 'string' && sameOrigin(value, value);
  const candidate: unknown = payload;
  let valid = false;
  switch (op) {
    case 'hello': valid = exact(candidate, ['client', 'contract']) && candidate.client === 'extension' && candidate.contract === 1; break;
    case 'status': case 'lock': valid = exact(candidate, []); break;
    case 'match_origin': valid = exact(candidate, ['origin']) && origin(candidate.origin); break;
    case 'reveal': valid = exact(candidate, ['origin', 'entry_id']) && origin(candidate.origin) && bounded(candidate.entry_id, 128); break;
  }
  if (!valid || !bounded(id, 128)) throw new ProtocolError('E_INVALID');
  const message = { v: 1, id, op, payload };
  if (bytes(JSON.stringify(message)) > 64 * 1024) throw new ProtocolError('E_TOO_LARGE');
  return message;
}
export function decode<K extends Op>(value: unknown, id: string, op: K): ReplyPayload[K] {
  if (typeof value !== 'object' || value === null) throw new ProtocolError('E_INVALID');
  if (bytes(JSON.stringify(value)) > 512 * 1024) throw new ProtocolError('E_TOO_LARGE');
  if (exact(value, ['v', 'id', 'ok', 'error']) && value.ok === false && value.id === id && value.v === 1
      && exact(value.error, ['code', 'message']) && isCode(value.error.code) && typeof value.error.message === 'string') {
    throw new ProtocolError(value.error.code);
  }
  if (!exact(value, ['v', 'id', 'ok', 'payload']) || value.id !== id || value.ok !== true) throw new ProtocolError('E_INVALID');
  if (value.v !== 1) throw new ProtocolError('E_BAD_VERSION');
  const p = value.payload;
  let valid = false;
  switch (op) {
    case 'hello': valid = exact(p, ['app', 'contract', 'state']) && typeof p.app === 'string' && p.contract === 1 && state(p.state); break;
    case 'status': valid = exact(p, ['state', 'vault']) && state(p.state) && typeof p.vault === 'string'; break;
    case 'match_origin': valid = exact(p, ['entries']) && entries(p.entries); break;
    case 'reveal': valid = exact(p, ['username', 'password']) && typeof p.username === 'string' && typeof p.password === 'string'; break;
    case 'lock': valid = exact(p, []); break;
  }
  if (!valid) throw new ProtocolError('E_INVALID');
  return p as ReplyPayload[K];
}
export type Context = { tabId: number; documentId: string; origin: string };
export function isContext(value: unknown): value is Context {
  return exact(value, ['tabId', 'documentId', 'origin']) && typeof value.tabId === 'number'
    && Number.isSafeInteger(value.tabId) && value.tabId >= 0 && bounded(value.documentId, 128)
    && typeof value.origin === 'string' && sameOrigin(value.origin, value.origin);
}
export type PopupRequest = { type: 'list' } | { type: 'fill'; context: Context; entryId: string };
export function isPopupRequest(value: unknown): value is PopupRequest {
  return (exact(value, ['type']) && value.type === 'list')
    || (exact(value, ['type', 'context', 'entryId']) && value.type === 'fill'
      && isContext(value.context) && bounded(value.entryId, 128));
}
export function isListReply(value: unknown): value is { ok: true; context: Context; entries: Entry[] } {
  return exact(value, ['ok', 'context', 'entries']) && value.ok === true && isContext(value.context) && entries(value.entries);
}
export function isFillReply(value: unknown): boolean { return exact(value, ['ok']) && value.ok === true; }
export function errorCode(value: unknown): ErrorCode {
  return exact(value, ['ok', 'code']) && value.ok === false && isCode(value.code) ? value.code : 'E_INVALID';
}
export function trustedPopup(sender: { id?: string; url?: string; origin?: string; tab?: unknown }, id: string, url: string): boolean {
  return sender.id === id && sender.url === url && sender.origin === 'chrome-extension://' + id && sender.tab === undefined;
}
