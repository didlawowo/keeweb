// Serialized by chrome.scripting into the isolated world. No persistent listener,
// no page-to-extension messages, no secret returned. Functions must be standalone.
export function probe(): string | null {
  if (window.top !== window || !['https:', 'http:'].includes(location.protocol)) return null;
  return location.origin;
}
export function fillDocument(origin: string, username: string, password: string, expires: number): boolean {
  const authorized = () => window.top === window && location.origin === origin
    && ['https:', 'http:'].includes(location.protocol) && Date.now() <= expires;
  if (!authorized() || typeof username !== 'string' || typeof password !== 'string') return false;
  const usable = (field: HTMLInputElement) => !field.disabled && !field.readOnly
    && field.getClientRects().length > 0 && getComputedStyle(field).visibility === 'visible'
    && getComputedStyle(field).opacity !== '0';
  const passwords = Array.from(document.querySelectorAll<HTMLInputElement>('input[type="password"]'))
    .filter(field => usable(field) && field.autocomplete !== 'new-password');
  if (passwords.length !== 1) return false;
  const secret = passwords[0];
  if (!secret || !secret.form) return false;
  const form = secret.form;
  if (new URL(form.action, location.href).origin !== origin) return false;
  const candidates = Array.from(form.elements).filter((field): field is HTMLInputElement =>
    field instanceof HTMLInputElement && ['text', 'email', 'tel'].includes(field.type)
    && usable(field) && field.autocomplete !== 'one-time-code');
  const explicit = candidates.filter(field => field.autocomplete === 'username');
  const account = explicit.length === 1 ? explicit[0] : explicit.length === 0 && candidates.length === 1 ? candidates[0] : undefined;
  if (username && !account) return false;
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  if (!setter || !authorized()) return false;
  // Populate both values before dispatching events (page handlers can run synchronously).
  if (account) setter.call(account, username);
  setter.call(secret, password);
  for (const field of [account, secret]) {
    if (!field || !authorized() || !field.isConnected) continue;
    field.dispatchEvent(new Event('input', { bubbles: true }));
    if (authorized() && field.isConnected) field.dispatchEvent(new Event('change', { bubbles: true }));
  }
  return true; // Never submit the form.
}
