import { decode, request, ProtocolError, sameOrigin, webOrigin, isPopupRequest, trustedPopup } from './protocol.js';
import type { Context, Op, RequestPayload, ReplyPayload, PopupRequest } from './protocol.js';
import { probe, fillDocument } from './content.js';
const HOST = 'com.dc-tech.keeweb';
const TIMEOUT = 5000;
function native<K extends Op>(op: K, payload: RequestPayload[K]): Promise<ReplyPayload[K]> {
  const id = crypto.randomUUID();
  const message = request(id, op, payload);
  // Chrome implements native-endian u32 framing and passes its own extension origin
  // as argv[1]. Never emulate framing or supply an extension identity in the payload.
  return new Promise((resolve, reject) => {
    const port = chrome.runtime.connectNative(HOST);
    let settled = false;
    const finish = (error?: unknown, result?: ReplyPayload[K]) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { port.disconnect(); } catch { /* disconnected */ }
      if (error !== undefined) reject(error);
      else resolve(result as ReplyPayload[K]);
    };
    const timer = setTimeout(() => finish(new ProtocolError('E_TIMEOUT')), TIMEOUT);
    port.onDisconnect.addListener(() => {
      // Consume Chrome's lastError but never log its arbitrary message.
      void chrome.runtime.lastError;
      finish(new ProtocolError('E_APP_DOWN'));
    });
    port.onMessage.addListener(value => {
      if (settled) return;
      try { finish(undefined, decode(value, id, op)); }
      catch (error) { finish(error); }
    });
    try { port.postMessage(message); } catch { finish(new ProtocolError('E_APP_DOWN')); }
  });
}
async function current(expected?: Context): Promise<Context> {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const origin = webOrigin(tab?.url);
  if (!tab?.active || tab.id === undefined || !origin || tab.pendingUrl
      || (expected && (tab.id !== expected.tabId || !sameOrigin(expected.origin, tab.url)))) {
    throw new ProtocolError('E_DENIED');
  }
  const [result, extra] = await chrome.scripting.executeScript({
    target: { tabId: tab.id, frameIds: [0] }, world: 'ISOLATED', func: probe, args: [],
  });
  if (!result || extra || result.frameId !== 0 || result.result !== origin
      || !result.documentId || (expected && result.documentId !== expected.documentId)) {
    throw new ProtocolError('E_DENIED');
  }
  return { tabId: tab.id, documentId: result.documentId, origin };
}
async function handle(message: PopupRequest): Promise<unknown> {
  if (message.type === 'list') {
    const context = await current();
    const hello = await native('hello', { client: 'extension', contract: 1 });
    if (hello.state === 'locked') throw new ProtocolError('E_LOCKED');
    const { entries } = await native('match_origin', { origin: context.origin });
    await current(context);
    return { ok: true, context, entries };
  }
  const context = await current(message.context);
  // Do not trust a stale selection or an arbitrary ID from a popup.
  const { entries } = await native('match_origin', { origin: context.origin });
  if (!entries.some(entry => entry.id === message.entryId)) throw new ProtocolError('E_NOT_FOUND');
  await current(context);
  const credentials = await native('reveal', { origin: context.origin, entry_id: message.entryId });
  const expires = Date.now() + TIMEOUT;
  try {
    await current(context);
    if (Date.now() > expires) throw new ProtocolError('E_TIMEOUT');
    const [result, extra] = await chrome.scripting.executeScript({
      target: { tabId: context.tabId, documentIds: [context.documentId] },
      world: 'ISOLATED', func: fillDocument,
      args: [context.origin, credentials.username, credentials.password, expires],
    });
    if (!result || extra || result.frameId !== 0 || result.documentId !== context.documentId || result.result !== true) {
      throw new ProtocolError('E_DENIED');
    }
    return { ok: true };
  } finally {
    // Drop references immediately. JS strings cannot be reliably zeroized.
    credentials.username = '';
    credentials.password = '';
  }
}
let busy = false;
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (!trustedPopup(sender, chrome.runtime.id, chrome.runtime.getURL('popup.html')) || !isPopupRequest(message)) {
    reply({ ok: false, code: 'E_INVALID' });
    return false;
  }
  if (busy) { reply({ ok: false, code: 'E_RATE_LIMITED' }); return false; }
  busy = true;
  void handle(message).then(reply, error => reply({
    ok: false, code: error instanceof ProtocolError ? error.code : 'E_INTERNAL',
  })).finally(() => { busy = false; });
  return true;
});
