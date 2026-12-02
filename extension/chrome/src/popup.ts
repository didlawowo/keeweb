import { errorCode, isListReply, isFillReply } from './protocol.js';
const status = document.querySelector<HTMLElement>('#status')!;
const origin = document.querySelector<HTMLElement>('#origin')!;
const list = document.querySelector<HTMLElement>('#entries')!;
const search = document.querySelector<HTMLButtonElement>('#search')!;
function clear() { list.replaceChildren(); origin.textContent = ''; }
async function lookup() {
  clear();
  search.disabled = true;
  status.textContent = 'Checking KeeWeb…';
  try {
    const result = await chrome.runtime.sendMessage({ type: 'list' });
    if (!isListReply(result)) { status.textContent = errorCode(result); return; }
    origin.textContent = result.context.origin;
    status.textContent = result.entries.length ? 'Select an entry to fill. Confirm in KeeWeb.' : 'No matching entry.';
    for (const entry of result.entries) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = entry.title + ' — ' + entry.username;
      button.addEventListener('click', async event => {
        if (!event.isTrusted) return;
        clear();
        search.disabled = true;
        status.textContent = 'Confirm in KeeWeb…';
        try {
          const reply = await chrome.runtime.sendMessage({ type: 'fill', context: result.context, entryId: entry.id });
          status.textContent = isFillReply(reply) ? 'Filled. Submit manually if correct.' : errorCode(reply);
        } catch { status.textContent = 'E_INTERNAL'; }
        finally { search.disabled = false; }
      }, { once: true });
      list.append(button);
    }
  } catch { status.textContent = 'E_INTERNAL'; }
  finally { search.disabled = false; }
}
search.addEventListener('click', event => { if (event.isTrusted) void lookup(); });
