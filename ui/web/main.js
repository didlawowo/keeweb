"use strict";
const invoke = window.__TAURI__.core.invoke;
function element(id) {
    const node = document.getElementById(id);
    if (!node)
        throw new Error('Missing UI element');
    return node;
}
const form = element('unlock');
const password = element('password');
const usePassword = element('use-password');
const vault = element('select-vault');
const key = element('select-key');
const clearKey = element('clear-key');
const unlock = element('open');
const lock = element('lock');
const tree = element('tree');
const message = element('message');
const workspace = element('workspace');
const editor = element('editor');
const search = element('search');
const save = element('save');
const clipboardEnabled = element('clipboard-enabled');
const code = element('code');
const labels = ['Title', 'UserName', 'Password', 'Url', 'Notes', 'Otp'];
const inputs = new Map();
const touched = new Set();
let target = null;
let matches = null;
let busy = false;
let activity = false;
let codeTimer = 0;
let viewState = { vault_selected: false, key_selected: false, root: null, dirty: false, discard_required: false };
for (const field of labels) {
    const label = document.createElement('label');
    label.textContent = field === 'Otp' ? 'TOTP Base32 / otpauth URI' : field;
    const input = document.createElement('input');
    input.type = field === 'Password' || field === 'Otp' ? 'password' : 'text';
    input.autocomplete = 'off';
    input.maxLength = 65536;
    input.addEventListener('input', () => touched.add(field));
    input.addEventListener('copy', e => { if (input.type === 'password')
        e.preventDefault(); });
    input.addEventListener('cut', e => { if (input.type === 'password')
        e.preventDefault(); });
    label.append(input);
    element('fields').append(label, document.createElement('p'));
    inputs.set(field, input);
}
function clearCode() {
    window.clearTimeout(codeTimer);
    code.value = '';
}
function clearEditor() {
    for (const input of inputs.values()) {
        input.value = '';
        input.placeholder = '';
        input.type = 'text';
    }
    touched.clear();
    target = null;
    editor.hidden = true;
    clearCode();
}
function allowDraftDiscard() {
    return touched.size === 0 || window.confirm('Discard unapplied entry changes?');
}
function report(error) {
    const messages = {
        storage_unavailable: 'Storage unavailable. Changes have not been saved.',
        conflict: 'The vault file changed externally. Save refused; edits are retained.',
        xml_loss: 'The vault contains data that cannot be preserved. Save refused; edits are retained.',
        storage_io: 'Storage write failed. Edits are retained.',
        unsupported_write: 'This vault format cannot be saved. Edits are retained.',
        verification_failed: 'Candidate verification failed. Edits are retained.',
        unsupported_edit: 'This field protection cannot be changed safely.',
        publication_uncertain: 'Publication or durability could not be verified. The file may have changed; the session is frozen. Reopen to inspect.',
        lease_unavailable: 'The replacement was published but its lock could not be renewed. The session is frozen. Reopen to inspect.',
        invalid_input: 'Invalid input, unreadable file, size limit exceeded, or unsupported TOTP configuration.',
        invalid_vault: 'Invalid or unsupported vault format.',
        invalid_credentials: 'Unable to authenticate the vault. Credentials may be incorrect or the vault may be damaged.',
        confirmation_required: 'Unsaved changes require explicit discard or a successful save.',
        clipboard_disabled: 'Clipboard copying is disabled.',
        clipboard_unavailable: 'Native clipboard unavailable.',
        locked: 'Vault locked or already in use.',
        not_found: 'Entry or field not found; adding fields to an existing entry is not supported by this writer.',
        entropy_unavailable: 'Secure randomness unavailable.'
    };
    message.textContent = typeof error === 'string' && Object.hasOwn(messages, error) ? messages[error] : 'Operation failed.';
}
function renderGroup(group) {
    const section = document.createElement('details');
    section.open = true;
    const summary = document.createElement('summary');
    summary.textContent = group.name;
    section.append(summary);
    const add = document.createElement('button');
    add.type = 'button';
    add.textContent = 'New entry';
    add.addEventListener('click', () => void openEditor(group.id, true));
    section.append(add);
    for (const entry of group.entries) {
        if (matches && !matches.has(entry.id.join(',')))
            continue;
        const row = document.createElement('p');
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = entry.title;
        button.addEventListener('click', () => void openEditor(entry.id, false));
        row.append(button);
        section.append(row);
    }
    for (const child of group.groups)
        section.append(renderGroup(child));
    return section;
}
function render() {
    const opened = viewState.root !== null;
    const pending = viewState.discard_required;
    form.hidden = opened || pending;
    workspace.hidden = !opened;
    vault.disabled = busy || opened || pending;
    key.disabled = busy || opened || pending;
    clearKey.disabled = busy || opened || pending || !viewState.key_selected;
    unlock.disabled = busy || opened || pending || !viewState.vault_selected || (!usePassword.checked && !viewState.key_selected);
    lock.disabled = busy || (!opened && !pending);
    password.disabled = busy || opened || pending || !usePassword.checked;
    usePassword.disabled = busy || opened || pending;
    save.disabled = busy || !viewState.dirty;
    vault.textContent = viewState.vault_selected ? 'Change vault' : 'Select vault';
    key.textContent = viewState.key_selected ? 'Change key file' : 'Select key file';
    element('dirty').textContent = viewState.dirty ? 'Unsaved vault changes' : '';
    tree.replaceChildren();
    if (!opened) {
        clearEditor();
        search.value = '';
        matches = null;
    }
    if (pending)
        tree.textContent = 'Unsaved changes retained. Save or confirm discard using Lock vault.';
    if (viewState.root)
        tree.append(renderGroup(viewState.root));
}
async function loadStatus() {
    viewState = await invoke('vault_status');
}
async function run(job) {
    if (busy)
        return;
    busy = true;
    message.textContent = '';
    try {
        await job();
    }
    catch (error) {
        report(error);
        try {
            await loadStatus();
        }
        catch {
            viewState = { ...viewState, root: null };
        }
    }
    finally {
        busy = false;
        render();
    }
}
async function action(command, args) {
    await run(async () => { viewState = await invoke(command, args); });
}
async function openEditor(id, create) {
    if (busy || !viewState.root || !allowDraftDiscard())
        return;
    await run(async () => {
        clearEditor();
        const detail = create ? null : await invoke('entry_detail', { id });
        target = { id, create };
        for (const field of labels) {
            const input = inputs.get(field);
            const data = detail?.fields.find(item => item.field === field);
            input.type = data?.protected || field === 'Password' || field === 'Otp' ? 'password' : 'text';
            input.value = data?.value ?? '';
            input.placeholder = data?.protected ? 'Leave unchanged unless editing' : '';
        }
        element('editor-title').textContent = create ? 'New entry' : 'Edit entry';
        for (const id of ['delete', 'copy-password', 'copy-username', 'totp', 'copy-totp'])
            element(id).hidden = create;
        editor.hidden = false;
    });
}
async function applySearch() {
    if (!viewState.root)
        return;
    matches = search.value ? new Set((await invoke('search_entries', { query: search.value })).map(id => id.join(','))) : null;
}
element('search-button').addEventListener('click', () => void run(applySearch));
search.addEventListener('keydown', event => {
    if (event.key === 'Enter') {
        event.preventDefault();
        void run(applySearch);
    }
});
editor.addEventListener('submit', event => {
    event.preventDefault();
    if (!target || busy)
        return;
    const selected = target;
    const changes = labels.filter(field => touched.has(field)).map(field => ({ field, value: inputs.get(field).value }));
    if (!changes.length)
        return;
    void run(async () => {
        const request = selected.create ? { op: 'create', group: selected.id, changes } : { op: 'update', id: selected.id, changes };
        viewState = await invoke('edit_entry', { request });
        clearEditor();
        await applySearch();
    });
});
element('cancel').addEventListener('click', () => { if (!busy && allowDraftDiscard())
    clearEditor(); });
element('delete').addEventListener('click', () => {
    if (!target || target.create || busy || !window.confirm('Delete this entry?') || !allowDraftDiscard())
        return;
    const id = target.id;
    void run(async () => {
        viewState = await invoke('edit_entry', { request: { op: 'delete', id, confirmed: true } });
        clearEditor();
        await applySearch();
    });
});
element('generate').addEventListener('click', () => {
    if (!target || busy)
        return;
    void run(async () => {
        inputs.get('Password').value = await invoke('generate_password', { length: element('length').valueAsNumber });
        touched.add('Password');
    });
});
for (const [id, field] of [['copy-password', 'Password'], ['copy-username', 'UserName'], ['copy-totp', 'Otp']]) {
    element(id).addEventListener('click', () => {
        if (!target || target.create || busy)
            return;
        const entryId = target.id;
        void run(async () => { await invoke('copy_entry', { id: entryId, field }); });
    });
}
element('totp').addEventListener('click', () => {
    if (!target || target.create || busy)
        return;
    const id = target.id;
    void run(async () => {
        clearCode();
        code.value = await invoke('entry_totp', { id });
        codeTimer = window.setTimeout(clearCode, Math.max(1, 30000 - Date.now() % 30000));
    });
});
clipboardEnabled.addEventListener('change', () => {
    const enabled = clipboardEnabled.checked;
    if (busy) {
        clipboardEnabled.checked = !enabled;
        return;
    }
    void run(async () => {
        try {
            await invoke('set_clipboard_enabled', { enabled });
        }
        catch (error) {
            clipboardEnabled.checked = false;
            throw error;
        }
    });
});
save.addEventListener('click', () => void action('save_vault'));
vault.addEventListener('click', () => void action('select_vault'));
key.addEventListener('click', () => void action('select_key'));
clearKey.addEventListener('click', () => void action('clear_key'));
lock.addEventListener('click', () => {
    if (busy || !allowDraftDiscard())
        return;
    if (viewState.dirty && !window.confirm('Discard unsaved vault changes?'))
        return;
    clearEditor();
    void action('lock_vault', { discardConfirmed: viewState.dirty });
});
usePassword.addEventListener('change', () => { password.value = ''; render(); });
form.addEventListener('submit', event => {
    event.preventDefault();
    if (busy)
        return;
    const value = usePassword.checked ? password.value : null;
    password.value = '';
    void action('unlock_vault', { password: value });
});
// All copies from an open vault must go through the native TTL policy.
for (const event of ['copy', 'cut']) {
    document.addEventListener(event, e => { if (viewState.root)
        e.preventDefault(); });
}
for (const event of ['pointerdown', 'keydown']) {
    document.addEventListener(event, e => { if (e.isTrusted && viewState.root !== null)
        activity = true; });
}
async function refresh() {
    if (busy)
        return;
    busy = true;
    const active = activity;
    activity = false;
    let changed = false;
    try {
        const next = await invoke('vault_status', { activity: active });
        changed = (next.root === null) !== (viewState.root === null) || next.discard_required !== viewState.discard_required
            || next.dirty !== viewState.dirty || next.vault_selected !== viewState.vault_selected || next.key_selected !== viewState.key_selected;
        viewState = next;
    }
    catch (error) {
        viewState = { ...viewState, root: null };
        changed = true;
        report(error);
    }
    finally {
        busy = false;
        if (changed)
            render();
    }
}
window.setInterval(() => void refresh(), 1000);
render();
void action('vault_status');
