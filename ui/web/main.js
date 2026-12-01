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
let busy = false;
let viewState = { vault_selected: false, key_selected: false, root: null };
function renderGroup(group) {
    const section = document.createElement('details');
    const summary = document.createElement('summary');
    summary.textContent = group.name;
    section.append(summary);
    for (const entry of group.entries) {
        const row = document.createElement('p');
        row.textContent = entry.title;
        section.append(row);
    }
    for (const child of group.groups)
        section.append(renderGroup(child));
    return section;
}
function render() {
    const opened = viewState.root !== null;
    form.hidden = opened;
    vault.disabled = busy || opened;
    key.disabled = busy || opened;
    clearKey.disabled = busy || opened || !viewState.key_selected;
    unlock.disabled = busy || opened || !viewState.vault_selected || (!usePassword.checked && !viewState.key_selected);
    lock.disabled = busy || !opened;
    password.disabled = busy || opened || !usePassword.checked;
    usePassword.disabled = busy || opened;
    vault.textContent = viewState.vault_selected ? 'Change vault' : 'Select vault';
    key.textContent = viewState.key_selected ? 'Change key file' : 'Select key file';
    tree.replaceChildren();
    if (viewState.root !== null) {
        const root = renderGroup(viewState.root);
        root.open = true;
        tree.append(root);
    }
}
const errors = {
    storage_unavailable: 'Secure storage integration is not available in this build.',
    invalid_input: 'Select a vault and supply valid credentials.',
    invalid_vault: 'Unable to open the vault with these credentials.',
    internal: 'Operation failed.'
};
async function action(command, args) {
    if (busy)
        return;
    busy = true;
    message.textContent = '';
    // Never leave stale entry metadata visible while an operation is pending.
    viewState = { ...viewState, root: null };
    render();
    try {
        viewState = await invoke(command, args);
    }
    catch (error) {
        message.textContent = typeof error === 'string' && Object.hasOwn(errors, error)
            ? errors[error] : 'Operation failed.';
    }
    finally {
        password.value = '';
        busy = false;
        render();
    }
}
vault.addEventListener('click', () => void action('select_vault'));
key.addEventListener('click', () => void action('select_key'));
clearKey.addEventListener('click', () => void action('clear_key'));
lock.addEventListener('click', () => void action('lock_vault'));
usePassword.addEventListener('change', () => { password.value = ''; render(); });
form.addEventListener('submit', event => {
    event.preventDefault();
    if (busy)
        return;
    const value = usePassword.checked ? password.value : null;
    password.value = '';
    void action('unlock_vault', { password: value });
});
render();
void action('vault_status');
