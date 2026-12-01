interface EntrySummary { title: string }
interface GroupSummary { name: string; entries: EntrySummary[]; groups: GroupSummary[] }
interface Status { vault_selected: boolean; key_selected: boolean; root: GroupSummary | null; dirty: boolean; discard_required: boolean }
type Invoke = <T>(command: string, args?: Record<string, unknown>) => Promise<T>;
const invoke: Invoke = (window as unknown as { __TAURI__: { core: { invoke: Invoke } } }).__TAURI__.core.invoke;
function element<T extends HTMLElement>(id: string): T {
    const node = document.getElementById(id);
    if (!node) throw new Error('Missing UI element');
    return node as T;
}
const form = element<HTMLFormElement>('unlock');
const password = element<HTMLInputElement>('password');
const usePassword = element<HTMLInputElement>('use-password');
const vault = element<HTMLButtonElement>('select-vault');
const key = element<HTMLButtonElement>('select-key');
const clearKey = element<HTMLButtonElement>('clear-key');
const unlock = element<HTMLButtonElement>('open');
const lock = element<HTMLButtonElement>('lock');
const tree = element<HTMLDivElement>('tree');
const message = element<HTMLParagraphElement>('message');
let busy = false;
let viewState: Status = { vault_selected: false, key_selected: false, root: null, dirty: false, discard_required: false };
function renderGroup(group: GroupSummary): HTMLElement {
    const section = document.createElement('details');
    const summary = document.createElement('summary');
    summary.textContent = group.name;
    section.append(summary);
    for (const entry of group.entries) {
        const row = document.createElement('p');
        row.textContent = entry.title;
        section.append(row);
    }
    for (const child of group.groups) section.append(renderGroup(child));
    return section;
}
function render(): void {
    const opened = viewState.root !== null || viewState.discard_required;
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
    if (viewState.discard_required) {
        tree.textContent = 'Unsaved changes retained. Confirm discard using Lock vault.';
    }
    if (viewState.root !== null) {
        const root = renderGroup(viewState.root) as HTMLDetailsElement;
        root.open = true;
        tree.append(root);
    }
}
const errors: Record<string, string> = {
    storage_unavailable: 'Secure storage integration is not available in this build.',
    invalid_input: 'Select a vault and supply valid credentials.',
    invalid_vault: 'Unable to open the vault with these credentials.',
    confirmation_required: 'Unsaved changes must be saved or explicitly discarded.',
    internal: 'Operation failed.'
};
async function action(command: string, args?: Record<string, unknown>): Promise<void> {
    if (busy) return;
    busy = true;
    message.textContent = '';
    // Never leave stale entry metadata visible while an operation is pending.
    viewState = { ...viewState, root: null };
    render();
    try {
        viewState = await invoke<Status>(command, args);
    } catch (error: unknown) {
        message.textContent = typeof error === 'string' && Object.hasOwn(errors, error)
            ? errors[error] : 'Operation failed.';
        try { viewState = await invoke<Status>('vault_status'); } catch { /* remain redacted */ }
    } finally {
        password.value = '';
        busy = false;
        render();
    }
}
vault.addEventListener('click', () => void action('select_vault'));
key.addEventListener('click', () => void action('select_key'));
clearKey.addEventListener('click', () => void action('clear_key'));
lock.addEventListener('click', () => {
    if (viewState.dirty && !window.confirm('Discard unsaved changes?')) return;
    void action('lock_vault', { discardConfirmed: viewState.dirty });
});
usePassword.addEventListener('change', () => { password.value = ''; render(); });
form.addEventListener('submit', event => {
    event.preventDefault();
    if (busy) return;
    const value = usePassword.checked ? password.value : null;
    password.value = '';
    void action('unlock_vault', { password: value });
});
// The Rust clock is authoritative. Polling alone never resets inactivity.
let activity = false;
for (const event of ['pointerdown', 'keydown']) {
    document.addEventListener(event, e => {
        if (e.isTrusted && viewState.root !== null) activity = true;
    });
}
async function refresh(): Promise<void> {
    if (busy || (viewState.root === null && !viewState.discard_required)) return;
    busy = true;
    const active = activity;
    activity = false;
    let changed = false;
    try {
        const next = await invoke<Status>('vault_status', { activity: active });
        changed = (next.root === null) !== (viewState.root === null)
            || next.discard_required !== viewState.discard_required;
        viewState = next;
    } catch {
        viewState = { ...viewState, root: null };
        changed = true;
        message.textContent = 'Vault status unavailable.';
    } finally {
        busy = false;
        if (changed) render();
    }
}
window.setInterval(() => void refresh(), 1000);
render();
void action('vault_status');
