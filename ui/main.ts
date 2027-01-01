type Id = number[];
type Field = 'Title' | 'UserName' | 'Password' | 'Url' | 'Notes' | 'Otp';
interface EntrySummary { id: Id; title: string }
interface GroupSummary { id: Id; name: string; entries: EntrySummary[]; groups: GroupSummary[] }
interface Status { vault_selected: boolean; key_selected: boolean; root: GroupSummary | null; dirty: boolean; discard_required: boolean }
interface Detail { fields: { field: Field; value: string | null; protected: boolean }[] }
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
const workspace = element('workspace');
const editor = element<HTMLFormElement>('editor');
const search = element<HTMLInputElement>('search');
const save = element<HTMLButtonElement>('save');
const clipboardEnabled = element<HTMLInputElement>('clipboard-enabled');
const code = element<HTMLOutputElement>('code');
const labels: Field[] = ['Title', 'UserName', 'Password', 'Url', 'Notes', 'Otp'];
const inputs = new Map<Field, HTMLInputElement>();
const touched = new Set<Field>();
let target: { id: Id; create: boolean } | null = null;
let matches: Set<string> | null = null;
let busy = false;
let activity = false;
let codeTimer = 0;
let viewState: Status = { vault_selected: false, key_selected: false, root: null, dirty: false, discard_required: false };
let selectedGroup: Id | null = null;
let searchTimer = 0;
let savedAt = 0;
let activityAt = 0;
const generatorPanel = element('generator-panel');
const preview = element<HTMLOutputElement>('preview');
const useGenerated = element<HTMLButtonElement>('generator-use');
const revealDraft = element<HTMLButtonElement>('reveal-draft');
const lengthInput = element<HTMLInputElement>('length');
function closeGenerator(): void {
    preview.value = '';
    useGenerated.disabled = true;
    generatorPanel.hidden = true;
    element('generator-open').setAttribute('aria-expanded', 'false');
}
function maskDraft(): void {
    const input = inputs.get('Password')!;
    input.type = 'password';
    revealDraft.setAttribute('aria-label', 'Reveal password draft');
    revealDraft.title = 'Reveal password draft';
}
for (const field of labels) {
    const row = document.createElement('div');
    row.className = 'field';
    const label = document.createElement('label');
    label.className = 'field-label';
    label.textContent = ({ Title: 'Title', UserName: 'Username', Password: 'Password', Url: 'Website', Notes: 'Notes', Otp: 'TOTP Base32 / otpauth URI' })[field];
    const input = document.createElement('input');
    input.id = 'field-' + field;
    label.htmlFor = input.id;
    input.type = field === 'Password' || field === 'Otp' ? 'password' : 'text';
    input.autocomplete = 'off';
    input.maxLength = 65536;
    input.addEventListener('input', () => {
        touched.add(field);
        if (field === 'Password') revealDraft.disabled = !input.value;
    });
    input.addEventListener('copy', e => { if (input.type === 'password') e.preventDefault(); });
    input.addEventListener('cut', e => { if (input.type === 'password') e.preventDefault(); });
    const controls = document.createElement('div');
    controls.className = 'field-controls';
    controls.append(input);
    if (field === 'Password') controls.append(element('copy-password'), revealDraft);
    if (field === 'UserName') controls.append(element('copy-username'));
    row.append(label, controls);
    element('fields').append(row);
    inputs.set(field, input);
}
function clearCode(): void {
    window.clearTimeout(codeTimer);
    code.value = '';
}
function clearEditor(): void {
    for (const input of inputs.values()) {
        input.value = '';
        input.placeholder = '';
        input.type = 'text';
    }
    touched.clear();
    target = null;
    editor.hidden = true;
    element('empty-detail').hidden = false;
    closeGenerator();
    maskDraft();
    revealDraft.disabled = true;
    element('editor-title').textContent = 'Entry';
    element('detail-avatar').textContent = '';
    clearCode();
}
function allowDraftDiscard(): boolean {
    return touched.size === 0 || window.confirm('Discard unapplied entry changes?');
}
function report(error: unknown): void {
    const messages: Record<string, string> = {
        storage_unavailable: 'Storage unavailable. Changes have not been saved.',
        conflict: 'The vault file changed externally. Save refused; edits are retained.',
        xml_loss: 'The vault contains data that cannot be preserved. Save refused; edits are retained.',
        storage_io: 'Storage write failed. Edits are retained.',
        unsupported_write: 'This vault format cannot be saved. Edits are retained.',
        verification_failed: 'Candidate verification failed. Edits are retained.',
        unsupported_edit: 'This field protection cannot be changed safely.',
        publication_uncertain: 'Publication or durability could not be verified. The file may have changed; the session is frozen. Reopen to inspect.',
        lease_unavailable: 'The replacement was published but its lock could not be renewed. The session is frozen. Reopen to inspect.',
        unsupported_value: 'This value cannot be saved: it contains only blank characters, or a character the vault format does not support.',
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
function sameId(a: Id | null, b: Id | null): boolean {
    return a !== null && b !== null && a.join(',') === b.join(',');
}
function initial(title: string): string {
    return Array.from(title.trim())[0]?.toUpperCase() || '?';
}
function allGroups(group: GroupSummary): GroupSummary[] {
    return [group, ...group.groups.flatMap(allGroups)];
}
function renderLists(root: GroupSummary): void {
    const groups = element('groups');
    const focused = document.activeElement as HTMLElement | null;
    const focusKey = focused?.dataset.rowKey;
    groups.replaceChildren();
    tree.replaceChildren();
    const flat = allGroups(root);
    if (selectedGroup && !flat.some(group => sameId(group.id, selectedGroup))) selectedGroup = null;
    const searchActive = matches !== null;
    const total = flat.reduce((sum, group) => sum + group.entries.length, 0);
    const groupButton = (group: GroupSummary | null, depth: number) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'group-row';
        button.dataset.rowKey = group ? 'group-' + group.id.join(',') : 'all';
        button.setAttribute('aria-pressed', String(group ? sameId(selectedGroup, group.id) : selectedGroup === null));
        const name = document.createElement('span');
        name.className = 'group-name';
        name.textContent = '  '.repeat(depth) + (group?.name ?? 'All entries');
        const count = document.createElement('span');
        count.className = 'count';
        count.textContent = String(group?.entries.length ?? total);
        button.append(name, count);
        button.addEventListener('click', () => {
            if (busy || !allowDraftDiscard()) return;
            clearEditor();
            selectedGroup = group?.id ?? null;
            search.value = '';
            matches = null;
            render();
        });
        groups.append(button);
    };
    groupButton(null, 0);
    const walk = (group: GroupSummary, depth: number): void => {
        groupButton(group, depth);
        for (const child of group.groups) walk(child, depth + 1);
    };
    walk(root, 0);
    let count = 0;
    let groupCount = 0;
    for (const group of flat) {
        if (!searchActive && selectedGroup && !sameId(group.id, selectedGroup)) continue;
        const entries = group.entries.filter(entry => !matches || matches.has(entry.id.join(',')));
        if (entries.length) groupCount++;
        for (const entry of entries) {
            count++;
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'entry-row';
            button.dataset.rowKey = 'entry-' + entry.id.join(',');
            button.setAttribute('aria-pressed', String(!!target && !target.create && sameId(target.id, entry.id)));
            const avatar = document.createElement('span');
            avatar.className = 'avatar';
            avatar.setAttribute('aria-hidden', 'true');
            avatar.textContent = initial(entry.title);
            const content = document.createElement('span');
            content.className = 'entry-text';
            const title = document.createElement('span');
            title.className = 'entry-title';
            title.textContent = entry.title;
            const subtitle = document.createElement('span');
            subtitle.className = 'entry-subtitle';
            subtitle.textContent = group.name;
            content.append(title, subtitle);
            button.append(avatar, content);
            button.addEventListener('click', () => void openEditor(entry.id, false));
            tree.append(button);
        }
    }
    element('result-count').textContent = searchActive ? count + ' results in ' + groupCount + ' groups' : count + ' entries';
    if (!count) {
        const empty = document.createElement('p');
        empty.className = 'result-count';
        empty.textContent = searchActive ? 'No matching entries.' : 'No entries in this group.';
        tree.append(empty);
    }
    if (focusKey) Array.from(document.querySelectorAll<HTMLElement>('[data-row-key]')).find(row => row.dataset.rowKey === focusKey)?.focus();
}
function renderFooter(): void {
    const opened = viewState.root !== null;
    element('status-dot').classList.toggle('open', opened);
    element('dirty').textContent = viewState.discard_required ? 'Locked — unsaved changes retained' : viewState.dirty ? 'Unsaved vault changes' : opened ? 'Vault open' : 'Locked';
    element('save-time').textContent = opened && savedAt ? 'Saved ' + Math.floor((Date.now() - savedAt) / 1000) + ' s ago' : '';
    element('lock-time').textContent = opened && activityAt ? 'Lock in ~' + Math.max(0, Math.ceil((300000 - (Date.now() - activityAt)) / 1000)) + ' s' : '';
}
function render(): void {
    const opened = viewState.root !== null;
    const pending = viewState.discard_required;
    form.hidden = opened || pending;
    element('locked-view').hidden = opened;
    element('pending').hidden = !pending;
    search.disabled = !opened;
    element<HTMLButtonElement>('search-button').disabled = !opened;
    element<HTMLButtonElement>('new-entry').disabled = !opened || busy;
    workspace.hidden = !opened;
    vault.disabled = busy || opened || pending;
    key.disabled = busy || opened || pending || !viewState.vault_selected;
    clearKey.disabled = busy || opened || pending || !viewState.key_selected;
    unlock.disabled = busy || opened || pending || !viewState.vault_selected || (!usePassword.checked && !viewState.key_selected);
    lock.disabled = busy || (!opened && !pending);
    password.disabled = busy || opened || pending || !usePassword.checked;
    usePassword.disabled = busy || opened || pending;
    save.disabled = busy || !viewState.dirty;
    vault.textContent = viewState.vault_selected ? 'Change vault' : 'Select vault';
    key.textContent = viewState.key_selected ? 'Change key file' : 'Select key file';
    if (!opened) {
        clearEditor();
        search.value = '';
        matches = null;
        selectedGroup = null;
        savedAt = 0;
        activityAt = 0;
        window.clearTimeout(searchTimer);
        element('groups').replaceChildren();
        element('result-count').textContent = '';
        tree.replaceChildren();
    } else {
        if (!activityAt) activityAt = Date.now();
        renderLists(viewState.root!);
    }
    renderFooter();
}
async function loadStatus(): Promise<void> {
    viewState = await invoke<Status>('vault_status');
}
async function run(job: () => Promise<void>): Promise<void> {
    if (busy) return;
    busy = true;
    message.textContent = '';
    try {
        await job();
    } catch (error) {
        report(error);
        try { await loadStatus(); } catch { viewState = { ...viewState, root: null }; }
    } finally {
        busy = false;
        render();
    }
}
async function action(command: string, args?: Record<string, unknown>): Promise<void> {
    await run(async () => {
        viewState = await invoke<Status>(command, args);
        if (command === 'save_vault' && !viewState.dirty) savedAt = Date.now();
    });
}
async function openEditor(id: Id, create: boolean): Promise<void> {
    if (busy || !viewState.root || !allowDraftDiscard()) return;
    await run(async () => {
        clearEditor();
        const detail = create ? null : await invoke<Detail>('entry_detail', { id });
        target = { id, create };
        for (const field of labels) {
            const input = inputs.get(field)!;
            const data = detail?.fields.find(item => item.field === field);
            input.type = data?.protected || field === 'Password' || field === 'Otp' ? 'password' : 'text';
            input.value = data?.value ?? '';
            input.placeholder = data?.protected ? 'Leave unchanged unless editing' : '';
        }
        const title = create ? 'New entry' : inputs.get('Title')!.value || 'Entry';
        element('editor-title').textContent = title;
        element('detail-avatar').textContent = initial(title);
        element('empty-detail').hidden = true;
        for (const id of ['delete', 'copy-password', 'copy-username', 'totp', 'copy-totp']) element(id).hidden = create;
        editor.hidden = false;
        inputs.get('Title')!.focus();
    });
}
async function applySearch(): Promise<void> {
    if (!viewState.root) return;
    const query = search.value;
    matches = query ? new Set((await invoke<Id[]>('search_entries', { query })).map(id => id.join(','))) : null;
}
function queueSearch(): void {
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
        if (!viewState.root) return;
        if (busy) { queueSearch(); return; }
        void run(applySearch);
    }, 180);
}
search.addEventListener('input', queueSearch);
element('search-button').addEventListener('click', queueSearch);
search.addEventListener('keydown', event => {
    if (event.key === 'Enter') { event.preventDefault(); queueSearch(); }
});
element('new-entry').addEventListener('click', () => {
    if (viewState.root) void openEditor(selectedGroup ?? viewState.root.id, true);
});
editor.addEventListener('submit', event => {
    event.preventDefault();
    if (!target || busy) return;
    const selected = target;
    const changes = labels.filter(field => touched.has(field)).map(field => ({ field, value: inputs.get(field)!.value }));
    if (!changes.length) return;
    void run(async () => {
        const request = selected.create ? { op: 'create', group: selected.id, changes } : { op: 'update', id: selected.id, changes };
        viewState = await invoke<Status>('edit_entry', { request });
        clearEditor();
        await applySearch();
    });
});
element('cancel').addEventListener('click', () => {
    if (!busy && allowDraftDiscard()) { clearEditor(); render(); element('new-entry').focus(); }
});
element('delete').addEventListener('click', () => {
    if (!target || target.create || busy || !window.confirm('Delete this entry?') || !allowDraftDiscard()) return;
    const id = target.id;
    void run(async () => {
        viewState = await invoke<Status>('edit_entry', { request: { op: 'delete', id, confirmed: true } });
        clearEditor();
        await applySearch();
    });
});
element('generator-open').addEventListener('click', () => {
    // Opening the panel is local UI state; a concurrent status poll must not swallow the click.
    if (!target || !viewState.root || editor.hidden) return;
    generatorPanel.hidden = false;
    element('generator-open').setAttribute('aria-expanded', 'true');
    element('generate').focus();
    generatorPanel.scrollIntoView({ block: 'nearest', inline: 'end' });
});
element('generator-close').addEventListener('click', () => {
    closeGenerator();
    element('generator-open').focus();
});
lengthInput.addEventListener('input', () => {
    element('length-value').textContent = lengthInput.value;
    preview.value = '';
    useGenerated.disabled = true;
});
element('generate').addEventListener('click', () => {
    if (!target || busy || generatorPanel.hidden) return;
    void run(async () => {
        const length = lengthInput.valueAsNumber;
        const generated = await invoke<string>('generate_password', { length });
        if (!generatorPanel.hidden && length === lengthInput.valueAsNumber) {
            preview.value = generated;
            useGenerated.disabled = false;
        }
    });
});
useGenerated.addEventListener('click', () => {
    if (!target || busy || !preview.value) return;
    inputs.get('Password')!.value = preview.value;
    touched.add('Password');
    revealDraft.disabled = false;
    maskDraft();
    closeGenerator();
    inputs.get('Password')!.focus();
});
revealDraft.addEventListener('click', () => {
    const input = inputs.get('Password')!;
    if (!target || busy || !touched.has('Password') || !input.value) return;
    if (input.type === 'text') maskDraft();
    else {
        input.type = 'text';
        revealDraft.setAttribute('aria-label', 'Hide password draft');
        revealDraft.title = 'Hide password draft';
    }
});
document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !generatorPanel.hidden) {
        event.preventDefault();
        closeGenerator();
        element('generator-open').focus();
    }
});
for (const [id, field] of [['copy-password', 'Password'], ['copy-username', 'UserName'], ['copy-totp', 'Otp']]) {
    element(id).addEventListener('click', () => {
        if (!target || target.create || busy) return;
        const entryId = target.id;
        void run(async () => { await invoke('copy_entry', { id: entryId, field }); });
    });
}
element('totp').addEventListener('click', () => {
    if (!target || target.create || busy) return;
    const id = target.id;
    void run(async () => {
        clearCode();
        code.value = await invoke<string>('entry_totp', { id });
        codeTimer = window.setTimeout(clearCode, Math.max(1, 30000 - Date.now() % 30000));
    });
});
clipboardEnabled.addEventListener('change', () => {
    const enabled = clipboardEnabled.checked;
    if (busy) { clipboardEnabled.checked = !enabled; return; }
    void run(async () => {
        try { await invoke('set_clipboard_enabled', { enabled }); }
        catch (error) { clipboardEnabled.checked = false; throw error; }
    });
});
save.addEventListener('click', () => void action('save_vault'));
vault.addEventListener('click', () => void action('select_vault'));
key.addEventListener('click', () => void action('select_key'));
clearKey.addEventListener('click', () => void action('clear_key'));
lock.addEventListener('click', () => {
    if (busy || !allowDraftDiscard()) return;
    if (viewState.dirty && !window.confirm('Discard unsaved vault changes?')) return;
    clearEditor();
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
// All copies from an open vault must go through the native TTL policy.
for (const event of ['copy', 'cut']) {
    document.addEventListener(event, e => { if (viewState.root) e.preventDefault(); });
}
for (const event of ['pointerdown', 'keydown']) {
    document.addEventListener(event, e => { if (e.isTrusted && viewState.root !== null) activity = true; });
}
async function refresh(): Promise<void> {
    if (busy) return;
    busy = true;
    const active = activity;
    activity = false;
    let changed = false;
    try {
        const next = await invoke<Status>('vault_status', { activity: active });
        changed = (next.root === null) !== (viewState.root === null) || next.discard_required !== viewState.discard_required
            || next.dirty !== viewState.dirty || next.vault_selected !== viewState.vault_selected || next.key_selected !== viewState.key_selected;
        viewState = next;
        if (active && next.root) activityAt = Date.now();
    } catch (error) {
        viewState = { ...viewState, root: null };
        changed = true;
        report(error);
    } finally {
        busy = false;
        if (changed) render();
        else renderFooter();
    }
}
window.setInterval(() => void refresh(), 1000);
render();
void action('vault_status');
