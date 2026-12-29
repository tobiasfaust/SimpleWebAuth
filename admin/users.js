'use strict';

const {usersCsrf} = document.getElementById('users-config').dataset;

function showToast(message, ok = true) {
    const toast = document.getElementById('toast');
    toast.textContent = message;
    toast.className = 'toast ' + (ok ? 'success' : 'error');
    toast.style.display = 'block';
    setTimeout(() => { toast.style.display = 'none'; }, 3000);
}

async function post(action, fields) {
    const body = new FormData();
    Object.entries({action, csrf: usersCsrf, ...fields}).forEach(([key, value]) => body.append(key, value));
    const response = await fetch(location.pathname, {method: 'POST', body, credentials: 'same-origin'});
    const result = await response.json();
    if (!response.ok || !result.ok) {
        const error = new Error('User operation failed');
        error.code = result.error;
        throw error;
    }
    return result;
}

const workspace = document.querySelector('.user-workspace');
const tabs = document.getElementById('user-tabs');
const panel = document.getElementById('user-panel');
let viewBusy = false;
let loadingUser = false;
let refreshBlocked = false;
let retryUsername = '';
let tabLayoutWidth = 0;

function orderedUserTabs() {
    return [...tabs.querySelectorAll('.user-tab')].sort((a, b) => Number(a.dataset.order) - Number(b.dataset.order));
}

function layoutUserTabs() {
    const buttons = orderedUserTabs();
    const width = tabs.getBoundingClientRect().width;
    if (!buttons.length || width <= 0) return;
    tabLayoutWidth = tabs.clientWidth;
    const focused = tabs.contains(document.activeElement) ? document.activeElement : null;
    const measure = document.createElement('div');
    measure.className = 'user-tabs-measure';
    measure.setAttribute('aria-hidden', 'true');
    buttons.forEach(button => {
        const clone = button.cloneNode(true);
        clone.removeAttribute('id');
        measure.append(clone);
    });
    workspace.append(measure);
    const widths = [...measure.children].map(button => Math.min(width, button.getBoundingClientRect().width));
    measure.remove();
    const gap = parseFloat(getComputedStyle(tabs).columnGap);
    const largestWidth = Math.max(...widths);
    const rows = [];
    let index = 0;
    while (index < buttons.length) {
        const start = index;
        let usedWidth = widths[index++];
        while (index < buttons.length && usedWidth + gap + widths[index] <= width) {
            usedWidth += gap + widths[index++];
        }
        rows.push({
            buttons: buttons.slice(start, index), widths: widths.slice(start, index), usedWidth,
            incomplete: index === buttons.length && usedWidth + gap + largestWidth <= width
        });
    }
    const activeRow = rows.findIndex(row => row.buttons.some(button => button.getAttribute('aria-selected') === 'true'));
    if (activeRow >= 0) rows.push(...rows.splice(activeRow, 1));
    const fragment = document.createDocumentFragment();
    rows.forEach((data, rowIndex) => {
        const staggered = rowIndex % 2 === 1 && data.buttons.length > 1;
        const row = document.createElement('div');
        row.className = 'user-tab-row' + (data.incomplete ? ' is-incomplete' : (staggered ? ' is-staggered' : ''));
        row.setAttribute('role', 'presentation');
        row.style.gridTemplateColumns = data.widths.map((minimum, i) => {
            const weight = !staggered ? 1 : data.buttons.length === 2 ? (i === 0 ? 1 : 3)
                : (i === 0 || i === data.buttons.length - 1 ? 1 : 2);
            return `minmax(${minimum}px, ${weight}fr)`;
        }).join(' ');
        const offset = data.incomplete && staggered
            ? Math.min(width / rows[rowIndex - 1].buttons.length / 2, width - data.usedWidth) : 0;
        row.style.setProperty('--user-tab-offset', offset + 'px');
        row.append(...data.buttons);
        fragment.append(row);
    });
    tabs.replaceChildren(fragment);
    if (focused && !workspace.inert) focused.focus({preventScroll: true});
}

layoutUserTabs();
window.addEventListener('resize', layoutUserTabs);
if (typeof ResizeObserver === 'function') {
    const observer = new ResizeObserver(() => {
        if (tabs.clientWidth !== tabLayoutWidth) layoutUserTabs();
    });
    observer.observe(tabs);
}

function activeUsername() {
    return panel.querySelector('.user-card')?.dataset.user || '';
}

function setViewBusy(busy) {
    viewBusy = busy;
    workspace.inert = busy;
    workspace.setAttribute('aria-busy', String(busy));
    document.getElementById('btnCreate').disabled = busy;
}

async function loadUser(username, afterChange = false) {
    if (loadingUser) return;
    loadingUser = true;
    const focusTab = tabs.contains(document.activeElement) || afterChange || refreshBlocked;
    const retry = document.getElementById('users-retry');
    retry.disabled = true;
    retryUsername = username;
    refreshBlocked = afterChange || refreshBlocked;
    setViewBusy(true);
    try {
        const result = await post('get_users', {username});
        if (typeof result.selectedUser !== 'string'
            || !['tabsHtml', 'cardHtml', 'editHtml'].every(key => typeof result[key] === 'string')) {
            throw new Error('Invalid user view response');
        }
        tabs.innerHTML = result.tabsHtml;
        layoutUserTabs();
        panel.innerHTML = result.cardHtml;
        if (result.selectedUser) {
            panel.setAttribute('aria-labelledby', 'user-tab-' + result.selectedUser);
        } else {
            panel.removeAttribute('aria-labelledby');
            panel.textContent = swaI18n.text('admin.user.empty');
        }
        document.getElementById('user-editor').innerHTML = result.editHtml;
        bindEditModal();
        document.getElementById('users-load-error').hidden = true;
        refreshBlocked = false;
        if (focusTab) {
            setViewBusy(false);
            tabs.querySelector('[aria-selected="true"]')?.focus();
        }
    } catch (error) {
        document.getElementById('users-load-error').hidden = false;
        showToast(errorText(error, 'admin.user.load.failed'), false);
    } finally {
        loadingUser = false;
        retry.disabled = false;
        setViewBusy(refreshBlocked);
    }
}

document.getElementById('users-retry').addEventListener('click', () => loadUser(retryUsername));
tabs.addEventListener('click', event => {
    const tab = event.target.closest('.user-tab');
    if (tab && !viewBusy && tab.dataset.user !== activeUsername()) loadUser(tab.dataset.user);
});
tabs.addEventListener('keydown', event => {
    const tab = event.target.closest('.user-tab');
    if (!tab || viewBusy || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const buttons = orderedUserTabs();
    const index = buttons.indexOf(tab);
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1
        : (index + (event.key === 'ArrowRight' ? 1 : -1) + buttons.length) % buttons.length;
    buttons[next].focus();
    if (buttons[next] !== tab) loadUser(buttons[next].dataset.user);
});

function errorText(error, fallback) {
    const keys = {
        invalid_username: 'admin.user.create.invalid_username',
        user_exists: 'admin.user.create.exists',
        invalid_csrf: 'admin.user.create.invalid_request',
        password_mismatch: 'admin.user.password.mismatch',
        password_weak: 'admin.user.password.weak',
        invalid_targets: 'admin.user.targets.invalid',
        invalid_email: 'admin.user.edit.invalid_email',
        invalid_expiry: 'admin.user.edit.invalid_expiry',
        last_admin: 'admin.user.action.last_admin',
        cannot_modify_self: 'admin.user.edit.cannot_modify_self',
        cannot_delete_self: 'admin.user.action.self_delete',
        cannot_disable_self: 'admin.user.action.self_disable',
        passkey_required: 'admin.user.mfa.passkey_required'
    };
    return swaI18n.text(keys[error.code] || fallback);
}

function passwordComplex(password) {
    return [/[A-Z]/, /[a-z]/, /\d/, /[^A-Za-z0-9]/].filter(pattern => pattern.test(password)).length >= 3;
}

function setPasswordEditing(form, editing) {
    form.querySelector('.user-password-mask').hidden = editing;
    form.querySelector('.user-password-fields').hidden = !editing;
    ['password', 'password2'].forEach(name => {
        const input = form.elements.namedItem(name);
        input.disabled = !editing;
        input.required = editing;
        if (!editing) input.value = '';
    });
    if (editing) form.elements.namedItem('password').focus();
}

let editTrigger = null;
function closeEdit(modal) {
    const form = modal.querySelector('form');
    if (form.getAttribute('aria-busy') === 'true') return;
    modal.style.display = 'none';
    modal.setAttribute('aria-hidden', 'true');
    form.reset();
    setPasswordEditing(form, false);
    form.querySelector('.user-edit-hint').textContent = '';
    if (editTrigger) editTrigger.focus();
}

panel.addEventListener('click', event => {
    const button = event.target.closest('button');
    if (!button || button.disabled || viewBusy) return;
    const card = button.closest('.user-card');
    if (button.classList.contains('btn-edit')) {
        editTrigger = button;
        const modal = document.getElementById(button.dataset.edit);
        modal.style.display = 'flex';
        modal.setAttribute('aria-hidden', 'false');
        modal.querySelector('[name="email"]').focus();
    } else if (button.classList.contains('btn-toggle')) {
        const enabled = card.dataset.enabled === '1' ? '0' : '1';
        document.getElementById('toggleUsername').value = card.dataset.user;
        document.getElementById('toggleEnabled').value = enabled;
        document.getElementById('toggleUserText').textContent = swaI18n.text(
            enabled === '1' ? 'admin.user.action.confirm_enable' : 'admin.user.action.confirm_disable',
            {username: card.dataset.user}
        );
        document.getElementById('modalToggle').style.display = 'flex';
    } else if (button.classList.contains('btn-delete')) {
        document.getElementById('deleteUsername').value = card.dataset.user;
        document.getElementById('deleteUserText').textContent = swaI18n.text('admin.user.action.confirm_delete', {username: card.dataset.user});
        document.getElementById('modalDelete').style.display = 'flex';
    }
});

function bindEditModal() {
    const modal = document.querySelector('.user-edit-modal');
    if (!modal) return;
    const form = modal.querySelector('form');
    form.querySelector('.edit-password').addEventListener('click', () => setPasswordEditing(form, true));
    form.querySelector('.cancel-password').addEventListener('click', () => {
        setPasswordEditing(form, false);
        form.querySelector('.edit-password').focus();
    });
    form.querySelector('.user-edit-cancel').addEventListener('click', () => closeEdit(modal));
    modal.addEventListener('click', event => {
        if (event.target === modal) closeEdit(modal);
    });
    modal.addEventListener('keydown', event => {
        if (event.key === 'Escape') {
            event.preventDefault();
            closeEdit(modal);
        }
        if (event.key === 'Tab') {
            const controls = [...form.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])')]
                .filter(control => !control.closest('[hidden]'));
            const first = controls[0];
            const last = controls[controls.length - 1];
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault();
                first.focus();
            }
        }
    });
    form.addEventListener('submit', async event => {
        event.preventDefault();
        if (form.getAttribute('aria-busy') === 'true') return;
        const hint = form.querySelector('.user-edit-hint');
        const field = name => form.elements.namedItem(name);
        const fields = {
            username: form.dataset.user, email: field('email').value.trim(),
            seconds: field('seconds').value, role: field('role').value,
            enabled: field('enabled').checked ? '1' : '0',
            swa_admin: field('swa_admin').checked ? '1' : '0',
            mfa_enabled: field('mfa_enabled').checked ? '1' : '0',
            targets: field('targets').value
        };
        if (!field('password').disabled) {
            if (field('password').value !== field('password2').value) {
                hint.textContent = swaI18n.text('admin.user.password.mismatch');
                return;
            }
            if (!passwordComplex(field('password').value)) {
                hint.textContent = swaI18n.text('admin.user.password.weak');
                return;
            }
            fields.password = field('password').value;
            fields.password2 = field('password2').value;
        }
        const save = form.querySelector('.user-edit-save');
        save.disabled = true;
        setViewBusy(true);
        form.setAttribute('aria-busy', 'true');
        hint.textContent = '';
        try {
            const result = await post('update_user', fields);
            form.removeAttribute('aria-busy');
            closeEdit(modal);
            if (result.reauthenticate) {
                location.href = '/auth/check.php?return=%2Fauthadmin%2Fusers.php';
            } else {
                await loadUser(fields.username, true);
            }
        } catch (error) {
            hint.textContent = errorText(error, 'admin.user.edit.failed');
        } finally {
            form.removeAttribute('aria-busy');
            save.disabled = false;
            setViewBusy(refreshBlocked);
        }
    });
}
bindEditModal();
document.getElementById('toggleCancel').addEventListener('click', () => {
    document.getElementById('modalToggle').style.display = 'none';
});
document.getElementById('toggleConfirm').addEventListener('click', async () => {
    const button = document.getElementById('toggleConfirm');
    button.disabled = true;
    setViewBusy(true);
    try {
        await post('toggle_enabled', {
            username: document.getElementById('toggleUsername').value,
            enabled: document.getElementById('toggleEnabled').value
        });
        await loadUser(document.getElementById('toggleUsername').value, true);
    } catch (error) {
        showToast(errorText(error, 'admin.user.action.failed'), false);
    } finally {
        button.disabled = false;
        document.getElementById('modalToggle').style.display = 'none';
        setViewBusy(refreshBlocked);
    }
});

document.getElementById('deleteCancel').addEventListener('click', () => {
    document.getElementById('modalDelete').style.display = 'none';
});
document.getElementById('deleteConfirm').addEventListener('click', async () => {
    const button = document.getElementById('deleteConfirm');
    button.disabled = true;
    setViewBusy(true);
    try {
        await post('delete_user', {username: document.getElementById('deleteUsername').value});
        await loadUser('', true);
    } catch (error) {
        showToast(errorText(error, 'admin.user.action.failed'), false);
    } finally {
        button.disabled = false;
        document.getElementById('modalDelete').style.display = 'none';
        setViewBusy(refreshBlocked);
    }
});

document.getElementById('btnCreate').addEventListener('click', () => {
    if (viewBusy) return;
    document.getElementById('modalCreate').style.display = 'flex';
    document.getElementById('createUsername').focus();
});
document.getElementById('createCancel').addEventListener('click', () => {
    document.getElementById('modalCreate').style.display = 'none';
});
document.getElementById('userCreateForm').addEventListener('submit', async event => {
    event.preventDefault();
    const hint = document.getElementById('createHint');
    const password = document.getElementById('createPw1').value;
    const password2 = document.getElementById('createPw2').value;
    if (password !== password2) {
        hint.textContent = swaI18n.text('admin.user.password.mismatch');
        return;
    }
    if (!passwordComplex(password)) {
        hint.textContent = swaI18n.text('admin.user.password.weak');
        return;
    }
    const save = document.getElementById('createSave');
    if (save.disabled) return;
    save.disabled = true;
    setViewBusy(true);
    try {
        const username = document.getElementById('createUsername').value.trim();
        await post('create_user', {
            username,
            email: document.getElementById('createEmail').value.trim(), password, password2,
            swa_admin: document.getElementById('createAdmin').checked ? '1' : '0'
        });
        document.getElementById('modalCreate').style.display = 'none';
        document.getElementById('userCreateForm').reset();
        hint.textContent = '';
        await loadUser(username, true);
    } catch (error) {
        hint.textContent = swaI18n.text('admin.user.create.error', {error: errorText(error, 'admin.user.create.failed')});
    } finally {
        save.disabled = false;
        setViewBusy(refreshBlocked);
    }
});
