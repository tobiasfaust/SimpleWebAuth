const {frigateRoleCsrf, mfaCsrf, adminCsrf, usersCsrf, currentAdmin} = document.getElementById('users-config').dataset;

function showToast(msg, ok=true) {
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.className = 'toast ' + (ok ? 'success' : 'error');
    t.style.display = 'block';
    setTimeout(() => { t.style.display = 'none'; }, 3000);
}

function post(action, body) {
    const fd = new FormData();
    fd.append('action', action);
    if (!body || !Object.prototype.hasOwnProperty.call(body, 'csrf')) fd.append('csrf', usersCsrf);
    Object.entries(body || {}).forEach(([k,v]) => fd.append(k, v));
    const target = window.location.pathname; // immer zur aktuellen Seite posten (ohne Query)
    return fetch(target, { method: 'POST', body: fd, credentials: 'same-origin' }).then(r => r.json());
}

document.querySelectorAll('.save-targets').forEach(button => {
    button.addEventListener('click', async () => {
        const row = button.closest('tr[data-user]');
        const input = row.querySelector('.allowed-targets');
        button.disabled = true;
        try {
            const result = await post('set_allowed_targets', {username: row.dataset.user, targets: input.value});
            if (!result.ok) {
                showToast(result.error === 'invalid_targets'
                    ? swaI18n.text('admin.user.targets.invalid')
                    : swaI18n.text('admin.user.targets.save_failed'), false);
                return;
            }
            input.value = result.targets.join('\n');
            showToast(swaI18n.text('admin.user.targets.saved'));
        } catch (error) {
            showToast(swaI18n.text('admin.user.targets.save_failed'), false);
        } finally {
            button.disabled = false;
        }
    });
});

document.querySelectorAll('.mfa-enabled, .swa-admin').forEach(checkbox => {
    checkbox.addEventListener('change', async () => {
        const mfa = checkbox.classList.contains('mfa-enabled');
        const username = checkbox.closest('tr[data-user]').getAttribute('data-user');
        const enabled = checkbox.checked ? '1' : '0';
        checkbox.disabled = true;
        try {
            const result = await post(mfa ? 'set_mfa' : 'set_swa_admin',
                {username, enabled, csrf: mfa ? mfaCsrf : adminCsrf});
            if (!result.ok) throw new Error('operation_failed');
            if (mfa && username === currentAdmin) {
                location.href = '/auth/check.php?return=%2Fauthadmin%2Fusers.php';
                return;
            }
            showToast(swaI18n.text(mfa ? 'admin.user.mfa.saved' : 'admin.user.admin_role.saved'));
        } catch (error) {
            checkbox.checked = !checkbox.checked;
            showToast(swaI18n.text('admin.user.settings.save_failed'), false);
        } finally {
            checkbox.disabled = false;
        }
    });
});

document.querySelectorAll('.frigate-role').forEach(select => {
    let previous = select.value;
    select.addEventListener('change', () => {
        const role = select.value;
        const username = select.closest('tr[data-user]').getAttribute('data-user');
        select.disabled = true;
        post('set_frigate_role', { username, role, csrf: frigateRoleCsrf }).then(resp => {
            if (resp && resp.ok) {
                previous = resp.role;
                showToast(swaI18n.text('admin.user.frigate_role.saved'), true);
            } else {
                select.value = previous;
                showToast(swaI18n.text('admin.user.frigate_role.save_failed'), false);
            }
        }).catch(() => {
            select.value = previous;
            showToast(swaI18n.text('admin.user.frigate_role.save_failed'), false);
        }).finally(() => { select.disabled = false; });
    });
});

// Email inline edit
document.querySelectorAll('tr[data-user]').forEach(row => {
    const username = row.getAttribute('data-user');
    const view = row.querySelector('[data-role="email-view"]');
    const edit = row.querySelector('[data-role="email-edit"]');
    view.addEventListener('click', () => {
        view.style.display = 'none';
        edit.style.display = 'inline-block';
        edit.focus();
    });
    const commit = () => {
        const email = edit.value;
        post('update_email', { username, email }).then(resp => {
            if (resp.ok) {
                view.textContent = email;
            }
            edit.style.display = 'none';
            view.style.display = 'inline';
        });
    };
    edit.addEventListener('blur', commit);
    edit.addEventListener('keydown', (e) => { if (e.key === 'Enter') commit(); });
});

// Ablaufzeit inline edit (wie Email)
document.querySelectorAll('tr[data-user]').forEach(row => {
    const username = row.getAttribute('data-user');
    const v = row.querySelector('[data-role="expiry-view"]');
    const e = row.querySelector('[data-role="expiry-edit"]');
    v.addEventListener('click', () => {
        v.style.display = 'none';
        e.style.display = 'inline-block';
        e.focus();
    });
    const commitExp = () => {
        const seconds = e.value;
        post('set_expiry', { username, seconds }).then(resp => {
            if (resp.ok) { v.textContent = resp.seconds; }
            e.style.display = 'none';
            v.style.display = 'inline';
        });
    };
    e.addEventListener('blur', commitExp);
    e.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') commitExp(); });
});

// Cookie deaktivieren mit Bestätigungsdialog
document.querySelectorAll('.btn-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
        const row = btn.closest('tr[data-user]');
        const username = row.getAttribute('data-user');
        const current = parseInt(row.getAttribute('data-enabled') || '1', 10);
        const next = current ? 0 : 1;
        document.getElementById('toggleUsername').value = username;
        document.getElementById('toggleEnabled').value = String(next);
        document.getElementById('toggleUserText').textContent = swaI18n.text(next ? 'admin.user.action.confirm_enable' : 'admin.user.action.confirm_disable', {username});
        document.getElementById('modalToggle').style.display = 'flex';
    });
});
document.getElementById('toggleCancel').addEventListener('click', () => {
    document.getElementById('modalToggle').style.display = 'none';
});
document.getElementById('toggleConfirm').addEventListener('click', () => {
    const username = document.getElementById('toggleUsername').value;
    const enabled = document.getElementById('toggleEnabled').value;
    post('toggle_enabled', { username, enabled }).then(resp => {
        document.getElementById('modalToggle').style.display = 'none';
        if (resp && resp.ok) {
            const row = document.querySelector('tr[data-user="' + username + '"]');
            if (row) {
                row.setAttribute('data-enabled', String(resp.enabled));
                const btn = row.querySelector('.btn-toggle');
                if (btn) btn.textContent = swaI18n.text(resp.enabled ? 'admin.user.action.disable' : 'admin.user.action.enable');
            }
            showToast(swaI18n.text(resp.enabled ? 'admin.user.action.enabled' : 'admin.user.action.disabled'), true);
        } else {
            showToast(swaI18n.text('admin.user.action.failed'), false);
        }
    });
});

// Info modal
document.querySelectorAll('.btn-info').forEach(btn => {
    btn.addEventListener('click', () => {
        const row = btn.closest('tr[data-user]');
        const username = row.getAttribute('data-user');
        post('get_user_info', { username }).then(data => {
            if (!data || !data.ok) return;
            const fragment = document.getElementById('infoTableTemplate').content.cloneNode(true);
            const date = timestamp => timestamp ? new Date(timestamp * 1000).toLocaleString(swaI18n.locale) : '—';
            const values = {
                user: data.user,
                email: data.email || '',
                created_at: date(data.created_at),
                updated_at: date(data.updated_at),
                last_pw_generated_at: date(data.last_pw_generated_at),
                cookie_exp_seconds: data.cookie_exp_seconds || 0,
                enabled: swaI18n.text(data.enabled ? 'admin.user.status.enabled' : 'admin.user.status.disabled'),
                last_login_audit: date(data.last_login_audit)
            };
            Object.entries(values).forEach(([field, value]) => {
                fragment.querySelector(`[data-field="${field}"]`).textContent = value;
            });
            document.getElementById('infoContent').replaceChildren(fragment);
            document.getElementById('modalInfo').style.display = 'flex';
        });
    });
});
document.getElementById('infoClose').addEventListener('click', () => {
    document.getElementById('modalInfo').style.display = 'none';
});

// Delete user
document.querySelectorAll('.btn-delete').forEach(btn => {
    btn.addEventListener('click', () => {
        const row = btn.closest('tr[data-user]');
        const username = row.getAttribute('data-user');
        document.getElementById('deleteUsername').value = username;
        document.getElementById('deleteUserText').textContent = swaI18n.text('admin.user.action.confirm_delete', {username});
        document.getElementById('modalDelete').style.display = 'flex';
    });
});
document.getElementById('deleteCancel').addEventListener('click', () => {
    document.getElementById('modalDelete').style.display = 'none';
});
document.getElementById('deleteConfirm').addEventListener('click', () => {
    const username = document.getElementById('deleteUsername').value;
    post('delete_user', { username }).then(resp => {
        document.getElementById('modalDelete').style.display = 'none';
        if (resp.ok) location.reload();
    });
});

// Create user
document.getElementById('btnCreate').addEventListener('click', () => {
    document.getElementById('modalCreate').style.display = 'flex';
});
document.getElementById('createCancel').addEventListener('click', () => {
    document.getElementById('modalCreate').style.display = 'none';
});
document.getElementById('userCreateForm').addEventListener('submit', event => {
    event.preventDefault();
    const username = document.getElementById('createUsername').value.trim();
    const email = document.getElementById('createEmail').value.trim();
    const password = document.getElementById('createPw1').value;
    const password2 = document.getElementById('createPw2').value;
    if (password !== password2) {
        document.getElementById('createHint').textContent = swaI18n.text('admin.user.password.mismatch');
        return;
    }
    if (!pwComplex(password)) {
        document.getElementById('createHint').textContent = swaI18n.text('admin.user.password.weak');
        return;
    }
    const swa_admin = document.getElementById('createAdmin').checked ? '1' : '0';
    post('create_user', { username, email, password, password2, swa_admin }).then(resp => {
        if (resp.ok) {
            document.getElementById('modalCreate').style.display = 'none';
            location.reload();
        } else {
            const errors = {
                invalid_username: 'admin.user.create.invalid_username',
                password_mismatch: 'admin.user.password.mismatch',
                password_weak: 'admin.user.password.weak',
                user_exists: 'admin.user.create.exists',
                invalid_csrf: 'admin.user.create.invalid_request'
            };
            document.getElementById('createHint').textContent = swaI18n.text('admin.user.create.error', {
                error: swaI18n.text(errors[resp.error] || 'admin.user.create.failed')
            });
        }
    });
});

function pwComplex(pw) {
    let groups = 0;
    if (/[A-Z]/.test(pw)) groups++;
    if (/[a-z]/.test(pw)) groups++;
    if (/\d/.test(pw)) groups++;
    if (/[^A-Za-z0-9]/.test(pw)) groups++;
    return groups >= 3;
}

// Passwort inline ändern
document.querySelectorAll('tr[data-user]').forEach(row => {
    const username = row.getAttribute('data-user');
    const view = row.querySelector('[data-role="pw-view"]');
    const edit = row.querySelector('[data-role="pw-edit"]');
    const saveBtn = edit ? edit.querySelector('.pw-save') : null;
    const cancelBtn = edit ? edit.querySelector('.pw-cancel') : null;
    const pw1 = edit ? edit.querySelector('.pw1') : null;
    const pw2 = edit ? edit.querySelector('.pw2') : null;
    if (view && edit && saveBtn && cancelBtn && pw1 && pw2) {
        view.addEventListener('click', () => {
            view.style.display = 'none';
            edit.style.display = 'block';
            pw1.focus();
        });
        cancelBtn.addEventListener('click', () => {
            edit.style.display = 'none';
            view.style.display = 'inline';
            pw1.value = '';
            pw2.value = '';
        });
        saveBtn.addEventListener('click', () => {
            const p1 = pw1.value;
            const p2 = pw2.value;
            if (p1 !== p2) { showToast(swaI18n.text('admin.user.password.mismatch'), false); return; }
            if (!pwComplex(p1)) { showToast(swaI18n.text('admin.user.password.weak'), false); return; }
            post('change_password', { username, password: p1, password2: p2 }).then(resp => {
                if (resp && resp.ok) {
                    showToast(swaI18n.text('admin.user.password.changed'), true);
                    edit.style.display = 'none';
                    view.style.display = 'inline';
                    pw1.value = '';
                    pw2.value = '';
                } else {
                    showToast(swaI18n.text('admin.user.password.change_failed'), false);
                }
            });
        });
    }
});
