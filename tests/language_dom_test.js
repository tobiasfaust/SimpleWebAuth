'use strict';

const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const {JSDOM} = require('jsdom');
const root = path.resolve(__dirname, '..');
const tick = () => new Promise(resolve => setTimeout(resolve, 10));

function renderMarkup(template, context, language) {
    return execFileSync('php', ['-r',
        '$_COOKIE["SWA_LANGUAGE"]=$argv[4]; $_SERVER["REQUEST_URI"]="/authadmin/users.php?tab=profile";'
        + 'require $argv[1]."/common/templates.php";'
        + 'echo template_html($argv[2],json_decode($argv[3],true,512,JSON_THROW_ON_ERROR));',
        root, template, JSON.stringify(context), language], {encoding: 'utf8'});
}

function render(template, context, language) {
    const dom = new JSDOM(renderMarkup(template, context, language), {
        url: 'https://example.test/authadmin/users.php?tab=profile', runScripts: 'outside-only'
    });
    dom.window.eval(readFileSync(path.join(root, 'public/language.js'), 'utf8'));
    return dom;
}

async function run() {
    const alice = {
        id: 'alice', urlId: 'alice', email: 'alice@example.test', enabled: 1, expiry: 3600,
        roleViewer: true, roleAdmin: false, admin: false, self: false, lastAdmin: false,
        created: '2026-01-01 12:00', updated: '2026-01-02 12:00', passwordChanged: '—', lastLogin: '—',
        passkeyCount: 2, mfa: false, mfaError: false, mfaDisabled: false, targetsValid: true, targets: 'example.test/'
    };
    const admin = {...alice, id: 'testadmin', urlId: 'testadmin', admin: true, self: true, lastAdmin: true};
    for (const [language, expected] of [
        ['deu', {admin: /unabhängig von der Frigate-Rolle/, mfa: /zusätzlich zum Passwort/, missing: /MFA kann nicht aktiviert werden/, invalid: 'MFA-Daten fehlerhaft.'}],
        ['eng', {admin: /independent of the Frigate role/, mfa: /in addition to the password/, missing: /MFA cannot be enabled/, invalid: 'Invalid MFA data.'}]
    ]) {
        for (const [state, user] of [
            ['ready', alice],
            ['missing', {...alice, passkeyCount: 0, mfaDisabled: true}],
            ['invalid', {...alice, passkeyCount: 0, mfaDisabled: true, mfaError: true}]
        ]) {
            const dom = new JSDOM(renderMarkup('components/admin_user_edit.html.twig', {user}, language));
            try {
                const document = dom.window.document;
                const adminCheckbox = document.querySelector('[name="swa_admin"]');
                assert.match(document.getElementById(adminCheckbox.getAttribute('aria-describedby')).textContent, expected.admin);
                const mfaCheckbox = document.querySelector('[name="mfa_enabled"]');
                const descriptions = mfaCheckbox.getAttribute('aria-describedby').split(' ')
                    .map(id => document.getElementById(id));
                assert.match(descriptions[0].textContent, expected.mfa);
                for (const checkbox of [adminCheckbox, mfaCheckbox]) {
                    const row = checkbox.closest('.user-edit-option');
                    const trigger = row.querySelector('.help-tooltip-trigger');
                    const tooltip = row.querySelector('[role="tooltip"]');
                    assert.equal(trigger.type, 'button');
                    assert.equal(trigger.closest('label'), null, 'Help must not toggle the checkbox');
                    assert.equal(trigger.getAttribute('aria-describedby'), tooltip.id);
                    assert.equal(checkbox.getAttribute('aria-describedby').split(' ')[0], tooltip.id);
                }
                assert.equal(mfaCheckbox.disabled, state !== 'ready');
                const warning = document.getElementById('edit-mfa-unavailable-alice');
                if (state === 'ready') {
                    assert.equal(warning, null);
                    assert.equal(descriptions.length, 1);
                } else {
                    assert.equal(descriptions[1], warning);
                    assert.equal(warning.hidden, false);
                    assert.equal(warning.classList.contains('error'), true);
                    if (state === 'missing') assert.match(warning.textContent, expected.missing);
                    else assert.equal(warning.textContent, expected.invalid);
                }
            } finally {
                dom.window.close();
            }
        }
    }
    console.log('PASS Translated checkbox tooltips and persistent MFA warnings distinguish missing passkeys from invalid data');
    function userView(accounts, username) {
        const selectedUser = accounts.find(user => user.id === username) || accounts[0];
        return {
            ok: true, selectedUser: selectedUser.id,
            tabsHtml: renderMarkup('components/admin_user_tabs.html.twig', {users: accounts, selectedUser}, 'eng'),
            cardHtml: renderMarkup('components/admin_user_card.html.twig', {user: selectedUser}, 'eng'),
            editHtml: renderMarkup('components/admin_user_edit.html.twig', {user: selectedUser}, 'eng')
        };
    }
    const users = render('admin/users.html.twig', {
        loggedUser: 'testadmin', users: [alice, admin], roleCsrf: 'role-token', mfaCsrf: 'mfa-token',
        adminCsrf: 'admin-token', usersCsrf: 'users-token'
    }, 'eng');
    try {
        const {window} = users;
        const document = window.document;
        const picker = document.querySelector('.language-picker');
        const summary = picker.querySelector('summary');
        assert.equal(summary.textContent.trim(), 'ENG');
        assert.match(summary.querySelector('img').src, /\/gb\.svg$/);
        assert.deepEqual([...picker.querySelectorAll('button')].map(button => button.textContent.trim()), ['DEU', 'ENG']);
        assert(picker.compareDocumentPosition(document.querySelector('.logout-link')) & window.Node.DOCUMENT_POSITION_FOLLOWING);
        assert.equal(picker.querySelector('input[name="return"]').value, '/authadmin/users.php?tab=profile');
        summary.click();
        await tick();
        assert.equal(picker.open, true);
        picker.dispatchEvent(new window.KeyboardEvent('keydown', {key: 'Escape', bubbles: true}));
        assert.equal(picker.open, false);
        assert.equal(document.activeElement, summary);
        summary.click();
        await tick();
        document.querySelector('h1').click();
        assert.equal(picker.open, false);
        assert.equal(window.swaI18n.text('admin.user.action.confirm_delete', {username: '{literal}'}),
            'Really delete user {literal}?');
        assert.throws(() => window.swaI18n.text('missing.key'), /Missing language key/);
        assert.throws(() => window.swaI18n.text('admin.user.action.confirm_delete'), /Missing language replacement/);
        const calls = [];
        let reply = fields => fields.action === 'get_users' ? userView([alice, admin], fields.username)
            : {ok: false, error: fields.action === 'update_user' ? 'invalid_targets' : 'user_exists'};
        window.fetch = async (url, options) => {
            const fields = Object.fromEntries(options.body.entries());
            calls.push({url, fields});
            const result = await reply(fields);
            return {ok: result.ok, json: async () => result};
        };
        window.eval(readFileSync(path.join(root, 'admin/users.js'), 'utf8'));
        document.getElementById('btnCreate').click();
        document.getElementById('createUsername').value = 'alice';
        document.getElementById('createPw1').value = 'GoodPass1!';
        document.getElementById('createPw2').value = 'different';
        document.getElementById('userCreateForm').dispatchEvent(new window.Event('submit', {cancelable: true}));
        assert.match(document.getElementById('createHint').textContent, /Passwords do not match/);
        assert.equal(calls.length, 0);
        document.getElementById('createPw2').value = 'GoodPass1!';
        document.getElementById('userCreateForm').dispatchEvent(new window.Event('submit', {cancelable: true}));
        await tick();
        assert.equal(calls[0].fields.csrf, 'users-token');
        assert.equal(document.getElementById('createHint').textContent, 'Error: The user already exists.');
        document.getElementById('createCancel').click();
        console.log('PASS Language dropdown, keyboard/outside close, interpolation and translated user feedback');

        const card = document.querySelector('.user-card[data-user="alice"]');
        assert.equal(card.querySelector('input, select, textarea'), null);
        assert.match(card.querySelector('a[href*="passkeys.php"]').href, /username=alice$/);
        const edit = document.getElementById('edit-alice');
        const form = edit.querySelector('form');
        const trigger = card.querySelector('.btn-edit');
        const email = form.elements.namedItem('email');
        const password = form.elements.namedItem('password');
        const password2 = form.elements.namedItem('password2');
        trigger.click();
        assert.equal(edit.style.display, 'flex');
        assert.equal(document.activeElement, email);
        assert.equal(edit.querySelector('a[href*="passkeys.php"]'), null);
        assert.equal(edit.querySelector('#edit-username-alice'), null);
        assert.equal(edit.querySelector('input'), email);
        assert.match(edit.querySelector('h3').textContent, /alice/);
        assert.equal(edit.querySelector('#edit-password-alice').value, '******');
        assert.equal(password.disabled, true);
        email.value = 'new@example.test';
        form.dispatchEvent(new window.Event('submit', {cancelable: true}));
        await tick();
        assert.equal(calls.length, 2);
        assert.equal(calls[1].fields.action, 'update_user');
        assert.equal(calls[1].fields.username, 'alice');
        assert.equal(calls[1].fields.csrf, 'users-token');
        assert.equal(calls[1].fields.email, 'new@example.test');
        assert.equal('password' in calls[1].fields, false);
        assert.match(form.querySelector('.user-edit-hint').textContent, /Invalid destination/);
        assert.equal(email.value, 'new@example.test');
        assert.equal(form.querySelector('.user-edit-save').disabled, false);
        form.querySelector('.edit-password').click();
        assert.equal(password.disabled, false);
        assert.equal(password.required, true);
        assert.equal(document.activeElement, password);
        password.value = 'GoodPass1!';
        password2.value = 'different';
        form.dispatchEvent(new window.Event('submit', {cancelable: true}));
        assert.equal(calls.length, 2);
        assert.match(form.querySelector('.user-edit-hint').textContent, /Passwords do not match/);
        password2.value = password.value;
        form.dispatchEvent(new window.Event('submit', {cancelable: true}));
        await tick();
        assert.equal(calls[2].fields.password, 'GoodPass1!');
        form.querySelector('.cancel-password').click();
        assert.equal(password.disabled, true);
        assert.equal(password.value, '');
        assert.equal(password2.value, '');
        assert.equal(document.activeElement, form.querySelector('.edit-password'));
        form.querySelector('.user-edit-cancel').focus();
        edit.dispatchEvent(new window.KeyboardEvent('keydown', {key: 'Tab', bubbles: true, cancelable: true}));
        assert.equal(document.activeElement, email);
        edit.dispatchEvent(new window.KeyboardEvent('keydown', {key: 'Tab', shiftKey: true, bubbles: true, cancelable: true}));
        assert.equal(document.activeElement, form.querySelector('.user-edit-cancel'));
        form.querySelector('.user-edit-cancel').click();
        assert.equal(edit.style.display, 'none');
        assert.equal(email.value, 'alice@example.test');
        assert.equal(document.activeElement, trigger);
        trigger.click();
        edit.dispatchEvent(new window.KeyboardEvent('keydown', {key: 'Escape', bubbles: true}));
        assert.equal(edit.getAttribute('aria-hidden'), 'true');
        trigger.click();
        edit.click();
        assert.equal(edit.style.display, 'none');
        assert.equal(document.querySelectorAll('.user-card').length, 1);
        assert.equal(document.querySelectorAll('.user-edit-modal').length, 1);
        document.getElementById('user-tab-testadmin').click();
        await tick();
        assert.equal(calls.at(-1).fields.action, 'get_users');
        assert.equal(calls.at(-1).fields.username, 'testadmin');
        assert.equal(document.getElementById('user-tab-testadmin').getAttribute('aria-selected'), 'true');
        assert.equal(document.getElementById('user-tab-alice').getAttribute('aria-selected'), 'false');
        assert.equal(document.querySelectorAll('.user-card').length, 1);
        const adminCard = document.querySelector('.user-card[data-user="testadmin"]');
        assert.equal(adminCard.querySelector('.btn-delete').disabled, true);
        assert.equal(adminCard.querySelector('.btn-toggle').disabled, true);
        adminCard.querySelector('.btn-edit').click();
        const adminForm = document.querySelector('#edit-testadmin form');
        assert.equal(adminForm.elements.namedItem('swa_admin').disabled, true);
        assert.equal(adminForm.elements.namedItem('enabled').disabled, true);
        adminForm.dispatchEvent(new window.Event('submit', {cancelable: true}));
        await tick();
        assert.equal(calls.at(-1).fields.swa_admin, '1');
        assert.equal(calls.at(-1).fields.enabled, '1');
        adminForm.querySelector('.user-edit-cancel').click();
        console.log('PASS Readonly user cards, edit overlay, password opt-in, focus, cancellation and administrator protection');

        const currentUrl = window.location.href;
        const activeTab = () => document.querySelector('.user-tab[aria-selected="true"]');
        const currentCard = () => document.querySelector('.user-card');
        reply = () => { throw new Error('Network unavailable'); };
        document.getElementById('user-tab-alice').click();
        await tick();
        assert.equal(currentCard().dataset.user, 'testadmin');
        assert.equal(activeTab().dataset.user, 'testadmin');
        assert.equal(document.getElementById('users-load-error').hidden, false);
        assert.equal(document.querySelector('.user-workspace').inert, false);
        reply = fields => userView([alice, admin], fields.username);
        document.getElementById('users-retry').click();
        await tick();
        assert.equal(currentCard().dataset.user, 'alice');
        assert.equal(document.getElementById('users-load-error').hidden, true);

        let finishLoad;
        reply = () => new Promise(resolve => { finishLoad = resolve; });
        const beforeLoad = calls.length;
        document.getElementById('user-tab-testadmin').click();
        document.getElementById('user-tab-testadmin').click();
        assert.equal(calls.length, beforeLoad + 1);
        assert.equal(document.querySelector('.user-workspace').inert, true);
        finishLoad(userView([alice, admin], 'testadmin'));
        await tick();
        assert.equal(currentCard().dataset.user, 'testadmin');
        assert.equal(document.querySelector('.user-workspace').inert, false);

        let accounts = [{...alice}, {...admin}];
        let failRefresh = false;
        reply = fields => {
            if (fields.action === 'get_users') {
                if (failRefresh) throw new Error('Refresh failed');
                return userView(accounts, fields.username);
            }
            if (fields.action === 'update_user') {
                const account = accounts.find(user => user.id === fields.username);
                account.email = fields.email;
                return {ok: true};
            }
            if (fields.action === 'create_user') {
                accounts.push({...alice, id: fields.username, urlId: fields.username, email: fields.email});
                return {ok: true};
            }
            if (fields.action === 'toggle_enabled') {
                accounts.find(user => user.id === fields.username).enabled = Number(fields.enabled);
                return {ok: true};
            }
            if (fields.action === 'delete_user') {
                accounts = accounts.filter(user => user.id !== fields.username);
                return {ok: true};
            }
            throw new Error('Unexpected request: ' + fields.action);
        };
        activeTab().dispatchEvent(new window.KeyboardEvent('keydown', {
            key: 'Home', bubbles: true, cancelable: true
        }));
        await tick();
        assert.equal(currentCard().dataset.user, 'alice');
        assert.equal(document.activeElement, activeTab());
        currentCard().querySelector('.btn-edit').click();
        let currentForm = document.querySelector('.user-edit-form');
        currentForm.elements.namedItem('email').value = 'saved@example.test';
        currentForm.dispatchEvent(new window.Event('submit', {cancelable: true}));
        await tick();
        assert.match(currentCard().textContent, /saved@example.test/);
        assert.equal(document.querySelectorAll('.user-card').length, 1);
        currentCard().querySelector('.btn-edit').click();
        currentForm = document.querySelector('.user-edit-form');
        assert.equal(currentForm.elements.namedItem('email').value, 'saved@example.test');
        currentForm.elements.namedItem('email').value = 'saved-before-refresh-failed@example.test';
        failRefresh = true;
        currentForm.dispatchEvent(new window.Event('submit', {cancelable: true}));
        await tick();
        assert.equal(document.getElementById('users-load-error').hidden, false);
        assert.equal(document.querySelector('.user-workspace').inert, true);
        const blockedCalls = calls.length;
        currentCard().querySelector('.btn-delete').click();
        document.getElementById('user-tab-testadmin').click();
        assert.equal(calls.length, blockedCalls);
        assert.equal(document.getElementById('modalDelete').style.display, 'none');
        failRefresh = false;
        document.getElementById('users-retry').click();
        await tick();
        assert.match(currentCard().textContent, /saved-before-refresh-failed@example.test/);
        assert.equal(document.querySelector('.user-workspace').inert, false);

        document.getElementById('btnCreate').click();
        document.getElementById('createUsername').value = 'new-user';
        document.getElementById('createPw1').value = 'GoodPass1!';
        document.getElementById('createPw2').value = 'GoodPass1!';
        document.getElementById('userCreateForm').dispatchEvent(new window.Event('submit', {cancelable: true}));
        await tick();
        assert.equal(currentCard().dataset.user, 'new-user');
        assert.equal(activeTab().dataset.user, 'new-user');
        assert.equal(document.querySelectorAll('.user-tab').length, 3);
        assert.equal(document.getElementById('createPw1').value, '');
        currentCard().querySelector('.btn-toggle').click();
        document.getElementById('toggleConfirm').click();
        await tick();
        assert.equal(currentCard().dataset.enabled, '0');
        assert.equal(calls.at(-2).fields.username, 'new-user');
        currentCard().querySelector('.btn-delete').click();
        document.getElementById('deleteConfirm').click();
        await tick();
        assert.equal(currentCard().dataset.user, 'alice');
        assert.equal(document.getElementById('user-tab-new-user'), null);
        assert.equal(document.querySelectorAll('.user-card').length, 1);
        assert.equal(window.location.href, currentUrl);
        assert.equal(document.querySelector('h1').textContent, 'User management');
        console.log('PASS Async user tabs, keyboard navigation, serialized loads, retry and all mutations without navigation');

        const tabList = document.getElementById('user-tabs');
        let layoutWidth = 1400;
        Object.defineProperty(tabList, 'clientWidth', {get: () => layoutWidth});
        tabList.style.columnGap = '4px';
        const originalBounds = window.HTMLElement.prototype.getBoundingClientRect;
        window.HTMLElement.prototype.getBoundingClientRect = function () {
            const bounds = originalBounds.call(this);
            if (this === tabList) return {...bounds, width: layoutWidth};
            return this.parentElement?.classList.contains('user-tabs-measure')
                ? {...bounds, width: 40 + this.textContent.trim().length * 8} : bounds;
        };
        accounts.push(...Array.from({length: 15}, (_,i) => ({
            ...alice, id: 'layout-user-' + String(i).padStart(2, '0'),
            urlId: 'layout-user-' + String(i).padStart(2, '0')
        })));
        document.getElementById('user-tab-testadmin').click();
        await tick();
        let rows = [...tabList.querySelectorAll('.user-tab-row')];
        assert.deepEqual(rows.map(row => row.children.length), [8, 9]);
        assert.equal(rows[0].classList.contains('is-incomplete'), true);
        assert.equal(rows.at(-1).contains(activeTab()), true);
        assert.equal(rows[0].style.getPropertyValue('--user-tab-offset'), '0px');
        assert.equal(rows[1].classList.contains('is-staggered'), true);
        assert.equal(rows[1].style.getPropertyValue('--user-tab-offset'), '0px');
        const focusedTab = activeTab();
        focusedTab.focus();
        layoutWidth = 800;
        window.dispatchEvent(new window.Event('resize'));
        rows = [...tabList.querySelectorAll('.user-tab-row')];
        assert.deepEqual(rows.map(row => row.children.length), [5, 5, 2, 5]);
        assert.equal(rows.at(-1).contains(activeTab()), true);
        assert.equal(document.activeElement, focusedTab);
        const canonicalTabs = () => [...tabList.querySelectorAll('.user-tab')]
            .sort((a, b) => Number(a.dataset.order) - Number(b.dataset.order));
        assert.deepEqual(canonicalTabs().map(tab => tab.dataset.user),
            accounts.map(account => account.id));
        const sortedRows = rows.slice().sort((a, b) => Number(a.firstElementChild.dataset.order) - Number(b.firstElementChild.dataset.order));
        sortedRows.slice(0, -1).forEach((row, i) => {
            const used = [...row.children].reduce((sum, button) => sum + 40 + button.textContent.trim().length * 8, 0)
                + (row.children.length - 1) * 4;
            const nextWidth = 40 + sortedRows[i + 1].firstElementChild.textContent.trim().length * 8;
            assert(used + 4 + nextWidth > layoutWidth, 'A further user would fit in a completed row');
        });
        layoutWidth = 160;
        window.dispatchEvent(new window.Event('resize'));
        rows = [...tabList.querySelectorAll('.user-tab-row')];
        assert.equal(rows.length, 17);
        assert(rows.every(row => row.children.length === 1 && row.style.getPropertyValue('--user-tab-offset') === '0px'));
        assert.equal(rows.at(-1).contains(activeTab()), true);
        assert.equal(document.querySelector('.user-tabs-measure'), null);
        assert.equal(window.location.href, currentUrl);
        layoutWidth = 800;
        const longId = 'layout-user-' + 'x'.repeat(80);
        accounts.push({...alice, id: longId, urlId: longId});
        document.getElementById('user-tab-alice').click();
        await tick();
        rows = [...tabList.querySelectorAll('.user-tab-row')];
        const longTab = document.getElementById('user-tab-' + longId);
        assert.equal(longTab.parentElement.children.length, 1);
        assert(rows.filter(row => row !== longTab.parentElement).some(row => row.children.length >= 5),
            'One long username reduced the capacity of unrelated rows');
        activeTab().dispatchEvent(new window.KeyboardEvent('keydown', {
            key: 'End', bubbles: true, cancelable: true
        }));
        await tick();
        assert.equal(currentCard().dataset.user, longId);
        assert.equal(tabList.lastElementChild.contains(activeTab()), true);
        activeTab().dispatchEvent(new window.KeyboardEvent('keydown', {
            key: 'Home', bubbles: true, cancelable: true
        }));
        await tick();
        assert.equal(currentCard().dataset.user, 'alice');
        assert.equal(tabList.lastElementChild.contains(activeTab()), true);
        console.log('PASS Dense rows, active-row promotion, long usernames and responsive reflow preserve canonical keyboard order and focus');
    } finally {
        users.window.close();
    }

    for (const [language, expected] of [['deu', 'Passkey-Anmeldung abgebrochen.'], ['eng', 'Passkey login cancelled.']]) {
        const mfa = render('public/passkey_login.html.twig', {}, language);
        try {
            mfa.window.fetch = async () => ({ok: true, json: async () => ({ok: true, options: {}})});
            mfa.window.swaWebAuthn = {get: async () => {
                const error = new Error('Cancelled');
                error.name = 'NotAllowedError';
                throw error;
            }};
            mfa.window.eval(readFileSync(path.join(root, 'public/mfa.js'), 'utf8'));
            await tick();
            assert.equal(mfa.window.document.getElementById('message').textContent, expected);
            assert.equal(mfa.window.document.getElementById('passkey').disabled, false);
        } finally {
            mfa.window.close();
        }
    }
    console.log('PASS German and English passkey browser feedback');
}

run().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
