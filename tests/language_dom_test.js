'use strict';

const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const {JSDOM} = require('jsdom');
const root = path.resolve(__dirname, '..');
const tick = () => new Promise(resolve => setTimeout(resolve, 10));

function render(template, context, language) {
    const html = execFileSync('php', ['-r',
        '$_COOKIE["SWA_LANGUAGE"]=$argv[4]; $_SERVER["REQUEST_URI"]="/authadmin/users.php?tab=profile";'
        + 'require $argv[1]."/common/templates.php";'
        + 'echo template_html($argv[2],json_decode($argv[3],true,512,JSON_THROW_ON_ERROR));',
        root, template, JSON.stringify(context), language], {encoding: 'utf8'});
    const dom = new JSDOM(html, {url: 'https://example.test/authadmin/users.php?tab=profile', runScripts: 'outside-only'});
    dom.window.eval(readFileSync(path.join(root, 'public/language.js'), 'utf8'));
    return dom;
}

async function run() {
    const users = render('admin/users.html.twig', {
        loggedUser: 'testadmin', users: [], roleCsrf: 'role-token', mfaCsrf: 'mfa-token',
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
        window.fetch = async (url, options) => {
            calls.push({url, fields: Object.fromEntries(options.body.entries())});
            return {json: async () => ({ok: false, error: 'user_exists'})};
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
        console.log('PASS Language dropdown, keyboard/outside close, interpolation and translated user feedback');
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
