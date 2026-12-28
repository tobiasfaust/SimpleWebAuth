'use strict';

const button = document.getElementById('passkey');
const message = document.getElementById('message');

async function post(action, fields = {}) {
    const form = new FormData();
    Object.entries({action, ...fields}).forEach(([key, value]) => form.append(key, value));
    const response = await fetch('/auth/mfa.php', {method: 'POST', body: form, credentials: 'same-origin'});
    const result = await response.json();
    if (!response.ok || !result.ok) {
        const error = new Error(result.error || 'unavailable');
        error.remaining = result.remaining;
        throw error;
    }
    return result;
}

async function authenticate() {
    button.disabled = true;
    message.textContent = '';
    try {
        const {options} = await post('start');
        const response = await swaWebAuthn.get(options);
        const result = await post('finish', {response: JSON.stringify(response)});
        location.href = result.target;
    } catch (error) {
        if (error.message === 'locked') {
            message.textContent = 'Anmeldung gesperrt. Bitte versuchen Sie es in ' + error.remaining + ' Sekunden erneut.';
        } else if (error.name === 'NotAllowedError') {
            message.textContent = 'Passkey-Anmeldung abgebrochen.';
        } else {
            message.textContent = 'Passkey-Anmeldung fehlgeschlagen. Bitte erneut versuchen.';
        }
    } finally {
        button.disabled = false;
    }
}

button.addEventListener('click', authenticate);
authenticate();
