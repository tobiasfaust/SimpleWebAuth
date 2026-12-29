const {username, csrf} = document.getElementById('passkey-config').dataset;
async function post(action, fields = {}) {
    const form = new FormData();
    Object.entries({action, username, csrf, ...fields}).forEach(([key, value]) => form.append(key, value));
    const response = await fetch(location.pathname, {method: 'POST', body: form, credentials: 'same-origin'});
    const result = await response.json();
    if (!response.ok || !result.ok) throw new Error('operation_failed');
    return result;
}
document.getElementById('register').addEventListener('click', async () => {
    const message = document.getElementById('message');
    try {
        const {options} = await post('start', {name: document.getElementById('new-passkey-name').value});
        const response = await swaWebAuthn.create(options);
        await post('finish', {response: JSON.stringify(response)});
        location.reload();
    } catch (error) {
        if (error.name === 'NotAllowedError') {
            message.textContent = swaI18n.text('admin.passkey.action.registration_incomplete')
                + (error.message ? swaI18n.text('admin.passkey.action.browser_message', {message: error.message}) : '');
        } else {
            message.textContent = swaI18n.text('admin.passkey.action.add_failed');
        }
    }
});
document.querySelectorAll('.rename-passkey').forEach(form => form.addEventListener('submit', async event => {
    event.preventDefault();
    try {
        await post('rename', {id: form.dataset.id, name: form.querySelector('input').value});
        location.reload();
    } catch (error) {
        document.getElementById('message').textContent = swaI18n.text('admin.passkey.action.rename_failed');
    }
}));
document.querySelectorAll('.remove').forEach(button => button.addEventListener('click', async () => {
    if (!confirm(swaI18n.text('admin.passkey.action.confirm_remove'))) return;
    try {
        await post('remove', {id: button.dataset.id});
        location.reload();
    } catch (error) {
        document.getElementById('message').textContent = swaI18n.text('admin.passkey.action.remove_failed');
    }
}));
