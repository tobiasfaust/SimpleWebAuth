'use strict';

const swaWebAuthn = (() => {
    function decode(value) {
        const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
        const binary = atob(base64 + '='.repeat((4 - base64.length % 4) % 4));
        return Uint8Array.from(binary, char => char.charCodeAt(0));
    }

    function encode(value) {
        const bytes = new Uint8Array(value);
        let binary = '';
        for (const byte of bytes) binary += String.fromCharCode(byte);
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    async function create(options) {
        options.challenge = decode(options.challenge);
        options.user.id = decode(options.user.id);
        options.excludeCredentials = (options.excludeCredentials || []).map(item => ({...item, id: decode(item.id)}));
        const credential = await navigator.credentials.create({publicKey: options});
        if (!credential) throw new Error('No credential returned');
        return {
            rawId: encode(credential.rawId),
            clientDataJSON: encode(credential.response.clientDataJSON),
            attestationObject: encode(credential.response.attestationObject)
        };
    }

    async function get(options) {
        options.challenge = decode(options.challenge);
        options.allowCredentials = (options.allowCredentials || []).map(item => ({...item, id: decode(item.id)}));
        const credential = await navigator.credentials.get({publicKey: options});
        if (!credential) throw new Error('No credential returned');
        return {
            rawId: encode(credential.rawId),
            clientDataJSON: encode(credential.response.clientDataJSON),
            authenticatorData: encode(credential.response.authenticatorData),
            signature: encode(credential.response.signature),
            userHandle: credential.response.userHandle ? encode(credential.response.userHandle) : null
        };
    }

    return {create, get};
})();
