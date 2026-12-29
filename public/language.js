(() => {
    'use strict';
    const element = document.getElementById('swa-language-data');
    if (!element) throw new Error('Language data is unavailable');
    const translations = JSON.parse(element.dataset.translations);
    window.swaI18n = Object.freeze({
        locale: element.dataset.locale,
        text(key, values = {}) {
            if (!Object.prototype.hasOwnProperty.call(translations, key)) {
                throw new Error('Missing language key: ' + key);
            }
            return translations[key].replace(/\{([a-z][a-z0-9_]*)\}/gi, (_, name) => {
                if (!Object.prototype.hasOwnProperty.call(values, name)) {
                    throw new Error('Missing language replacement: ' + name);
                }
                return String(values[name]);
            });
        }
    });
    document.querySelectorAll('.language-picker').forEach(picker => {
        picker.addEventListener('keydown', event => {
            if (event.key === 'Escape') {
                picker.open = false;
                picker.querySelector('summary').focus();
            }
        });
        document.addEventListener('click', event => {
            if (!picker.contains(event.target)) picker.open = false;
        });
    });
})();
