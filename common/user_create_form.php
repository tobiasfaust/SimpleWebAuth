<?php
function render_user_create_form(bool $initial = false, string $csrf = '', string $target = '', string $error = '', array $input = []): void {
    $escape = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
    $username = is_string($input['username'] ?? null) ? $input['username'] : '';
    $email = is_string($input['email'] ?? null) ? $input['email'] : '';
    ?>
<div id="modalCreate" class="modal"<?= $initial ? '' : ' style="display:none;"' ?>>
    <form id="userCreateForm" class="modal-content" method="post" action="">
        <h3><?= $initial ? 'Ersten Administrator anlegen' : 'Benutzer anlegen' ?></h3>
        <?php if ($initial): ?>
        <input type="hidden" name="action" value="initial_create">
        <input type="hidden" name="csrf" value="<?= $escape($csrf) ?>">
        <input type="hidden" name="return" value="<?= $escape($target) ?>">
        <?php endif; ?>
        <label for="createUsername">Benutzername</label>
        <input type="text" id="createUsername" name="username" value="<?= $escape($username) ?>" placeholder="username" required>
        <label for="createEmail">Email</label>
        <input type="email" id="createEmail" name="email" value="<?= $escape($email) ?>" placeholder="name@example.com">
        <label for="createPw1">Passwort</label>
        <div class="input-group">
            <input type="password" id="createPw1" name="password" placeholder="Passwort" autocomplete="new-password" required>
        </div>
        <div class="input-group">
            <input type="password" id="createPw2" name="password2" placeholder="Passwort wiederholen" autocomplete="new-password" required>
        </div>
        <div class="hint">Mindestens 3 Gruppen: Großbuchstaben, Kleinbuchstaben, Zahlen, Sonderzeichen.</div>
        <label class="create-admin"><input type="checkbox" id="createAdmin" name="swa_admin" value="1"<?= $initial ? ' checked disabled' : '' ?>> SWA-Administrator</label>
        <div class="modal-actions">
            <button id="createSave" type="submit">Speichern</button>
            <?php if (!$initial): ?><button id="createCancel" type="button" class="secondary">Abbrechen</button><?php endif; ?>
        </div>
        <div id="createHint" class="hint" role="status"><?= $escape($error) ?></div>
    </form>
</div>
<?php
}
