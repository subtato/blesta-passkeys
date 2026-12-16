<?php /** @var View $this **/ ?>
<div class="card">
    <div class="card-body" id="passkeys">
        <h4><?php $this->_('PasskeysPlugin.nav'); ?></h4>
        <p><?php $this->_('PasskeysPlugin.intro'); ?></p>
        <table class="table">
            <?php foreach ($passkeys as $passkey) { ?>
            <tr>
                <td><?php $this->Html->safe($passkey->name); ?></td>
                <td><?php $this->_('PasskeysPlugin.added'); ?> <?php $this->Html->safe(substr($passkey->date_added, 0, 10)); ?></td>
                <td><?php $this->_('PasskeysPlugin.last_used'); ?> <?php $passkey->date_last_used ? $this->Html->safe(substr($passkey->date_last_used, 0, 10)) : $this->_('PasskeysPlugin.never'); ?></td>
                <td class="text-end"><button type="button" class="btn btn-sm btn-danger" data-passkey-delete="<?php echo (int) $passkey->id; ?>"><?php $this->_('PasskeysPlugin.delete'); ?></button></td>
            </tr>
            <?php } ?>
        </table>
        <?php $this->Form->create($url . 'options/', ['id' => 'passkeys-add']); ?>
            <div class="mb-3">
                <label class="form-label" for="passkey-name"><?php $this->_('PasskeysPlugin.name_field'); ?></label>
                <input class="form-control" type="text" id="passkey-name" name="name" maxlength="64">
            </div>
            <div class="mb-3">
                <label class="form-label" for="passkey-password"><?php $this->_('PasskeysPlugin.password'); ?></label>
                <input class="form-control" type="password" id="passkey-password" name="password" autocomplete="current-password" required>
            </div>
            <?php if ($otp) { ?>
            <div class="mb-3">
                <label class="form-label" for="passkey-otp"><?php $this->_('PasskeysPlugin.otp'); ?></label>
                <input class="form-control" type="text" id="passkey-otp" name="otp" autocomplete="one-time-code" required>
            </div>
            <?php } ?>
            <p class="text-danger" role="alert" data-passkey-error></p>
            <button type="submit" class="btn btn-primary"><?php $this->_('PasskeysPlugin.add'); ?></button>
        <?php $this->Form->end(); ?>
    </div>
</div>
<script>
window.blestaPasskeys = <?php echo json_encode([
    'mode' => 'manage',
    'url' => $url,
    'failed' => Language::_('PasskeysPlugin.!error.register', true)
], JSON_HEX_TAG | JSON_HEX_AMP); ?>;
<?php echo $script; ?>
</script>
