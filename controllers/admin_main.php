<?php

require_once dirname(__DIR__) . DS . 'passkeys_manage_controller.php';

/**
 * Passkey management in the admin portal, and passkeys for its superuser mode (Blesta's step up)
 */
class AdminMain extends PasskeysManageController
{
    protected $portal = 'admin';

    /**
     * Issues a step up challenge for the signed in staff member's own passkeys
     */
    public function upOptions()
    {
        $options = $this->validPost() ? $this->service()->stepUpOptions($this->Session->read('blesta_id')) : null;

        return $this->json($options ? ['options' => $options] : ['error' => Language::_('PasskeysPlugin.!error.step_up', true)]);
    }

    /**
     * Verifies the signed challenge and opens step up access, as Blesta's own verification page does
     */
    public function up()
    {
        $error = !$this->validPost() ? 'step_up' : $this->service()->stepUp(
            $this->Session->read('blesta_id'),
            $this->bytes(['id', 'client_data', 'authenticator_data', 'signature', 'user_handle']),
            $this->ipAddress(),
            Configure::get('Blesta.session_ttl')
        );
        if ($error) {
            return $this->json(['error' => Language::_('PasskeysPlugin.!error.' . ($error === 'attempts' ? 'attempts' : 'step_up'), true)]);
        }

        // Back to the settings page that asked for it, like Blesta's own form
        $forward_to = \Blesta\Core\Util\Validate\Server::validateSafeUrl(
            PasskeyService::forwardTo($this->post['uri'] ?? null, $this->admin_uri)
        );

        return $this->json(['redirect' => $forward_to ?: $this->admin_uri]);
    }
}
