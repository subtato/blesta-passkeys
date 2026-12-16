<?php

/**
 * Anonymous endpoints that sign a user in with a passkey
 */
class Main extends PasskeysController
{
    /**
     * Issues a challenge
     */
    public function options()
    {
        $portal = $this->post['portal'] ?? null;
        if (!$this->validPost() || !in_array($portal, ['client', 'admin'], true)) {
            return $this->json(['error' => Language::_('PasskeysPlugin.!error.login', true)]);
        }

        [$options, $pending] = $this->ceremony()->loginOptions($portal);
        $this->Session->write('passkeys_login', $pending);

        return $this->json(['options' => $options]);
    }

    /**
     * Verifies the signed challenge and signs the user in
     */
    public function verify()
    {
        // Every refusal looks the same to the browser
        $refused = ['error' => Language::_('PasskeysPlugin.!error.login', true)];
        if (!$this->validPost()) {
            return $this->json($refused);
        }

        $pending = $this->takePending('passkeys_login');
        $ceremony = $this->ceremony();
        $passkey = $this->PasskeysCredentials->getByCredentialId($this->post64('id'), $ceremony->rpId());
        if (!$passkey || !$this->Users->validateUserLoginAttempts($passkey->user_id, $this->ipAddress())) {
            return $this->json($refused);
        }

        try {
            $sign_count = $ceremony->verifyLogin(
                $pending,
                $passkey,
                $this->post64('client_data'),
                $this->post64('authenticator_data'),
                $this->post64('signature'),
                $this->post64('user_handle')
            );
        } catch (Throwable $e) {
            error_log('passkeys: sign in refused for user ' . $passkey->user_id . ': ' . $e->getMessage());
            $this->logAttempt($passkey->user_id, 'failure');

            return $this->json($refused);
        }

        $this->uses(['Clients', 'ClientGroups', 'Staff', 'StaffGroups']);
        $access = new PasskeyAccess($this->Users, $this->Clients, $this->ClientGroups, $this->Staff, $this->StaffGroups);
        $portal = $pending['portal'];
        $values = $access->sessionFor($passkey->user_id, $portal, $this->company_id);
        if (!$values) {
            return $this->json($refused);
        }

        $forward_to = $this->Session->read('blesta_forward_to');
        $access->signIn($this->Session, $values, $this->ipAddress());
        $this->Session->clear('blesta_forward_to');

        $this->PasskeysCredentials->used($passkey->id, $sign_count);
        $this->logAttempt($passkey->user_id, 'success');

        $events = $this->getFromContainer('util.events');
        $listener = $events->listener();
        $listener->register('Users.login');
        $listener->trigger($events->event('Users.login', ['user_id' => $passkey->user_id]));

        $base = $portal === 'admin' ? $this->admin_uri : $this->client_uri;
        // Only follow a saved URL back into the portal that was signed in to
        if (!is_string($forward_to) || stripos($forward_to, $base) === false) {
            $forward_to = null;
        }
        $forward_to = \Blesta\Core\Util\Validate\Server::validateSafeUrl($forward_to);

        return $this->json(['redirect' => $forward_to ?: $base]);
    }
}
