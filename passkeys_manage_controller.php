<?php

require_once dirname(__FILE__) . DS . 'passkeys_controller.php';

/**
 * A signed in user's own passkeys, shared by both portals
 */
class PasskeysManageController extends PasskeysController
{
    protected $portal;

    public function preAction()
    {
        parent::preAction();
        $this->structure->setView(null, $this->orig_structure_view);
        $this->requireLogin();

        // requireLogin() does not say which portal, or whose passkeys these would be
        $session_key = $this->portal === 'admin' ? 'blesta_staff_id' : 'blesta_client_id';
        $impersonating = $this->portal === 'client' && $this->Session->read('blesta_staff_id') > 0;
        if (!($this->Session->read('blesta_id') > 0) || !($this->Session->read($session_key) > 0) || $impersonating) {
            $this->redirect($this->portal === 'admin' ? $this->admin_uri : $this->client_uri);
        }
    }

    public function index()
    {
        $this->structure->set('page_title', Language::_('PasskeysPlugin.nav', true));
        $base = ($this->portal === 'admin' ? $this->admin_uri : $this->client_uri)
            . 'plugin/passkeys/' . $this->portal . '_main/';
        $user = $this->Users->get($this->Session->read('blesta_id'));

        $this->set('url', $base);
        $this->set('passkeys', $this->PasskeysCredentials->getAll($user->id, $this->ceremony()->rpId()));
        $this->set('otp', $user->two_factor_mode !== 'none');
        $this->set('script', file_get_contents(dirname(__FILE__) . DS . 'views' . DS . 'default' . DS . 'passkeys.js'));
    }

    /**
     * Issues a registration challenge. A new passkey is a permanent way in, so a
     * signed in session is not enough: the password (and one-time password) is asked again.
     */
    public function options()
    {
        if (!$this->validPost()) {
            return $this->json(['error' => Language::_('PasskeysPlugin.!error.register', true)]);
        }

        $user = $this->Users->get($this->Session->read('blesta_id'));
        if (!$this->Users->validateUserLoginAttempts($user->id, $this->ipAddress())) {
            return $this->json(['error' => Language::_('PasskeysPlugin.!error.attempts', true)]);
        }

        $password = $this->post['password'] ?? '';
        $valid = is_string($password) && $password !== ''
            && $this->Users->auth($user->username, ['username' => $user->username, 'password' => $password]);
        if ($valid && $user->two_factor_mode !== 'none') {
            $valid = $this->Users->validateOtp((string) ($this->post['otp'] ?? ''), $user);
        }
        if (!$valid) {
            $this->logAttempt($user->id, 'failure');

            return $this->json(['error' => Language::_('PasskeysPlugin.!error.credentials', true)]);
        }

        $ceremony = $this->ceremony();
        $exclude = [];
        foreach ($this->PasskeysCredentials->getAll($user->id, $ceremony->rpId()) as $passkey) {
            $exclude[] = base64_decode($passkey->credential_id);
        }
        [$options, $pending] = $ceremony->registrationOptions($user->id, $user->username, $exclude);
        $this->Session->write('passkeys_register', $pending);

        return $this->json(['options' => $options]);
    }

    public function register()
    {
        $failed = ['error' => Language::_('PasskeysPlugin.!error.register', true)];
        if (!$this->validPost()) {
            return $this->json($failed);
        }

        $user_id = $this->Session->read('blesta_id');
        $ceremony = $this->ceremony();
        try {
            $credential = $ceremony->verifyRegistration(
                $this->takePending('passkeys_register'),
                $user_id,
                $this->post64('client_data'),
                $this->post64('attestation')
            );
        } catch (Throwable $e) {
            error_log('passkeys: registration refused for user ' . $user_id . ': ' . $e->getMessage());

            return $this->json($failed);
        }

        if ($this->PasskeysCredentials->getByCredentialId($credential['credential_id'], $ceremony->rpId())) {
            return $this->json($failed);
        }
        $name = trim((string) ($this->post['name'] ?? ''));
        $name = $name === '' ? Language::_('PasskeysPlugin.default_name', true) : mb_substr($name, 0, 64);
        $this->PasskeysCredentials->add($user_id, $ceremony->rpId(), $credential, $name);

        return $this->json(['reload' => true]);
    }

    public function delete()
    {
        if ($this->validPost()) {
            $this->PasskeysCredentials->delete((int) ($this->post['id'] ?? 0), $this->Session->read('blesta_id'));
        }

        return $this->json(['reload' => true]);
    }
}
