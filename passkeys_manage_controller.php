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
        $this->requireLogin();

        // requireLogin() does not say which portal, or whose passkeys these would be
        $user_id = $this->Session->read('blesta_id');
        if ($this->portal === 'admin') {
            $allowed = $user_id > 0 && $this->Session->read('blesta_staff_id') > 0;
        } else {
            // The session is shared with the staff portal, so a staff ID may be present for a real
            // client sign in; staff viewing a client keep their own user ID, which is not the client's
            $this->uses(['Clients']);
            $client = $user_id > 0 ? $this->Clients->getByUserId($user_id) : null;
            $client_id = $this->Session->read('blesta_client_id');
            $allowed = $client && $client_id > 0 && $client->id == $client_id;
        }
        if (!$allowed) {
            $this->redirect($this->portal === 'admin' ? $this->admin_uri : $this->client_uri);
        }
    }

    /**
     * Passkeys are set up in the two factor part of the account form
     */
    public function index()
    {
        $this->redirect($this->portal === 'admin' ? $this->admin_uri . 'myinfo/' : $this->client_uri . 'main/edit/');
    }

    /**
     * Issues a registration challenge, once the password (and one-time password) is given again
     */
    public function options()
    {
        if (!$this->validPost()) {
            return $this->json(['error' => Language::_('PasskeysPlugin.!error.register', true)]);
        }

        $result = $this->service()->registrationOptions(
            $this->Users->get($this->Session->read('blesta_id')),
            $this->post['password'] ?? null,
            $this->post['otp'] ?? null,
            $this->ipAddress()
        );
        if (isset($result['error'])) {
            return $this->json(['error' => Language::_('PasskeysPlugin.!error.' . $result['error'], true)]);
        }

        return $this->json(['options' => $result['options']]);
    }

    public function register()
    {
        $stored = $this->validPost() && $this->service()->register(
            $this->Session->read('blesta_id'),
            $this->bytes(['client_data', 'attestation']),
            $this->post['name'] ?? null,
            Language::_('PasskeysPlugin.default_name', true)
        );

        return $this->json($stored ? ['reload' => true] : ['error' => Language::_('PasskeysPlugin.!error.register', true)]);
    }

    public function delete()
    {
        if ($this->validPost()) {
            $this->service()->delete($this->post['id'] ?? 0, $this->Session->read('blesta_id'));
        }

        return $this->json(['reload' => true]);
    }
}
