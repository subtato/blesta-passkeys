<?php

use Blesta\Core\Util\Events\Common\EventInterface;

/**
 * Passkey (WebAuthn) sign in for the client and staff portals
 */
class PasskeysPlugin extends Plugin
{
    public function __construct()
    {
        Language::loadLang('passkeys_plugin', null, dirname(__FILE__) . DS . 'language' . DS);
        $this->loadConfig(dirname(__FILE__) . DS . 'config.json');
    }

    public function install($plugin_id)
    {
        Loader::loadComponents($this, ['Record']);

        $int = ['type' => 'int', 'size' => 10, 'unsigned' => true];
        try {
            $this->Record
                ->setField('id', $int + ['auto_increment' => true])
                ->setField('user_id', $int)
                ->setField('rp_id', ['type' => 'varchar', 'size' => 255])
                // Credential IDs can be too long to index, so they are found by their SHA-256
                ->setField('credential_hash', ['type' => 'char', 'size' => 64])
                ->setField('credential_id', ['type' => 'text'])
                ->setField('public_key', ['type' => 'text'])
                ->setField('sign_count', $int)
                ->setField('name', ['type' => 'varchar', 'size' => 64])
                ->setField('date_added', ['type' => 'datetime'])
                ->setField('date_last_used', ['type' => 'datetime', 'is_null' => true, 'default' => null])
                ->setKey(['id'], 'primary')
                ->setKey(['credential_hash'], 'unique')
                ->setKey(['user_id'], 'index')
                ->create('passkeys', true);
        } catch (Exception $e) {
            $this->Input->setErrors(['db' => ['create' => $e->getMessage()]]);
        }
    }

    public function uninstall($plugin_id, $last_instance)
    {
        if ($last_instance) {
            Loader::loadComponents($this, ['Record']);
            $this->Record->drop('passkeys', true);
        }
    }

    /**
     * 1.0 had its own page in the menus; setup now lives in the two factor forms
     */
    public function upgrade($current_version, $plugin_id)
    {
        if (version_compare($current_version, '1.1.0', '<')) {
            Loader::loadModels($this, ['Actions']);
            $this->Actions->delete($plugin_id);
        }
    }

    public function getEvents()
    {
        return [
            ['event' => 'AppController.structure', 'callback' => ['this', 'addToPage']],
            ['event' => 'Users.delete', 'callback' => ['this', 'deleteUserPasskeys']]
        ];
    }

    /**
     * Adds the sign in button to the login pages, and passkey setup to the two factor
     * authentication part of each portal's account form
     */
    public function addToPage(EventInterface $event)
    {
        $params = $event->getParams();
        if (!empty($params['plugin'])) {
            return;
        }

        $controller = str_replace('_', '', strtolower($params['controller'] ?? ''));
        $action = strtolower($params['action'] ?? '') ?: 'index';
        $pages = [
            'clientlogin/index' => ['login', 'client'],
            'adminlogin/index' => ['login', 'admin'],
            // Blesta's step up page: the admin portal's superuser mode
            'adminlogin/up' => ['stepup', 'admin'],
            'adminmyinfo/index' => ['settings', 'admin'],
            'clientmain/edit' => ['settings', 'client']
        ];
        if (!isset($pages[$controller . '/' . $action])) {
            return;
        }
        [$mode, $portal] = $pages[$controller . '/' . $action];

        $configs = ['login' => 'loginConfig', 'stepup' => 'stepUpConfig', 'settings' => 'settingsConfig'];
        $config = $this->{$configs[$mode]}($portal);
        if (!$config) {
            return;
        }

        $value = $event->getReturnValue();
        $value['body_end'][] = '<script>window.blestaPasskeys = '
            . json_encode(['mode' => $mode, 'portal' => $portal] + $config, JSON_HEX_TAG | JSON_HEX_AMP) . ';' . "\n"
            . file_get_contents(dirname(__FILE__) . DS . 'views' . DS . 'default' . DS . 'passkeys.js')
            . '</script>';
        $event->setReturnValue($value);
    }

    private function loginConfig($portal)
    {
        return [
            'url' => WEBDIR . Configure::get('Route.client') . '/plugin/passkeys/main/',
            'label' => Language::_('PasskeysPlugin.login_button', true),
            'failed' => Language::_('PasskeysPlugin.!error.login', true)
        ];
    }

    /**
     * Blesta asks for the password, or the one-time password, on this page; a passkey is offered
     * beside it to staff who have one
     *
     * @return array|null Null unless signed in to the admin portal with a passkey for this hostname
     */
    private function stepUpConfig($portal)
    {
        $user_id = $this->signedInAs($portal);
        if (!$user_id) {
            return null;
        }

        Loader::loadModels($this, ['Passkeys.PasskeysCredentials']);
        $rp_id = strtolower(Configure::get('Blesta.company')->hostname);
        if (!$this->PasskeysCredentials->getAll($user_id, $rp_id)) {
            return null;
        }

        return [
            'url' => WEBDIR . Configure::get('Route.admin') . '/plugin/passkeys/admin_main/',
            'label' => Language::_('PasskeysPlugin.step_up_button', true),
            'failed' => Language::_('PasskeysPlugin.!error.step_up', true)
        ];
    }

    /**
     * @return int The signed in user's ID, 0 unless the visitor is signed in to this portal as themselves
     */
    private function signedInAs($portal)
    {
        $user_id = (int) ($_SESSION['blesta_id'] ?? 0);
        if (!$user_id) {
            return 0;
        }
        if ($portal === 'admin') {
            return !empty($_SESSION['blesta_staff_id']) ? $user_id : 0;
        }

        // Both portals share one session, and a client sign in leaves any staff sign in in place, so
        // the staff ID says nothing here. Staff viewing a client ("Login as Client") keep their own
        // user ID, which is not that client's: only the client's own user may manage its passkeys.
        Loader::loadModels($this, ['Clients']);
        $client = $this->Clients->getByUserId($user_id);
        $client_id = $_SESSION['blesta_client_id'] ?? 0;

        return $client && $client_id && $client->id == $client_id ? $user_id : 0;
    }

    /**
     * @return array|null Null unless the visitor is signed in to this portal as themselves
     */
    private function settingsConfig($portal)
    {
        $user_id = $this->signedInAs($portal);
        if (!$user_id) {
            return null;
        }

        Loader::loadModels($this, ['Users', 'Passkeys.PasskeysCredentials']);
        $user = $this->Users->get($user_id);
        if (!$user) {
            return null;
        }

        $passkeys = [];
        $rp_id = strtolower(Configure::get('Blesta.company')->hostname);
        foreach ($this->PasskeysCredentials->getAll($user_id, $rp_id) as $passkey) {
            $passkeys[] = [
                'id' => (int) $passkey->id,
                'name' => $passkey->name,
                'added' => substr($passkey->date_added, 0, 10),
                'last_used' => $passkey->date_last_used ? substr($passkey->date_last_used, 0, 10) : null
            ];
        }

        $text = [];
        foreach (['option', 'intro', 'added', 'last_used', 'never', 'delete', 'add', 'name_field', 'password', 'otp'] as $key) {
            $text[$key] = Language::_('PasskeysPlugin.' . $key, true);
        }
        $route = Configure::get($portal === 'admin' ? 'Route.admin' : 'Route.client');

        return [
            'url' => WEBDIR . $route . '/plugin/passkeys/' . $portal . '_main/',
            'failed' => Language::_('PasskeysPlugin.!error.register', true),
            'otp' => $user->two_factor_mode !== 'none',
            'passkeys' => $passkeys,
            'text' => $text
        ];
    }

    public function deleteUserPasskeys(EventInterface $event)
    {
        $params = $event->getParams();
        if (!empty($params['user_id'])) {
            Loader::loadModels($this, ['Passkeys.PasskeysCredentials']);
            $this->PasskeysCredentials->deleteAll($params['user_id']);
        }
    }
}
