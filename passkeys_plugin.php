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

    public function getActions()
    {
        return [
            [
                'action' => 'nav_primary_client',
                'uri' => 'plugin/passkeys/client_main/',
                'name' => 'PasskeysPlugin.nav'
            ],
            [
                'action' => 'nav_primary_staff',
                'uri' => 'plugin/passkeys/admin_main/',
                'name' => 'PasskeysPlugin.nav'
            ]
        ];
    }

    public function getEvents()
    {
        return [
            ['event' => 'AppController.structure', 'callback' => ['this', 'addLoginButton']],
            ['event' => 'Users.delete', 'callback' => ['this', 'deleteUserPasskeys']]
        ];
    }

    /**
     * Adds the "Sign in with a passkey" button to the two login pages
     */
    public function addLoginButton(EventInterface $event)
    {
        $params = $event->getParams();
        $controller = str_replace('_', '', strtolower($params['controller'] ?? ''));
        $portals = ['clientlogin' => 'client', 'adminlogin' => 'admin'];
        if (!isset($portals[$controller]) || !in_array(strtolower($params['action'] ?? ''), ['', 'index'])) {
            return;
        }

        $config = [
            'mode' => 'login',
            'portal' => $portals[$controller],
            'url' => WEBDIR . Configure::get('Route.client') . '/plugin/passkeys/main/',
            'label' => Language::_('PasskeysPlugin.login_button', true),
            'failed' => Language::_('PasskeysPlugin.!error.login', true)
        ];

        $value = $event->getReturnValue();
        $value['body_end'][] = '<script>window.blestaPasskeys = '
            . json_encode($config, JSON_HEX_TAG | JSON_HEX_AMP) . ';' . "\n"
            . file_get_contents(dirname(__FILE__) . DS . 'views' . DS . 'default' . DS . 'passkeys.js')
            . '</script>';
        $event->setReturnValue($value);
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
