<?php

require_once dirname(__DIR__) . DS . 'passkeys_manage_controller.php';

/**
 * Passkey management in the client portal
 */
class ClientMain extends PasskeysManageController
{
    protected $portal = 'client';
}
