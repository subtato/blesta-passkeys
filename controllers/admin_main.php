<?php

require_once dirname(__DIR__) . DS . 'passkeys_manage_controller.php';

/**
 * Passkey management in the admin portal
 */
class AdminMain extends PasskeysManageController
{
    protected $portal = 'admin';
}
