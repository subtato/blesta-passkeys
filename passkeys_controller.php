<?php

/**
 * Passkeys parent controller
 */
class PasskeysController extends AppController
{
    public function preAction()
    {
        $this->structure->setDefaultView(APPDIR);
        parent::preAction();

        Language::loadLang('passkeys_plugin', null, dirname(__FILE__) . DS . 'language' . DS);
        require_once dirname(__FILE__) . DS . 'lib' . DS . 'PasskeyCeremony.php';
        require_once dirname(__FILE__) . DS . 'lib' . DS . 'PasskeyAccess.php';

        $this->view->view = 'default';
        $this->orig_structure_view = $this->structure->view;
        $this->structure->view = 'default';

        $this->uses(['Passkeys.PasskeysCredentials', 'Users', 'Logs']);
    }

    protected function ceremony()
    {
        $company = Configure::get('Blesta.company');

        return new PasskeyCeremony($company->hostname, $company->name);
    }

    protected function ipAddress()
    {
        return $this->getFromContainer('requestor')->ip_address;
    }

    protected function logAttempt($user_id, $result)
    {
        $this->Logs->addUser([
            'user_id' => $user_id,
            'ip_address' => $this->ipAddress(),
            'company_id' => $this->company_id,
            'result' => $result
        ]);
    }

    /**
     * Whether this is a POST carrying this session's CSRF token
     */
    protected function validPost()
    {
        if (!isset($this->Form)) {
            $this->helpers(['Form']);
        }

        return ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && $this->Form->verifyCsrfToken();
    }

    protected function json(array $data)
    {
        header('Cache-Control: no-store');
        $this->outputAsJson($data);

        return false;
    }

    protected function post64($name)
    {
        $value = $this->post[$name] ?? '';

        return is_string($value) ? (string) base64_decode(strtr($value, '-_', '+/')) : '';
    }

    /**
     * Returns a session value and removes it, so each challenge is good for one attempt
     */
    protected function takePending($key)
    {
        $pending = $this->Session->read($key);
        $this->Session->clear($key);

        return $pending;
    }
}
