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
        require_once dirname(__FILE__) . DS . 'lib' . DS . 'PasskeyService.php';

        $this->view->view = 'default';
        $this->orig_structure_view = $this->structure->view;
        $this->structure->view = 'default';

        $this->uses(['Passkeys.PasskeysCredentials', 'Users', 'Logs']);
    }

    private $service;

    protected function service()
    {
        if (!$this->service) {
            $this->uses(['Clients', 'ClientGroups', 'Staff', 'StaffGroups']);
            $company = Configure::get('Blesta.company');
            $this->service = new PasskeyService(
                new PasskeyCeremony($company->hostname, $company->name),
                $this->PasskeysCredentials,
                $this->Users,
                new PasskeyAccess($this->Users, $this->Clients, $this->ClientGroups, $this->Staff, $this->StaffGroups),
                $this->Session,
                function ($user_id, $result) {
                    $this->logAttempt($user_id, $result);
                }
            );
        }

        return $this->service;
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

    /**
     * The named fields of the request, decoded from (URL-safe) base64
     */
    protected function bytes(array $names)
    {
        $values = [];
        foreach ($names as $name) {
            $value = $this->post[$name] ?? '';
            $values[$name] = is_string($value) ? (string) base64_decode(strtr($value, '-_', '+/'), true) : '';
        }

        return $values;
    }
}
