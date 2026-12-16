<?php

/**
 * Decides whether a verified passkey may sign in to a portal, and builds the session.
 * This mirrors what Users::login() and the two login controllers do after a password
 * (Blesta has no hook for other sign in methods), so recheck it when upgrading Blesta.
 */
class PasskeyAccess
{
    private $users;
    private $clients;
    private $client_groups;
    private $staff;
    private $staff_groups;

    public function __construct($users, $clients, $client_groups, $staff, $staff_groups)
    {
        $this->users = $users;
        $this->clients = $clients;
        $this->client_groups = $client_groups;
        $this->staff = $staff;
        $this->staff_groups = $staff_groups;
    }

    /**
     * @return array|false The session values for this user in this portal, false if they may not sign in
     */
    public function sessionFor($user_id, $portal, $company_id)
    {
        if (!$this->users->get($user_id)) {
            return false;
        }

        if ($portal === 'client') {
            $client = $this->clients->getByUserId($user_id);
            if (!$client || $client->status !== 'active') {
                return false;
            }
            $group = $this->client_groups->get($client->client_group_id);
            if (!$group || $group->company_id != $company_id) {
                return false;
            }

            return ['blesta_id' => $user_id, 'blesta_company_id' => $company_id, 'blesta_client_id' => $client->id];
        }

        if ($portal === 'admin') {
            $staff = $this->staff->getByUserId($user_id);
            if (!$staff || $staff->status !== 'active') {
                return false;
            }
            $companies = [];
            foreach ($this->staff_groups->getUsersGroups($user_id) as $group) {
                $companies[] = $group->company_id;
            }
            if (empty($companies)) {
                return false;
            }

            return [
                'blesta_id' => $user_id,
                'blesta_company_id' => in_array($company_id, $companies) ? $company_id : $companies[0],
                'blesta_staff_id' => $staff->id
            ];
        }

        return false;
    }

    /**
     * Replaces whatever the session held with a signed in one under a new session ID
     */
    public function signIn($session, array $values, $ip_address)
    {
        $session->clearSessionCookie('/', '', false, true);
        foreach (['blesta_auth', 'blesta_session_cookie', 'blesta_step_up', 'blesta_staff_id', 'blesta_client_id'] as $key) {
            $session->clear($key);
        }
        foreach ($values + ['ip' => $ip_address] as $key => $value) {
            $session->write($key, $value);
        }
    }
}
