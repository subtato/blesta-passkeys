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
        $options = $this->validPost() ? $this->service()->loginOptions($this->post['portal'] ?? null) : null;

        return $this->json($options ? ['options' => $options] : $this->refused());
    }

    /**
     * Verifies the signed challenge and signs the user in
     */
    public function verify()
    {
        $result = !$this->validPost() ? null : $this->service()->login(
            $this->bytes(['id', 'client_data', 'authenticator_data', 'signature', 'user_handle']),
            $this->ipAddress(),
            $this->company_id
        );
        if (!$result) {
            return $this->json($this->refused());
        }

        $events = $this->getFromContainer('util.events');
        $listener = $events->listener();
        $listener->register('Users.login');
        $listener->trigger($events->event('Users.login', ['user_id' => $result['user_id']]));

        $base = $result['portal'] === 'admin' ? $this->admin_uri : $this->client_uri;
        $forward_to = \Blesta\Core\Util\Validate\Server::validateSafeUrl(
            PasskeyService::forwardTo($result['forward_to'], $base)
        );

        return $this->json(['redirect' => $forward_to ?: $base]);
    }

    /**
     * Every refusal looks the same to the browser
     */
    private function refused()
    {
        return ['error' => Language::_('PasskeysPlugin.!error.login', true)];
    }
}
