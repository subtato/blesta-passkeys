<?php

/**
 * The sign in and registration flows. Kept apart from Blesta's controllers so they can be tested:
 * the controllers only check the CSRF token, decode the request and send the answer.
 */
class PasskeyService
{
    public const PORTALS = ['client', 'admin'];

    private $ceremony;
    private $credentials;
    private $users;
    private $access;
    private $session;
    private $log;

    /**
     * @param PasskeyCeremony $ceremony
     * @param PasskeysCredentials $credentials
     * @param Users $users Blesta's Users model
     * @param PasskeyAccess $access
     * @param Session $session Blesta's session: read(), write(), clear(), clearSessionCookie()
     * @param callable $log function ($user_id, $result), records a sign in attempt for Blesta's lockout
     */
    public function __construct($ceremony, $credentials, $users, $access, $session, callable $log)
    {
        $this->ceremony = $ceremony;
        $this->credentials = $credentials;
        $this->users = $users;
        $this->access = $access;
        $this->session = $session;
        $this->log = $log;
    }

    /**
     * @return stdClass|null Options for navigator.credentials.get(), null for an unknown portal
     */
    public function loginOptions($portal)
    {
        if (!in_array($portal, self::PORTALS, true)) {
            return null;
        }
        [$options, $pending] = $this->ceremony->loginOptions($portal);
        $this->session->write('passkeys_login', $pending);

        return $options;
    }

    /**
     * Verifies a signed challenge and, if it may, signs the user in
     *
     * @param array $response Raw bytes: id, client_data, authenticator_data, signature, user_handle
     * @return array|null user_id, portal and forward_to (the URL saved before sign in, unchecked); null if refused
     */
    public function login(array $response, $ip_address, $company_id)
    {
        // Each challenge is good for one attempt, successful or not
        $pending = $this->take('passkeys_login');
        if (!is_array($pending) || !in_array($pending['portal'] ?? null, self::PORTALS, true)) {
            return null;
        }

        $passkey = $this->credentials->getByCredentialId($this->bytes($response, 'id'), $this->ceremony->rpId());
        if (!$passkey || !$this->users->validateUserLoginAttempts($passkey->user_id, $ip_address)) {
            return null;
        }

        try {
            $sign_count = $this->ceremony->verifyLogin(
                $pending,
                $passkey,
                $this->bytes($response, 'client_data'),
                $this->bytes($response, 'authenticator_data'),
                $this->bytes($response, 'signature'),
                $this->bytes($response, 'user_handle')
            );
        } catch (Throwable $e) {
            error_log('passkeys: sign in refused for user ' . $passkey->user_id . ': ' . $e->getMessage());
            ($this->log)($passkey->user_id, 'failure');

            return null;
        }

        $values = $this->access->sessionFor($passkey->user_id, $pending['portal'], $company_id);
        if (!$values) {
            return null;
        }

        $forward_to = $this->session->read('blesta_forward_to');
        $this->access->signIn($this->session, $values, $ip_address);
        $this->session->clear('blesta_forward_to');
        $this->credentials->used($passkey->id, $sign_count);
        ($this->log)($passkey->user_id, 'success');

        return ['user_id' => (int) $passkey->user_id, 'portal' => $pending['portal'], 'forward_to' => $forward_to];
    }

    /**
     * A challenge for Blesta's step up (the admin portal's superuser mode), which otherwise asks
     * for the password, or the one-time password if the user has one
     *
     * @return stdClass|null Options for navigator.credentials.get(), null if the user has no passkey here
     */
    public function stepUpOptions($user_id)
    {
        $ids = [];
        foreach ($this->credentials->getAll($user_id, $this->ceremony->rpId()) as $passkey) {
            $ids[] = base64_decode($passkey->credential_id);
        }
        if (!$ids) {
            return null;
        }
        [$options, $pending] = $this->ceremony->stepUpOptions($user_id, $ids);
        $this->session->write('passkeys_step_up', $pending);

        return $options;
    }

    /**
     * Verifies a signed step up challenge and opens step up access for $ttl seconds, as Blesta
     * does after the password or one-time password. Failures count toward the login lockout.
     *
     * @param int $user_id The signed in user
     * @param array $response Raw bytes: id, client_data, authenticator_data, signature, user_handle
     * @return string|null Null if access was opened, otherwise the error: attempts or failed
     */
    public function stepUp($user_id, array $response, $ip_address, $ttl)
    {
        $pending = $this->take('passkeys_step_up');
        if (!is_array($pending) || ($pending['user_id'] ?? null) !== (int) $user_id) {
            return 'failed';
        }
        if (!$this->users->validateUserLoginAttempts($user_id, $ip_address)) {
            return 'attempts';
        }

        // Only the signed in user's own passkey will do
        $passkey = $this->credentials->getByCredentialId($this->bytes($response, 'id'), $this->ceremony->rpId());
        try {
            if (!$passkey || (int) $passkey->user_id !== (int) $user_id) {
                throw new Exception('not a passkey of this user');
            }
            $sign_count = $this->ceremony->verifyLogin(
                $pending,
                $passkey,
                $this->bytes($response, 'client_data'),
                $this->bytes($response, 'authenticator_data'),
                $this->bytes($response, 'signature'),
                $this->bytes($response, 'user_handle')
            );
        } catch (Throwable $e) {
            error_log('passkeys: step up refused for user ' . $user_id . ': ' . $e->getMessage());
            ($this->log)($user_id, 'failure');

            return 'failed';
        }

        $this->credentials->used($passkey->id, $sign_count);
        $this->session->write('blesta_step_up', time() + (int) $ttl);

        return null;
    }

    /**
     * Asks for the password (and one-time password, if the user has one) again before issuing
     * a registration challenge: a new passkey is a permanent way in.
     *
     * @param stdClass $user The signed in user
     * @return array 'options' for navigator.credentials.create(), or 'error': attempts or credentials
     */
    public function registrationOptions($user, $password, $otp, $ip_address)
    {
        if (!$this->users->validateUserLoginAttempts($user->id, $ip_address)) {
            return ['error' => 'attempts'];
        }

        $valid = is_string($password) && $password !== ''
            && $this->users->auth($user->username, ['username' => $user->username, 'password' => $password]);
        if ($valid && $user->two_factor_mode !== 'none') {
            $valid = is_string($otp) && $otp !== '' && $this->users->validateOtp($otp, $user);
        }
        if (!$valid) {
            ($this->log)($user->id, 'failure');

            return ['error' => 'credentials'];
        }

        $exclude = [];
        foreach ($this->credentials->getAll($user->id, $this->ceremony->rpId()) as $passkey) {
            $exclude[] = base64_decode($passkey->credential_id);
        }
        [$options, $pending] = $this->ceremony->registrationOptions($user->id, $user->username, $exclude);
        $this->session->write('passkeys_register', $pending);

        return ['options' => $options];
    }

    /**
     * @param array $response Raw bytes: client_data, attestation
     * @return bool Whether the passkey was stored
     */
    public function register($user_id, array $response, $name, $default_name)
    {
        try {
            $credential = $this->ceremony->verifyRegistration(
                $this->take('passkeys_register'),
                $user_id,
                $this->bytes($response, 'client_data'),
                $this->bytes($response, 'attestation')
            );
        } catch (Throwable $e) {
            error_log('passkeys: registration refused for user ' . $user_id . ': ' . $e->getMessage());

            return false;
        }

        if ($this->credentials->getByCredentialId($credential['credential_id'], $this->ceremony->rpId())) {
            return false;
        }
        $this->credentials->add($user_id, $this->ceremony->rpId(), $credential, self::cleanName($name, $default_name));

        return true;
    }

    public function delete($id, $user_id)
    {
        $this->credentials->delete((int) $id, (int) $user_id);
    }

    /**
     * Where to go after sign in: the URL saved before it, if it is a plain path inside the portal
     *
     * @param mixed $saved The saved URL
     * @param string $base The portal's base URI
     */
    public static function forwardTo($saved, $base)
    {
        $base_path = parse_url($base, PHP_URL_PATH) ?: '/';
        if (!is_string($saved) || $saved === '' || preg_match('#[\\\\\x00-\x20\x7f]|//#', $saved)) {
            return $base;
        }

        $parts = parse_url($saved);
        if ($parts === false || array_diff(array_keys($parts), ['path', 'query', 'fragment'])) {
            return $base;
        }
        $path = $parts['path'] ?? '';
        if (strpos($path, $base_path) !== 0 || preg_match('#(^|/)\.\.?(/|$)#', rawurldecode($path))) {
            return $base;
        }

        return $saved;
    }

    /**
     * A passkey's name, as typed by its owner: one line, at most 64 characters
     */
    public static function cleanName($name, $default)
    {
        $name = is_string($name) ? (string) preg_replace('/[\p{C}]+/u', ' ', $name) : '';
        $name = trim(mb_substr(trim($name), 0, 64));

        return $name === '' ? $default : $name;
    }

    private function take($key)
    {
        $value = $this->session->read($key);
        $this->session->clear($key);

        return $value;
    }

    private function bytes(array $response, $key)
    {
        return is_string($response[$key] ?? null) ? $response[$key] : '';
    }
}
