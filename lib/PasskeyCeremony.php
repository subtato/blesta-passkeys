<?php

use lbuchs\WebAuthn\Binary\ByteBuffer;
use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\WebAuthnException;

spl_autoload_register(function ($class) {
    if (strpos($class, 'lbuchs\\WebAuthn\\') === 0) {
        require dirname(__DIR__) . '/vendor/WebAuthn/' . str_replace('\\', '/', substr($class, 16)) . '.php';
    }
});

/**
 * The WebAuthn registration and authentication ceremonies, with no Blesta dependencies.
 * User verification (PIN, fingerprint, face) is always required: a passkey replaces both
 * the password and the one-time password.
 */
class PasskeyCeremony
{
    public const TTL = 300;

    private $rp_id;
    private $origin;
    private $name;

    /**
     * @param string $hostname The company's hostname. Never take this from the request.
     * @param string $name Shown by the authenticator
     */
    public function __construct($hostname, $name)
    {
        $this->rp_id = strtolower($hostname);
        $this->origin = 'https://' . $this->rp_id;
        $this->name = $name;
    }

    public function rpId()
    {
        return $this->rp_id;
    }

    /**
     * @return array [options for navigator.credentials.create(), pending state to keep in the session]
     */
    public function registrationOptions($user_id, $username, array $exclude_ids)
    {
        $webauthn = $this->webauthn();
        $args = $webauthn->getCreateArgs(
            (string) $user_id,
            $username,
            $username,
            self::TTL,
            'required',
            true,
            null,
            $exclude_ids
        );

        return [$args, $this->pending($webauthn, ['user_id' => (int) $user_id])];
    }

    /**
     * @param array|mixed $pending The state from registrationOptions()
     * @return array The credential to store
     * @throws Exception
     */
    public function verifyRegistration($pending, $user_id, $client_data, $attestation)
    {
        $challenge = $this->challenge($pending);
        if (($pending['user_id'] ?? null) !== (int) $user_id) {
            throw new WebAuthnException('registration belongs to another user');
        }
        $this->checkOrigin($client_data);

        $data = $this->webauthn()->processCreate($client_data, $attestation, $challenge, true, true, false);

        return [
            'credential_id' => $data->credentialId,
            'public_key' => $data->credentialPublicKey,
            'sign_count' => (int) $data->signatureCounter
        ];
    }

    /**
     * @return array [options for navigator.credentials.get(), pending state to keep in the session]
     */
    public function loginOptions($portal)
    {
        // No credential list: the authenticator offers its own, so no usernames are disclosed
        $webauthn = $this->webauthn();
        $args = $webauthn->getGetArgs([], self::TTL, true, true, true, true, true, true);

        return [$args, $this->pending($webauthn, ['portal' => $portal])];
    }

    /**
     * A challenge for a signed in user to confirm it is still them (Blesta's step up, the admin
     * portal's superuser mode). Only their own passkeys are offered: the user is already known.
     *
     * @param array $credential_ids Raw IDs of the user's passkeys
     * @return array [options for navigator.credentials.get(), pending state to keep in the session]
     */
    public function stepUpOptions($user_id, array $credential_ids)
    {
        $webauthn = $this->webauthn();
        $args = $webauthn->getGetArgs($credential_ids, self::TTL, true, true, true, true, true, true);

        return [$args, $this->pending($webauthn, ['user_id' => (int) $user_id])];
    }

    /**
     * @param array|mixed $pending The state from loginOptions() or stepUpOptions()
     * @param stdClass $passkey The stored passkey the browser named
     * @return int The new signature counter
     * @throws Exception
     */
    public function verifyLogin($pending, $passkey, $client_data, $authenticator_data, $signature, $user_handle)
    {
        $challenge = $this->challenge($pending);
        $this->checkOrigin($client_data);
        if ($user_handle !== '' && $user_handle !== (string) $passkey->user_id) {
            throw new WebAuthnException('user handle does not match the passkey');
        }

        $webauthn = $this->webauthn();
        $webauthn->processGet(
            $client_data,
            $authenticator_data,
            $signature,
            $passkey->public_key,
            $challenge,
            (int) $passkey->sign_count,
            true,
            true
        );

        return (int) $webauthn->getSignatureCounter();
    }

    /**
     * A new instance each time: the library keeps one challenge per instance
     */
    private function webauthn()
    {
        return new WebAuthn($this->name, $this->rp_id, ['none'], true);
    }

    private function pending(WebAuthn $webauthn, array $extra)
    {
        return $extra + [
            'challenge' => base64_encode($webauthn->getChallenge()->getBinaryString()),
            'expires' => time() + self::TTL
        ];
    }

    private function challenge($pending)
    {
        if (!is_array($pending) || empty($pending['challenge']) || ($pending['expires'] ?? 0) < time()) {
            throw new WebAuthnException('no challenge, or it expired');
        }

        return new ByteBuffer(base64_decode($pending['challenge']));
    }

    /**
     * The library accepts any host ending in the RP ID; only our exact origin is acceptable
     */
    private function checkOrigin($client_data)
    {
        $data = json_decode($client_data);
        if (($data->origin ?? null) !== $this->origin || !empty($data->crossOrigin)) {
            throw new WebAuthnException('wrong origin');
        }
    }
}
