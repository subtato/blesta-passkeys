<?php
// Tests for plugin/passkeys that need no Blesta license. Run with tests/run.sh.
$root = getenv('PLUGIN');
require $root . '/lib/PasskeyCeremony.php';
require $root . '/lib/PasskeyAccess.php';
require $root . '/lib/PasskeyService.php';

ini_set('error_log', '/dev/null');   // the plugin logs every refusal
$failures = 0;
function check($label, $ok) { global $failures; echo ($ok ? 'ok   ' : 'FAIL ') . $label . "\n"; $failures += $ok ? 0 : 1; }
function refused(callable $f) { try { $f(); return false; } catch (\lbuchs\WebAuthn\WebAuthnException $e) { return true; } }
function b64u($s) { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }

// Every language directory must define exactly the en_us keys, with text in them
function lang_file($path) { $lang = []; require $path; return $lang; }
$en_us = lang_file($root . '/language/en_us/passkeys_plugin.php');
$codes = [];
foreach (glob($root . '/language/*/passkeys_plugin.php') as $file) {
    $code = basename(dirname($file));
    if ($code === 'en_us') {
        continue;
    }
    $codes[] = $code;
    $lang = lang_file($file);
    $diff = array_merge(array_diff_key($en_us, $lang), array_diff_key($lang, $en_us));
    $empty = array_filter($lang, function ($v) { return !is_string($v) || trim($v) === ''; });
    check("language $code defines every en_us key and nothing more", !$diff && !$empty);
}
check('the languages Blesta ships out of the box are all here', count($codes) === 23 && in_array('de_de', $codes) && in_array('zh_cn', $codes) && in_array('ar_xa', $codes));

// A minimal software authenticator (ES256)
function cbor_head($major, $n) { return $n < 24 ? chr($major << 5 | $n) : ($n < 256 ? chr($major << 5 | 24) . chr($n) : chr($major << 5 | 25) . pack('n', $n)); }
function cbor($v) {
    if (is_int($v)) return $v >= 0 ? cbor_head(0, $v) : cbor_head(1, -1 - $v);
    if ($v instanceof Bytes) return cbor_head(2, strlen($v->s)) . $v->s;
    if (is_string($v)) return cbor_head(3, strlen($v)) . $v;
    $out = cbor_head(5, count($v));
    foreach ($v as $k => $item) $out .= cbor($k) . cbor($item);
    return $out;
}
class Bytes { public $s; public function __construct($s) { $this->s = $s; } }
$key = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
$ec = openssl_pkey_get_details($key)['ec'];
$cred_id = random_bytes(32);
function client($type, $pending, $origin = 'https://billing.example') {
    return json_encode(['type' => $type, 'challenge' => b64u(base64_decode($pending['challenge'])), 'origin' => $origin, 'crossOrigin' => false]);
}
function auth_data($flags, $count, $rp = 'billing.example') { return hash('sha256', $rp, true) . chr($flags) . pack('N', $count); }
function attestation($flags, $rp = 'billing.example') {
    global $ec, $cred_id;
    $cose = cbor([1 => 2, 3 => -7, -1 => 1, -2 => new Bytes(str_pad($ec['x'], 32, "\0", STR_PAD_LEFT)), -3 => new Bytes(str_pad($ec['y'], 32, "\0", STR_PAD_LEFT))]);
    $data = auth_data($flags | 0x40, 0, $rp) . str_repeat("\0", 16) . pack('n', strlen($cred_id)) . $cred_id . $cose;
    return cbor(['fmt' => 'none', 'attStmt' => [], 'authData' => new Bytes($data)]);
}
function sign($auth, $client) { global $key; openssl_sign($auth . hash('sha256', $client, true), $sig, $key, OPENSSL_ALGO_SHA256); return $sig; }

$c = new PasskeyCeremony('billing.example', 'Test');
const UP = 0x01, UV = 0x04;

[, $reg] = $c->registrationOptions(7, 'alice', []);
$stored = $c->verifyRegistration($reg, 7, client('webauthn.create', $reg), attestation(UP | UV));
check('registration stores the credential', $stored['credential_id'] === $cred_id && strpos($stored['public_key'], 'PUBLIC KEY') !== false);
check('registration: other user refused', refused(function () use ($c, $reg) { $c->verifyRegistration($reg, 8, client('webauthn.create', $reg), attestation(UP | UV)); }));
check('registration: without user verification refused', refused(function () use ($c, $reg) { $c->verifyRegistration($reg, 7, client('webauthn.create', $reg), attestation(UP)); }));
check('registration: wrong RP refused', refused(function () use ($c, $reg) { $c->verifyRegistration($reg, 7, client('webauthn.create', $reg), attestation(UP | UV, 'evil.example')); }));

$passkey = (object) ['user_id' => 7, 'public_key' => $stored['public_key'], 'sign_count' => 0];
[, $p] = $c->loginOptions('client');
$login = function (array $o = []) use ($c, $p, $passkey) {
    $client = client($o['type'] ?? 'webauthn.get', $o['signed_for'] ?? $p, $o['origin'] ?? 'https://billing.example');
    $auth = auth_data($o['flags'] ?? (UP | UV), $o['count'] ?? 0, $o['rp'] ?? 'billing.example');
    $sig = $o['signature'] ?? sign($auth, $client);
    return $c->verifyLogin(array_key_exists('pending', $o) ? $o['pending'] : $p, $o['passkey'] ?? $passkey, $client, $auth, $sig, $o['handle'] ?? '7');
};
check('valid sign in accepted', $login() === 0);
check('counter advances', $login(['count' => 5]) === 5);
$bad = [
    'no pending challenge' => ['pending' => ''],
    'expired challenge' => ['pending' => ['expires' => time() - 1] + $p],
    'different challenge' => ['signed_for' => ['challenge' => base64_encode(random_bytes(32))]],
    'subdomain origin' => ['origin' => 'https://a.billing.example'],
    'lookalike origin' => ['origin' => 'https://evilbilling.example'],
    'http origin' => ['origin' => 'http://billing.example'],
    'no user verification' => ['flags' => UP],
    'no user presence' => ['flags' => UV],
    'wrong RP' => ['rp' => 'evil.example'],
    'wrong type' => ['type' => 'webauthn.create'],
    'bad signature' => ['signature' => random_bytes(70)],
    'other user handle' => ['handle' => '8'],
    'counter replay' => ['count' => 3, 'passkey' => (object) (['sign_count' => 3] + (array) $passkey)],
];
foreach ($bad as $label => $o) check("sign in: $label refused", refused(function () use ($login, $o) { $login($o); }));

// Who may sign in where
class Fake { private $f; public function __construct(array $f) { $this->f = $f; } public function __call($n, $a) { return $this->f[$n](...$a); } }
function access($client_status, $staff_status, $groups = [1], $client_company = 1) {
    return new PasskeyAccess(
        new Fake(['get' => function ($id) { return $id == 7 ? (object) ['id' => 7] : false; }]),
        new Fake(['getByUserId' => function () use ($client_status) { return $client_status ? (object) ['id' => 3, 'status' => $client_status, 'client_group_id' => 1] : false; }]),
        new Fake(['get' => function () use ($client_company) { return (object) ['company_id' => $client_company]; }]),
        new Fake(['getByUserId' => function () use ($staff_status) { return $staff_status ? (object) ['id' => 2, 'status' => $staff_status] : false; }]),
        new Fake(['getUsersGroups' => function () use ($groups) { return array_map(function ($g) { return (object) ['company_id' => $g]; }, $groups); }])
    );
}
check('active client', access('active', null)->sessionFor(7, 'client', 1) === ['blesta_id' => 7, 'blesta_company_id' => 1, 'blesta_client_id' => 3]);
check('inactive client refused', access('inactive', null)->sessionFor(7, 'client', 1) === false);
check('client of another company refused', access('active', null, [], 2)->sessionFor(7, 'client', 1) === false);
check('client cannot enter admin', access('active', null)->sessionFor(7, 'admin', 1) === false);
check('unknown portal refused', access('active', 'active')->sessionFor(7, 'billing', 1) === false);
check('staff cannot enter client portal', access(null, 'active')->sessionFor(7, 'client', 1) === false);
check('active staff', access(null, 'active')->sessionFor(7, 'admin', 1) === ['blesta_id' => 7, 'blesta_company_id' => 1, 'blesta_staff_id' => 2]);
check('inactive staff refused', access(null, 'inactive')->sessionFor(7, 'admin', 1) === false);
check('staff without a group refused', access(null, 'active', [])->sessionFor(7, 'admin', 1) === false);
check('deleted user refused', access('active', 'active')->sessionFor(9, 'admin', 1) === false);

// Ceremony: more refusals, and the RP ID
[, $reg2] = $c->registrationOptions(7, 'alice', []);
check('registration: wrong origin refused', refused(function () use ($c, $reg2) { $c->verifyRegistration($reg2, 7, client('webauthn.create', $reg2, 'https://evil.example'), attestation(UP | UV)); }));
check('registration: assertion type refused', refused(function () use ($c, $reg2) { $c->verifyRegistration($reg2, 7, client('webauthn.get', $reg2), attestation(UP | UV)); }));
check('registration: expired challenge refused', refused(function () use ($c, $reg2) { $old = ['expires' => time() - 1] + $reg2; $c->verifyRegistration($old, 7, client('webauthn.create', $old), attestation(UP | UV)); }));
check('registration: challenge from another ceremony refused', refused(function () use ($c, $reg, $reg2) { $c->verifyRegistration($reg2, 7, client('webauthn.create', $reg), attestation(UP | UV)); }));
check('sign in: unusable stored key refused', refused(function () use ($login, $passkey) { $login(['passkey' => (object) (['public_key' => 'not a key'] + (array) $passkey)]); }));
[, $l1] = $c->loginOptions('client');
[, $l2] = $c->loginOptions('client');
check('every challenge is new', $l1['challenge'] !== $l2['challenge'] && $reg['challenge'] !== $reg2['challenge'] && strlen(base64_decode($l1['challenge'])) === 32);
check('RP ID is the lower-cased hostname', (new PasskeyCeremony('Billing.Example', 'T'))->rpId() === 'billing.example');

// The flows, end to end, with fakes for Blesta's models and session
class FakeSession {
    public $data = []; public $regenerated = 0;
    public function read($k) { return $this->data[$k] ?? ''; }
    public function write($k, $v) { $this->data[$k] = $v; }
    public function clear($k = null) { if ($k === null) { $this->data = []; } else { unset($this->data[$k]); } }
    public function clearSessionCookie() { $this->regenerated++; }
}
class MemoryCredentials {
    public $rows = []; private $next = 1;
    public function getByCredentialId($id, $rp) { foreach ($this->rows as $r) { if ($r->raw === $id && $r->rp_id === $rp) return $r; } return false; }
    public function getAll($user, $rp) { return array_values(array_filter($this->rows, function ($r) use ($user, $rp) { return $r->user_id == $user && $r->rp_id === $rp; })); }
    public function add($user, $rp, array $c, $name) {
        $this->rows[$this->next] = (object) ['id' => $this->next, 'user_id' => $user, 'rp_id' => $rp, 'raw' => $c['credential_id'],
            'credential_id' => base64_encode($c['credential_id']), 'public_key' => $c['public_key'], 'sign_count' => $c['sign_count'], 'name' => $name, 'used' => 0];
        $this->next++;
    }
    public function used($id, $count) { $this->rows[$id]->sign_count = $count; $this->rows[$id]->used++; }
    public function delete($id, $user) { if (isset($this->rows[$id]) && $this->rows[$id]->user_id == $user) unset($this->rows[$id]); }
}
class FakeUsers {
    public $throttled = false; public $calls = [];
    public function validateUserLoginAttempts($id, $ip) { $this->calls[] = 'attempts'; return !$this->throttled; }
    public function auth($username, array $vars) { $this->calls[] = 'auth'; return $vars['password'] === 'right'; }
    public function validateOtp($otp, $user) { $this->calls[] = 'otp'; return $otp === '123456'; }
}
function flow($client_status = 'active', $staff_status = null) {
    $f = (object) ['session' => new FakeSession(), 'creds' => new MemoryCredentials(), 'users' => new FakeUsers(), 'log' => []];
    $f->service = new PasskeyService(new PasskeyCeremony('billing.example', 'Test'), $f->creds, $f->users,
        access($client_status, $staff_status), $f->session, function ($user, $result) use ($f) { $f->log[] = "$user $result"; });
    return $f;
}
$alice = (object) ['id' => 7, 'username' => 'alice', 'two_factor_mode' => 'none'];
$alice_otp = (object) (['two_factor_mode' => 'totp'] + (array) $alice);
function enrol($f, $user, $password = 'right', $otp = null, $as = 7) {
    $options = $f->service->registrationOptions($user, $password, $otp, '192.0.2.1');
    $pending = $f->session->data['passkeys_register'] ?? ['challenge' => base64_encode(random_bytes(32))];
    $stored = $f->service->register($as, ['client_data' => client('webauthn.create', $pending), 'attestation' => attestation(UP | UV)], " Lap\x00top\n", 'Passkey');
    return [$options, $stored];
}
function assertion($f, $portal = 'client', array $o = []) {
    $f->service->loginOptions($portal);
    $pending = $f->session->data['passkeys_login'] ?? ['challenge' => base64_encode(random_bytes(32))];
    $client = client('webauthn.get', $pending, $o['origin'] ?? 'https://billing.example');
    $auth = auth_data(UP | UV, 0);
    return ['id' => $o['id'] ?? $GLOBALS['cred_id'], 'client_data' => $client, 'authenticator_data' => $auth,
        'signature' => $o['signature'] ?? sign($auth, $client), 'user_handle' => '7'];
}

// Registration
$f = flow();
[$options, $added] = enrol($f, $alice);
check('register: passkey stored', $added && count($f->creds->rows) === 1 && isset($options['options']));
check('register: name cleaned', reset($f->creds->rows)->name === 'Lap top');
check('register: challenge removed after use', !isset($f->session->data['passkeys_register']));
$again = $f->service->registrationOptions($alice, 'right', null, '192.0.2.1');
check('register: existing passkeys excluded from a new one', count($again['options']->publicKey->excludeCredentials) === 1);
[, $added] = enrol($f, $alice);
check('register: the same authenticator twice refused', !$added && count($f->creds->rows) === 1);
$f = flow();
[, $added] = enrol($f, $alice_otp, 'right', '123456');
check('register: with password and one-time code', $added);

foreach ([
    'wrong password' => [$alice, 'wrong', null],
    'empty password' => [$alice, '', null],
    'password as an array' => [$alice, ['right'], null],
    'one-time code missing' => [$alice_otp, 'right', null],
    'one-time code wrong' => [$alice_otp, 'right', '000000'],
    'one-time code as an array' => [$alice_otp, 'right', ['123456']],
] as $label => [$user, $password, $otp]) {
    $f = flow();
    $result = $f->service->registrationOptions($user, $password, $otp, '192.0.2.1');
    check("register: $label refused and counted", ($result['error'] ?? '') === 'credentials'
        && !isset($f->session->data['passkeys_register']) && $f->log === ['7 failure']);
}
$f = flow();
$f->users->throttled = true;
$result = $f->service->registrationOptions($alice, 'right', null, '192.0.2.1');
check('register: locked out user refused before the password is checked', ($result['error'] ?? '') === 'attempts' && !in_array('auth', $f->users->calls));
$f = flow();
check('register: without a challenge refused', !$f->service->register(7, ['client_data' => '{}', 'attestation' => ''], 'x', 'P') && !$f->creds->rows);
[, $added] = enrol($f, $alice, 'right', null, 8);
check('register: challenge issued to another user refused', !$added && !$f->creds->rows);
$f = flow();
$f->service->registrationOptions($alice, 'right', null, '192.0.2.1');
$pending = $f->session->data['passkeys_register'];
$response = ['client_data' => client('webauthn.create', $pending), 'attestation' => attestation(UP | UV)];
$f->service->register(7, $response, 'a', 'P');
check('register: replayed response refused', !$f->service->register(7, $response, 'a', 'P') && count($f->creds->rows) === 1);
$id = array_key_first($f->creds->rows);
$f->service->delete($id, 8);
check("delete: another user's passkey kept", count($f->creds->rows) === 1);
$f->service->delete($id, 7);
check('delete: own passkey removed', !$f->creds->rows);

// Sign in
$f = flow();
enrol($f, $alice);
$f->session->data = ['blesta_forward_to' => '/client/invoices/', 'blesta_staff_id' => 2, 'blesta_step_up' => 9, 'blesta_auth' => 7];
$result = $f->service->login(assertion($f), '192.0.2.1', 1);
check('sign in: client signed in', $result === ['user_id' => 7, 'portal' => 'client', 'forward_to' => '/client/invoices/']);
check('sign in: session holds the client and nothing else privileged', $f->session->data === ['blesta_id' => 7, 'blesta_company_id' => 1, 'blesta_client_id' => 3, 'ip' => '192.0.2.1']);
check('sign in: session ID regenerated', $f->session->regenerated === 1);
check('sign in: success logged and use recorded', $f->log === ['7 success'] && reset($f->creds->rows)->used === 1);

$f = flow(null, 'active');
enrol($f, $alice);
$result = $f->service->login(assertion($f, 'admin'), '192.0.2.1', 1);
check('sign in: staff signed in to the admin portal', ($result['portal'] ?? '') === 'admin' && $f->session->data['blesta_staff_id'] === 2);

$f = flow();
enrol($f, $alice);
check('sign in: unknown portal gets no challenge', $f->service->loginOptions('staff') === null && !isset($f->session->data['passkeys_login']));
$f->users->calls = [];
check('sign in: without a challenge refused, nothing looked up', $f->service->login(assertion($f, 'staff'), 'ip', 1) === null && !$f->users->calls && !$f->log);
$response = assertion($f);
$f->service->login($response, 'ip', 1);
$f->session->data = [];
check('sign in: replayed response refused', $f->service->login($response, 'ip', 1) === null && !isset($f->session->data['blesta_id']));

$cases = [
    'unknown passkey' => [['id' => random_bytes(32)], false],
    'bad signature' => [['signature' => random_bytes(72)], true],
    'other origin' => [['origin' => 'https://evil.example'], true],
];
foreach ($cases as $label => [$o, $counted]) {
    $f = flow();
    enrol($f, $alice);
    $result = $f->service->login(assertion($f, 'client', $o), 'ip', 1);
    check("sign in: $label refused" . ($counted ? ' and counted' : ''), $result === null && !isset($f->session->data['blesta_id'])
        && $f->log === ($counted ? ['7 failure'] : []));
}
$f = flow();
enrol($f, $alice);
$f->users->throttled = true;
check('sign in: locked out user refused without checking the signature', $f->service->login(assertion($f), 'ip', 1) === null && !$f->log);
$f = flow();
enrol($f, $alice);
$elsewhere = flow();
$response = assertion($elsewhere);
$f->service->loginOptions('client');
check("sign in: response to another session's challenge refused", $f->service->login($response, 'ip', 1) === null && $f->log === ['7 failure']);
$f = flow('active', null);
enrol($f, $alice);
check('sign in: client passkey at the admin portal refused', $f->service->login(assertion($f, 'admin'), 'ip', 1) === null
    && !isset($f->session->data['blesta_id']) && !in_array('7 success', $f->log));
$f = flow('inactive', null);
enrol($f, $alice);
check('sign in: suspended client refused', $f->service->login(assertion($f), 'ip', 1) === null && !isset($f->session->data['blesta_id']));

// Step up (the admin portal's superuser mode)
[$up_args, $up_pending] = $c->stepUpOptions(7, [$cred_id]);
check('step up: challenge names only the given passkeys', count($up_args->publicKey->allowCredentials) === 1
    && $up_args->publicKey->allowCredentials[0]->id->getBinaryString() === $cred_id && $up_pending['user_id'] === 7);
check('step up: user verification required', $up_args->publicKey->userVerification === 'required');
function step_up_response($f, array $o = []) {
    $pending = $f->session->data['passkeys_step_up'] ?? ['challenge' => base64_encode(random_bytes(32))];
    $client = client('webauthn.get', $pending, $o['origin'] ?? 'https://billing.example');
    $auth = auth_data($o['flags'] ?? (UP | UV), 0);
    return ['id' => $o['id'] ?? $GLOBALS['cred_id'], 'client_data' => $client, 'authenticator_data' => $auth,
        'signature' => $o['signature'] ?? sign($auth, $client), 'user_handle' => $o['handle'] ?? '7'];
}
$f = flow(null, 'active');
enrol($f, $alice);
$f->session->data = ['blesta_id' => 7, 'blesta_staff_id' => 2];
$f->log = [];
check('step up: challenge issued', isset($f->service->stepUpOptions(7)->publicKey) && $f->session->data['passkeys_step_up']['user_id'] === 7);
$response = step_up_response($f);
$before = time();
check('step up: own passkey accepted', $f->service->stepUp(7, $response, 'ip', 1800) === null);
check('step up: access opened for the session lifetime', ($f->session->data['blesta_step_up'] ?? 0) >= $before + 1800
    && $f->session->data['blesta_step_up'] <= time() + 1800);
check('step up: challenge removed, use recorded, nothing logged as a sign in',
    !isset($f->session->data['passkeys_step_up']) && reset($f->creds->rows)->used === 1 && $f->log === []);
check('step up: signed in session otherwise untouched', $f->session->data['blesta_staff_id'] === 2 && $f->session->regenerated === 0);
unset($f->session->data['blesta_step_up']);
check('step up: replayed response refused', $f->service->stepUp(7, $response, 'ip', 1800) === 'failed' && !isset($f->session->data['blesta_step_up']));

$f = flow(null, 'active');
check('step up: no challenge for a user without passkeys', $f->service->stepUpOptions(7) === null && !isset($f->session->data['passkeys_step_up']));

$step_up_cases = [
    'bad signature' => [['signature' => random_bytes(72)], true],
    'other origin' => [['origin' => 'https://evil.example'], true],
    'no user verification' => [['flags' => UP], true],
    'unknown passkey' => [['id' => random_bytes(32)], true],
];
foreach ($step_up_cases as $label => [$o, $counted]) {
    $f = flow(null, 'active');
    enrol($f, $alice);
    $f->log = [];
    $f->service->stepUpOptions(7);
    $result = $f->service->stepUp(7, step_up_response($f, $o), 'ip', 1800);
    check("step up: $label refused and counted", $result === 'failed' && !isset($f->session->data['blesta_step_up']) && $f->log === ['7 failure']);
}

// Bob (user 8) is signed in; alice's passkey must not open step up for him
$f = flow(null, 'active');
enrol($f, $alice);
$f->creds->add(8, 'billing.example', ['credential_id' => random_bytes(32), 'public_key' => 'x', 'sign_count' => 0], 'Bob');
$f->log = [];
$f->service->stepUpOptions(8);
check("step up: another user's passkey refused and counted", $f->service->stepUp(8, step_up_response($f, ['handle' => '']), 'ip', 1800) === 'failed'
    && !isset($f->session->data['blesta_step_up']) && $f->log === ['8 failure']);
$f->service->stepUpOptions(7);
check('step up: challenge issued to another user refused', $f->service->stepUp(8, step_up_response($f), 'ip', 1800) === 'failed'
    && !isset($f->session->data['blesta_step_up']));

$f = flow(null, 'active');
enrol($f, $alice);
$f->log = [];
$f->service->stepUpOptions(7);
$f->users->throttled = true;
check('step up: locked out user refused without checking the signature', $f->service->stepUp(7, step_up_response($f), 'ip', 1800) === 'attempts'
    && !isset($f->session->data['blesta_step_up']) && !$f->log && reset($f->creds->rows)->used === 0);

$f = flow(null, 'active');
enrol($f, $alice);
$f->users->calls = [];
check('step up: without a challenge refused, nothing looked up', $f->service->stepUp(7, step_up_response($f), 'ip', 1800) === 'failed'
    && !$f->users->calls && !isset($f->session->data['blesta_step_up']));
check('step up: a sign in challenge cannot be used', $f->service->stepUp(7, assertion($f, 'admin'), 'ip', 1800) === 'failed'
    && !isset($f->session->data['blesta_step_up']));
$f->service->stepUpOptions(7);
check('step up: its challenge cannot sign in', $f->service->login(step_up_response($f), 'ip', 1) === null && !isset($f->session->data['blesta_id']));

// Random input never signs anyone in, and never escapes as an error
set_error_handler(function ($no, $msg) { throw new ErrorException($msg, 0, $no); });
$f = flow();
enrol($f, $alice);
$escaped = 0; $signed_in = 0; $stepped_up = 0;
for ($i = 0; $i < 300; $i++) {
    $junk = function () { $n = random_int(0, 300); return $n ? random_bytes($n) : ''; };
    $response = ['id' => $i % 3 ? $GLOBALS['cred_id'] : $junk(), 'client_data' => $i % 2 ? $junk() : json_encode(['type' => 'webauthn.get', 'challenge' => b64u($junk()), 'origin' => 'https://billing.example']),
        'authenticator_data' => $i % 5 ? $junk() : auth_data(UP | UV, 0), 'signature' => $junk(), 'user_handle' => $i % 7 ? '7' : [$junk()]];
    $f->service->loginOptions('client');
    try { $signed_in += $f->service->login($response, 'ip', 1) === null ? 0 : 1; } catch (Throwable $e) { $escaped++; }
    try { $f->service->registrationOptions($alice, 'right', null, 'ip'); $f->service->register(7, ['client_data' => $junk(), 'attestation' => $junk()], $junk(), 'P'); } catch (Throwable $e) { $escaped++; }
    $f->service->stepUpOptions(7);
    try { $stepped_up += $f->service->stepUp(7, $response, 'ip', 60) === null ? 1 : 0; } catch (Throwable $e) { $escaped++; }
}
restore_error_handler();
check('fuzz: 300 random sign ins refused', $signed_in === 0 && !isset($f->session->data['blesta_id']));
check('fuzz: 300 random step ups refused', $stepped_up === 0 && !isset($f->session->data['blesta_step_up']));
check('fuzz: no error escaped', $escaped === 0);
check('fuzz: no passkey stored from random input', count($f->creds->rows) === 1);

// Where sign in may send you
foreach ([
    ['/admin/clients/view/3/', '/admin/clients/view/3/'],
    ['/admin/clients/?q=a#b', '/admin/clients/?q=a#b'],
    ['', '/admin/'], [null, '/admin/'], [['/admin/x'], '/admin/'],
    ['https://evil.example/admin/', '/admin/'], ['//evil.example/admin/', '/admin/'],
    ['/admin//evil.example', '/admin/'], ['/admin\\evil.example', '/admin/'], ["/admin/\t/x", '/admin/'],
    ['/client/invoices/', '/admin/'], ['/administrator/', '/admin/'], ['/admin/../client/', '/admin/'],
    ['/admin/%2e%2e/client/', '/admin/'], ['javascript:alert(1)//admin/', '/admin/'], ['admin/x', '/admin/'],
] as [$saved, $expected]) {
    check('forward to ' . json_encode($saved) . ' gives ' . $expected, PasskeyService::forwardTo($saved, '/admin/') === $expected);
}
check('forward within an absolute base', PasskeyService::forwardTo('/admin/x/', 'https://billing.example/admin/') === '/admin/x/');
foreach ([[" Work laptop ", 'Work laptop'], ["a\u{202E}b\x07", 'a b'], ['', 'D'], ["\n\t", 'D'], [str_repeat('é', 80), str_repeat('é', 64)], [['x'], 'D'], ["\xff\xfe", 'D']] as [$in, $out]) {
    check('name ' . json_encode(is_string($in) ? mb_convert_encoding($in, 'UTF-8', 'UTF-8') : $in) . ' cleaned', PasskeyService::cleanName($in, 'D') === $out);
}

// The table and queries, with Blesta's own database library on a real MariaDB
require getenv('VENDORS') . '/autoload.php';
class Plugin { public $Input; public $Record; public $Users; public $Clients; public $PasskeysCredentials; public $Actions; }
class AppModel { public $Record; }
class Loader {
    public static function loadComponents($o, $c) { $o->Record = $GLOBALS['record']; }
    public static function loadModels($o, $m) {
        $o->Users = new Fake(['get' => function () { return (object) ['two_factor_mode' => 'totp']; }]);
        $o->Clients = new Fake(['getByUserId' => function ($id) { return $id == 7 ? (object) ['id' => 3] : false; }]);
        $o->Actions = $GLOBALS['actions'] ?? null;
        if (!empty($GLOBALS['real_credentials'])) {
            $o->PasskeysCredentials = $GLOBALS['real_credentials'];
            return;
        }
        $o->PasskeysCredentials = new Fake(['getAll' => function () {
            return !empty($GLOBALS['no_passkeys']) ? [] : [(object) ['id' => '4', 'name' => '</script><b>', 'date_added' => '2026-01-02 03:04:05', 'date_last_used' => null]];
        }]);
    }
}
$GLOBALS['record'] = new \Minphp\Record\Record(['driver' => 'mysql', 'host' => getenv('DB_HOST'), 'database' => 'test', 'user' => getenv('DB_USER') ?: 'root', 'pass' => getenv('DB_PASS') ?: 'test', 'options' => []]);
$GLOBALS['record']->setFetchMode(PDO::FETCH_OBJ);
require $root . '/passkeys_plugin.php';
require $root . '/models/passkeys_credentials.php';
(new ReflectionClass('PasskeysPlugin'))->newInstanceWithoutConstructor()->install(1);
$m = new PasskeysCredentials();
$m->Record = $GLOBALS['record'];
$m->add(7, 'billing.example', $stored, 'Laptop');
$row = $m->getByCredentialId($cred_id, 'billing.example');
check('stored and found', $row && $row->user_id == 7 && base64_decode($row->credential_id) === $cred_id && $row->public_key === $stored['public_key']);
check('not found for another RP', !$m->getByCredentialId($cred_id, 'other.example'));
$m->used($row->id, 9);
check('use recorded', $m->getAll(7, 'billing.example')[0]->sign_count == 9);
$m->delete($row->id, 8);
check("another user cannot delete it", count($m->getAll(7, 'billing.example')) === 1);
$m->delete($row->id, 7);
check('owner can delete it', count($m->getAll(7, 'billing.example')) === 0);

// Plugin hooks: deleting a user, and the upgrade from 1.0
eval('namespace Blesta\Core\Util\Events\Common; interface EventInterface {}');
class Event implements \Blesta\Core\Util\Events\Common\EventInterface {
    private $params; private $value = [];
    public function __construct(array $params) { $this->params = $params; }
    public function getParams() { return $this->params; }
    public function getReturnValue() { return $this->value; }
    public function setReturnValue($value) { $this->value = $value; }
}
$hooks = (new ReflectionClass('PasskeysPlugin'))->newInstanceWithoutConstructor();
$GLOBALS['real_credentials'] = $m;
$m->add(7, 'billing.example', $stored, 'Seven');
$m->add(8, 'billing.example', ['credential_id' => random_bytes(32)] + $stored, 'Eight');
$hooks->deleteUserPasskeys(new Event([]));
check('user deletion without a user ID removes nothing', count($m->getAll(7, 'billing.example')) === 1);
$hooks->deleteUserPasskeys(new Event(['user_id' => 7]));
check("a deleted user's passkeys are removed", count($m->getAll(7, 'billing.example')) === 0);
check("other users' passkeys are kept", count($m->getAll(8, 'billing.example')) === 1);
unset($GLOBALS['real_credentials']);
$GLOBALS['actions'] = new class { public $deleted = []; public function delete($id) { $this->deleted[] = $id; } };
$hooks->upgrade('1.0.0', 18);
check('upgrade from 1.0 removes its menu links', $GLOBALS['actions']->deleted === [18]);
$GLOBALS['actions']->deleted = [];
$hooks->upgrade('1.1.0', 18);
check('later upgrades leave menu links alone', $GLOBALS['actions']->deleted === []);
$hooks->Input = new class { public $errors; public function setErrors($e) { $this->errors = $e; } };
$database = $GLOBALS['record'];
$GLOBALS['record'] = new class { public function __call($name, $args) { throw new Exception('database unavailable'); } };
$hooks->install(1);
$GLOBALS['record'] = $database;
check('install reports a table that cannot be created', ($hooks->Input->errors['db']['create'] ?? '') === 'database unavailable');
(new ReflectionClass('PasskeysPlugin'))->newInstanceWithoutConstructor()->uninstall(1, true);
check('uninstall drops the table', !$GLOBALS['record']->query("SHOW TABLES LIKE 'passkeys'")->fetch());

// Which pages get the script, and for whom
class Configure { public static function get($k) { return ['Route.admin' => 'admin', 'Route.client' => 'client', 'Blesta.company' => (object) ['hostname' => 'billing.example']][$k]; } }
class Language { public static function _($k) { return $k; } }
define('WEBDIR', '/');
define('DS', '/');
$plugin = (new ReflectionClass('PasskeysPlugin'))->newInstanceWithoutConstructor();
$page = function ($controller, $action, array $session, $in_plugin = null) use ($plugin) {
    $_SESSION = $session;
    $event = new Event(['controller' => $controller, 'action' => $action, 'plugin' => $in_plugin]);
    $plugin->addToPage($event);
    return $event->getReturnValue()['body_end'][0] ?? null;
};
$staff = ['blesta_id' => 7, 'blesta_staff_id' => 2];
$client = ['blesta_id' => 7, 'blesta_client_id' => 3];
check('login pages get the button', $page('admin_login', null, []) && $page('client_login', 'index', []));
check('staff account form gets setup', strpos((string) $page('admin_myinfo', null, $staff), '"mode":"settings","portal":"admin"') !== false);
check('client account form gets setup', strpos((string) $page('client_main', 'edit', $client), '"mode":"settings","portal":"client"') !== false);
check('passkey names cannot end the script', substr_count($page('admin_myinfo', null, $staff), '</script>') === 1);
check('nothing when signed out', !$page('admin_myinfo', null, []) && !$page('client_main', 'edit', []));
check('nothing for staff viewing as a client', !$page('client_main', 'edit', ['blesta_id' => 9, 'blesta_staff_id' => 2, 'blesta_client_id' => 3]));
check('client signed in alongside a staff sign in still gets setup', strpos((string) $page('client_main', 'edit', ['blesta_staff_id' => 2] + $client), '"mode":"settings","portal":"client"') !== false);
check("nothing in another client's account", !$page('client_main', 'edit', ['blesta_id' => 7, 'blesta_client_id' => 4]));
check('nothing for a user who is not a client', !$page('client_main', 'edit', ['blesta_id' => 8, 'blesta_client_id' => 3]));
check('nothing on other pages', !$page('client_main', 'index', $client) && !$page('admin_myinfo', 'recent', $staff));
check('nothing on plugin pages', !$page('admin_login', 'index', [], 'other'));
check('superuser page offers a passkey to staff', strpos((string) $page('admin_login', 'up', $staff), '"mode":"stepup","portal":"admin"') !== false
    && strpos($page('admin_login', 'up', $staff), '"url":"\\/admin\\/plugin\\/passkeys\\/admin_main\\/"') !== false);
check('superuser page: nothing when signed out or as a client', !$page('admin_login', 'up', []) && !$page('admin_login', 'up', $client));
$GLOBALS['no_passkeys'] = true;
check('superuser page: nothing for staff without a passkey', !$page('admin_login', 'up', $staff));
check('account form still offers setup to staff without a passkey', (bool) $page('admin_myinfo', null, $staff));
unset($GLOBALS['no_passkeys']);

echo $failures ? "$failures FAILED\n" : "all passed\n";
exit($failures ? 1 : 0);
