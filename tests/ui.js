// The account form behaviour, against a cut-down copy of Blesta's two factor markup.
// npm ci --prefix tests && node tests/ui.js
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const script = fs.readFileSync(__dirname + '/../views/default/passkeys.js', 'utf8');
let failures = 0;
const check = (label, ok) => { console.log((ok ? 'ok   ' : 'FAIL ') + label); failures += ok ? 0 : 1; };
const text = {option: 'Passkey', intro: 'i', added: 'a', last_used: 'u', never: 'n', delete: 'Remove', add: 'Add', name_field: 'N', password: 'P', otp: 'O'};

function load(form, config, {webauthn = true, url = 'https://billing.example/', reply = () => ({error: 'refused'})} = {}) {
    const dom = new JSDOM(`<form><input type="hidden" name="_csrf_token" value="t">${form}</form>`,
        {runScripts: 'outside-only', url, virtualConsole: new VirtualConsole()});
    const w = dom.window;
    if (webauthn) {
        w.PublicKeyCredential = function () {};
    }
    w.sent = [];
    w.fetch = (url, options) => {
        const body = Object.fromEntries(options.body);
        w.sent.push([url, body]);
        return Promise.resolve({json: () => Promise.resolve(reply(url, body))});
    };
    w.blestaPasskeys = config === undefined ? {mode: 'settings', url: '/admin/x/', otp: true, failed: 'f', text,
        passkeys: [{id: 4, name: '<img src=x>', added: 'd', last_used: null}]} : config;
    w.eval(script);
    return w;
}
const names = w => [...new w.FormData(w.document.forms[0]).keys()];

(async () => {
    const w = load('<div class="mb-3"><select id="two_factor_mode" name="two_factor_mode">'
        + '<option value="none">None</option><option value="totp" selected>TOTP</option></select></div>');
    const d = w.document, select = d.querySelector('select'), panel = d.getElementById('passkeys-panel');
    check('list offers Passkey', [...select.options].map(o => o.value).join() === 'none,totp,passkey');
    check('saved mode stays selected', select.value === 'totp' && panel.style.display === 'none');
    select.value = 'passkey';
    select.dispatchEvent(new w.Event('change'));
    check('choosing Passkey shows setup', panel.style.display === '');
    check('names are shown as text', !panel.querySelector('img') && panel.textContent.includes('<img src=x>'));
    check('setup fields are not part of the account form', names(w).join() === '_csrf_token,two_factor_mode');
    d.forms[0].dispatchEvent(new w.Event('submit', {cancelable: true}));
    check('saving the form sends the saved mode, never "passkey"', select.value === 'totp');

    const [name, password, otp] = panel.querySelectorAll('input');
    password.value = 'pw';
    otp.value = '123456';
    const enter = new w.KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true});
    password.dispatchEvent(enter);
    await new Promise(resolve => setTimeout(resolve, 20));
    check('Enter adds a passkey instead of saving the form', enter.defaultPrevented && w.sent[0][0] === '/admin/x/options/');
    check('password, code and token are sent', w.sent[0][1].password === 'pw' && w.sent[0][1].otp === '123456' && w.sent[0][1]._csrf_token === 't');
    check('a refusal is shown', panel.querySelector('[role=alert]').textContent === 'refused');

    const c = load('<div id="two_factor_options" class="collapse"></div>');
    const shown = c.document.getElementById('passkeys-panel');
    check('client form shows the section, outside the collapsed code settings',
        shown && shown.style.display === '' && !c.document.getElementById('two_factor_options').contains(shown));

    const login = {mode: 'login', portal: 'admin', url: '/client/plugin/passkeys/main/', label: 'Sign in with a passkey', failed: 'f'};
    const loginForm = '<input name="username"><input type="password" name="password">';
    const l = load(loginForm, login);
    const button = [...l.document.querySelectorAll('button')].find(b => b.textContent === login.label);
    check('login page gets the button', !!button && button.type === 'button');
    button.click();
    await new Promise(resolve => setTimeout(resolve, 20));
    check('the button asks for a challenge for its portal', l.sent[0][0] === login.url + 'options/' && l.sent[0][1].portal === 'admin');
    check('a refusal is shown on the login page', l.document.querySelector('[role=alert]').textContent === 'refused' && !button.disabled);
    check('no button without a password field', !load('<input name="q">', login).document.querySelector('button'));
    check('no button in browsers without passkeys', !load(loginForm, login, {webauthn: false}).document.querySelector('button'));
    check('nothing without configuration', !load(loginForm, null).document.querySelector('button'));
    check('no setup panel in browsers without passkeys',
        !load('<div class="mb-3"><select id="two_factor_mode"></select></div>', undefined, {webauthn: false}).document.getElementById('passkeys-panel'));
    check('no setup panel where there is no two factor field', !load('<p>other page</p>').document.getElementById('passkeys-panel'));

    // The superuser (step up) page: Blesta asks for the password, or the one-time password
    const stepup = {mode: 'stepup', portal: 'admin', url: '/admin/plugin/passkeys/admin_main/', label: 'Verify with a passkey', failed: 'f'};
    const otpForm = '<input name="otp-1"><input type="hidden" name="stepup_password" id="otp">';
    const passwordForm = '<input type="password" name="password">';
    const stepButton = w => [...w.document.querySelectorAll('button')].find(b => b.textContent === stepup.label);
    check('superuser page with a password gets the button', !!stepButton(load(passwordForm, stepup)));
    const s = load(otpForm, stepup);
    check('superuser page with a one-time password gets the button', !!stepButton(s));
    stepButton(s).click();
    await new Promise(resolve => setTimeout(resolve, 20));
    check('the superuser button asks for a step up challenge', s.sent[0][0] === stepup.url + 'upoptions/'
        && Object.keys(s.sent[0][1]).join() === '_csrf_token' && s.sent[0][1]._csrf_token === 't');
    check('a refusal is shown on the superuser page', s.document.querySelector('[role=alert]').textContent === 'refused' && !stepButton(s).disabled);
    check('no superuser button without the verification form', !stepButton(load('<input name="q">', stepup)));

    const b64 = bytes => Buffer.from(bytes).toString('base64url');
    const ok = load(otpForm, stepup, {
        url: 'https://billing.example/admin/login/up/?uri=%2Fadmin%2Fsettings%2Fcompany%2Fgeneral%2F',
        reply: url => url.endsWith('upoptions/')
            ? {options: {publicKey: {challenge: b64([1, 2, 3]), allowCredentials: [{type: 'public-key', id: b64([9, 8])}]}}}
            : {redirect: '/admin/settings/company/general/'}
    });
    let asked;
    const buffer = bytes => Uint8Array.from(bytes).buffer;
    ok.navigator.credentials = {get: options => {
        asked = options.publicKey;
        return Promise.resolve({rawId: buffer([9, 8]), response: {clientDataJSON: buffer([1]), authenticatorData: buffer([2]),
            signature: buffer([3]), userHandle: buffer([7])}});
    }};
    stepButton(ok).click();
    await new Promise(resolve => setTimeout(resolve, 20));
    check('step up: challenge and allowed passkey IDs decoded for the browser',
        asked && [...asked.challenge].join() === '1,2,3' && [...asked.allowCredentials[0].id].join() === '9,8');
    const verified = ok.sent[1] || [];
    check('step up: the signed challenge is sent with the page to return to', verified[0] === stepup.url + 'up/'
        && verified[1].id === 'CQg=' && verified[1].user_handle === 'Bw==' && verified[1].uri === '/admin/settings/company/general/');

    console.log(failures ? failures + ' FAILED' : 'all passed');
    process.exit(failures ? 1 : 0);
})();
