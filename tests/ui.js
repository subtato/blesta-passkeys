// The account form behaviour, against a cut-down copy of Blesta's two factor markup.
// npm install --no-save --prefix tests jsdom && node tests/ui.js
const { JSDOM } = require('jsdom');
const fs = require('fs');
const script = fs.readFileSync(__dirname + '/../views/default/passkeys.js', 'utf8');
let failures = 0;
const check = (label, ok) => { console.log((ok ? 'ok   ' : 'FAIL ') + label); failures += ok ? 0 : 1; };
const text = {option: 'Passkey', intro: 'i', added: 'a', last_used: 'u', never: 'n', delete: 'Remove', add: 'Add', name_field: 'N', password: 'P', otp: 'O'};

function load(form) {
    const dom = new JSDOM(`<form><input type="hidden" name="_csrf_token" value="t">${form}</form>`,
        {runScripts: 'outside-only', url: 'https://billing.example/'});
    const w = dom.window;
    w.PublicKeyCredential = function () {};
    w.sent = [];
    w.fetch = (url, options) => {
        w.sent.push([url, Object.fromEntries(options.body)]);
        return Promise.resolve({json: () => Promise.resolve({error: 'refused'})});
    };
    w.blestaPasskeys = {mode: 'settings', url: '/admin/x/', otp: true, failed: 'f', text,
        passkeys: [{id: 4, name: '<img src=x>', added: 'd', last_used: null}]};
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

    console.log(failures ? failures + ' FAILED' : 'all passed');
    process.exit(failures ? 1 : 0);
})();
