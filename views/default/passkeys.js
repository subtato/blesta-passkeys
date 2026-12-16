(function () {
    var config = window.blestaPasskeys;
    if (!config || !window.PublicKeyCredential) {
        return;
    }

    function decode(value) {
        var binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
        return Uint8Array.from(binary, function (c) { return c.charCodeAt(0); });
    }
    function encode(buffer) {
        return buffer ? btoa(String.fromCharCode.apply(null, new Uint8Array(buffer))) : '';
    }
    function post(action, data) {
        var token = document.querySelector('input[name="_csrf_token"]');
        data._csrf_token = token ? token.value : '';
        return fetch(config.url + action + '/', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {'X-Requested-With': 'XMLHttpRequest'},
            body: new URLSearchParams(data)
        }).then(function (response) { return response.json(); }).then(function (result) {
            if (result.error) {
                throw new Error(result.error);
            }
            return result;
        });
    }
    // Server errors carry a message for the user; browser ones (cancelled, timed out) do not
    function message(error) {
        return error.name === 'Error' ? error.message : config.failed;
    }

    // The login page, and the superuser (step up) page, which asks for the password or one-time password
    if (config.mode === 'login' || config.mode === 'stepup') {
        var stepUp = config.mode === 'stepup';
        var password = document.querySelector(stepUp
            ? 'form input[name="password"], form input[name="stepup_password"]' : 'form input[type="password"]');
        if (!password) {
            return;
        }
        var button = document.createElement('button');
        var error = document.createElement('p');
        button.type = 'button';
        button.className = 'btn btn-secondary w-100 mt-2';
        button.textContent = config.label;
        error.className = 'text-danger mt-2';
        error.setAttribute('role', 'alert');
        password.form.appendChild(button);
        password.form.appendChild(error);

        button.addEventListener('click', function () {
            button.disabled = true;
            error.textContent = '';
            post(stepUp ? 'upoptions' : 'options', stepUp ? {} : {portal: config.portal}).then(function (result) {
                var options = result.options.publicKey;
                options.challenge = decode(options.challenge);
                (options.allowCredentials || []).forEach(function (item) { item.id = decode(item.id); });
                return navigator.credentials.get({publicKey: options});
            }).then(function (credential) {
                var response = {
                    id: encode(credential.rawId),
                    client_data: encode(credential.response.clientDataJSON),
                    authenticator_data: encode(credential.response.authenticatorData),
                    signature: encode(credential.response.signature),
                    user_handle: encode(credential.response.userHandle)
                };
                if (stepUp) {
                    // The settings page that asked for verification, as Blesta's own form returns to it
                    response.uri = new URLSearchParams(window.location.search).get('uri') || '';
                }
                return post(stepUp ? 'up' : 'verify', response);
            }).then(function (result) {
                window.location.assign(result.redirect);
            }).catch(function (e) {
                error.textContent = message(e);
                button.disabled = false;
            });
        });
        return;
    }

    var text = config.text;
    var select = document.querySelector('select#two_factor_mode');
    var anchor = select ? select.closest('.mb-3') : document.getElementById('two_factor_options');
    if (!anchor) {
        return;
    }

    // Names are typed by users, so only ever set them as text
    function element(tag, className, content) {
        var node = document.createElement(tag);
        node.className = className;
        if (content) {
            node.textContent = content;
        }
        return node;
    }
    // These inputs have no name, so saving the surrounding account form never sends them
    function field(label, type, autocomplete) {
        var wrapper = element('div', 'mb-3 form-group');
        var input = element('input', 'form-control');
        input.type = type;
        input.autocomplete = autocomplete;
        input.id = 'passkey-' + autocomplete;
        var caption = element('label', 'form-label', label);
        caption.htmlFor = input.id;
        wrapper.append(caption, input);
        panel.appendChild(wrapper);
        return input;
    }
    function reload() {
        sessionStorage.setItem('passkeys-open', '1');
        window.location.reload();
    }

    var panel = element('div', 'mb-3');
    panel.id = 'passkeys-panel';
    panel.appendChild(element('p', '', text.intro));
    config.passkeys.forEach(function (passkey) {
        var row = element('div', 'd-flex align-items-center mb-2');
        var remove = element('button', 'btn btn-sm btn-danger ml-auto ms-auto', text.delete);
        remove.type = 'button';
        remove.addEventListener('click', function () {
            post('delete', {id: passkey.id}).then(reload).catch(function (e) {
                output.textContent = message(e);
            });
        });
        row.append(element('span', '', passkey.name + ' (' + text.added + ' ' + passkey.added + ', '
            + text.last_used + ' ' + (passkey.last_used || text.never) + ')'), remove);
        panel.appendChild(row);
    });
    var name = field(text.name_field, 'text', 'off');
    name.maxLength = 64;
    var password = field(text.password, 'password', 'current-password');
    var otp = config.otp ? field(text.otp, 'text', 'one-time-code') : null;
    var output = element('p', 'text-danger');
    output.setAttribute('role', 'alert');
    var add = element('button', 'btn btn-primary', text.add);
    add.type = 'button';
    panel.append(output, add);
    anchor.after(panel);

    // Enter here means "add the passkey", not "save the account form"
    panel.addEventListener('keydown', function (event) {
        if (event.key === 'Enter' && event.target.tagName === 'INPUT') {
            event.preventDefault();
            add.click();
        }
    });
    add.addEventListener('click', function () {
        output.textContent = '';
        add.disabled = true;
        post('options', {password: password.value, otp: otp ? otp.value : ''}).then(function (result) {
            var options = result.options.publicKey;
            options.challenge = decode(options.challenge);
            options.user.id = decode(options.user.id);
            options.excludeCredentials.forEach(function (item) { item.id = decode(item.id); });
            return navigator.credentials.create({publicKey: options});
        }).then(function (credential) {
            return post('register', {
                name: name.value,
                client_data: encode(credential.response.clientDataJSON),
                attestation: encode(credential.response.attestationObject)
            });
        }).then(reload).catch(function (e) {
            output.textContent = message(e);
            add.disabled = false;
        });
    });

    var reopen = sessionStorage.getItem('passkeys-open');
    sessionStorage.removeItem('passkeys-open');
    if (!select) {
        // The client portal has a checkbox rather than a list: the panel is always shown
        panel.prepend(element('h4', 'mt-1', text.option));
        return;
    }

    // "Passkey" is a view in this list, not a mode Blesta can save: the saved mode is put back on submit
    var saved = select.value;
    var choice = element('option', '', text.option);
    choice.value = 'passkey';
    select.appendChild(choice);
    function show() {
        panel.style.display = select.value === 'passkey' ? '' : 'none';
    }
    select.addEventListener('change', show);
    document.addEventListener('submit', function (event) {
        if (event.target === select.form && select.value === 'passkey') {
            select.value = saved;
        }
    }, true);
    if (reopen) {
        select.value = 'passkey';
        select.dispatchEvent(new Event('change'));
    }
    show();
})();
