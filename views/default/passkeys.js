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

    if (config.mode === 'login') {
        var password = document.querySelector('form input[type="password"]');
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
            post('options', {portal: config.portal}).then(function (result) {
                var options = result.options.publicKey;
                options.challenge = decode(options.challenge);
                return navigator.credentials.get({publicKey: options});
            }).then(function (credential) {
                return post('verify', {
                    id: encode(credential.rawId),
                    client_data: encode(credential.response.clientDataJSON),
                    authenticator_data: encode(credential.response.authenticatorData),
                    signature: encode(credential.response.signature),
                    user_handle: encode(credential.response.userHandle)
                });
            }).then(function (result) {
                window.location.assign(result.redirect);
            }).catch(function (e) {
                error.textContent = message(e);
                button.disabled = false;
            });
        });
        return;
    }

    var form = document.getElementById('passkeys-add');
    var output = form.querySelector('[data-passkey-error]');
    form.addEventListener('submit', function (event) {
        event.preventDefault();
        event.stopImmediatePropagation();
        output.textContent = '';
        var otp = form.querySelector('[name="otp"]');
        post('options', {
            password: form.querySelector('[name="password"]').value,
            otp: otp ? otp.value : ''
        }).then(function (result) {
            var options = result.options.publicKey;
            options.challenge = decode(options.challenge);
            options.user.id = decode(options.user.id);
            options.excludeCredentials.forEach(function (item) { item.id = decode(item.id); });
            return navigator.credentials.create({publicKey: options});
        }).then(function (credential) {
            return post('register', {
                name: form.querySelector('[name="name"]').value,
                client_data: encode(credential.response.clientDataJSON),
                attestation: encode(credential.response.attestationObject)
            });
        }).then(function () {
            window.location.reload();
        }).catch(function (e) {
            output.textContent = message(e);
        });
    });
    document.querySelectorAll('[data-passkey-delete]').forEach(function (button) {
        button.addEventListener('click', function () {
            post('delete', {id: button.getAttribute('data-passkey-delete')}).then(function () {
                window.location.reload();
            });
        });
    });
})();
