/*
 * AB Security Shield passkeys (WebAuthn), vanilla JS.
 *
 * Login: "Use a passkey" runs the assertion ceremony for the
 * typed username and stores the server's single-use verified
 * token in the hidden form field. The password is still
 * required and submitted with the form as usual; a passkey
 * here satisfies the two-factor check, it does not replace
 * the password.
 *
 * Profile: "Add passkey" runs the registration ceremony
 * (current password required by the server as step-up) and
 * shows recovery codes once when the server issues them.
 */
(function () {
	'use strict';

	var config = window.abssPasskey || {};
	var strings = config.strings || {};

	function base64urlToBuffer(value) {
		var padded = value.replace(/-/g, '+').replace(/_/g, '/');
		while (padded.length % 4 !== 0) {
			padded += '=';
		}
		var binary = window.atob(padded);
		var bytes = new Uint8Array(binary.length);
		for (var i = 0; i < binary.length; i++) {
			bytes[i] = binary.charCodeAt(i);
		}
		return bytes.buffer;
	}

	function bufferToBase64url(buffer) {
		var bytes = new Uint8Array(buffer);
		var binary = '';
		for (var i = 0; i < bytes.length; i++) {
			binary += String.fromCharCode(bytes[i]);
		}
		return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
	}

	function post(action, nonce, fields) {
		var body = new window.FormData();
		body.append('action', action);
		body.append('_wpnonce', nonce || '');
		Object.keys(fields).forEach(function (key) {
			body.append(key, fields[key]);
		});
		return window.fetch(config.ajaxUrl, {
			method: 'POST',
			credentials: 'same-origin',
			body: body
		}).then(function (response) {
			return response.json();
		}).then(function (json) {
			if (!json || json.success !== true) {
				var message = json && json.data && json.data.message
					? json.data.message
					: (strings.failed || 'Passkey verification failed.');
				throw new Error(message);
			}
			return json.data;
		});
	}

	function credentialList(list) {
		return (list || []).map(function (entry) {
			var credential = {
				type: 'public-key',
				id: base64urlToBuffer(entry.id)
			};
			if (entry.transports && entry.transports.length) {
				credential.transports = entry.transports;
			}
			return credential;
		});
	}

	/*
	 * Whether the form carries a CAPTCHA the user (or its
	 * script) still has to satisfy: our built-in question, a
	 * visible Turnstile/hCaptcha/reCAPTCHA v2 widget (or the
	 * response field those widgets inject), or the hidden
	 * reCAPTCHA v3 token field. v3 has no visible widget and
	 * its token is fetched asynchronously and expires after
	 * two minutes, so auto-submitting could send an empty or
	 * stale token; never auto-submit past any of these.
	 */
	function captchaPresent(form) {
		return !!form.querySelector(
			'input[name="abss_captcha_answer"], ' +
			'.cf-turnstile, .h-captcha, .g-recaptcha, ' +
			'[name="cf-turnstile-response"], ' +
			'[name="h-captcha-response"], ' +
			'[name="g-recaptcha-response"], ' +
			'[name="abss_recaptcha_token"]'
		);
	}

	/* ---------------- Login assertion ---------------- */

	function initLoginButton(button) {
		var form = button.closest('form');
		if (!form) {
			return;
		}
		var status = form.querySelector('.abss-passkey-status');
		var tokenField = form.querySelector('input[name="abss_passkey_token"]');

		function setStatus(text) {
			if (status) {
				status.textContent = text;
			}
		}

		button.addEventListener('click', function () {
			if (!window.PublicKeyCredential || !navigator.credentials) {
				setStatus(strings.unsupported || '');
				return;
			}

			var usernameField = form.querySelector('input[name="log"], input[name="username"]');
			var username = usernameField ? usernameField.value.trim() : '';
			if (!username) {
				setStatus(strings.usernameFirst || '');
				if (usernameField) {
					usernameField.focus();
				}
				return;
			}

			button.disabled = true;
			setStatus(strings.waiting || '');

			post('abss_passkey_assert_options', config.assertNonce, { username: username })
				.then(function (options) {
					return navigator.credentials.get({
						publicKey: {
							challenge: base64urlToBuffer(options.challenge),
							rpId: options.rpId,
							timeout: options.timeout,
							userVerification: options.userVerification,
							allowCredentials: credentialList(options.allowCredentials)
						}
					}).then(function (credential) {
						return { options: options, credential: credential };
					});
				})
				.then(function (result) {
					var response = result.credential.response;
					return post('abss_passkey_assert_verify', config.assertNonce, {
						challenge_token: result.options.challenge_token,
						credential_id: bufferToBase64url(result.credential.rawId),
						client_data_json: bufferToBase64url(response.clientDataJSON),
						authenticator_data: bufferToBase64url(response.authenticatorData),
						signature: bufferToBase64url(response.signature),
						user_handle: response.userHandle
							? bufferToBase64url(response.userHandle)
							: ''
					});
				})
				.then(function (data) {
					if (tokenField) {
						tokenField.value = data.verified_token;
					}
					setStatus(strings.verified || '');
					button.disabled = false;

					// Submit straight away when the password is
					// already filled and no CAPTCHA (built-in
					// or external provider) is on the form;
					// otherwise let the user finish the form
					// and submit manually, so a Turnstile /
					// hCaptcha / reCAPTCHA challenge is never
					// skipped or sent half-completed.
					// requestSubmit() (where available) fires
					// submit listeners and validation that a
					// bare form.submit() would bypass.
					var passwordField = form.querySelector('input[name="pwd"], input[name="password"]');
					if (captchaPresent(form)) {
						setStatus(strings.completeCaptcha ||
							'Passkey verified. Complete the CAPTCHA, then sign in.');
					} else if (passwordField && passwordField.value) {
						if (form.requestSubmit) {
							form.requestSubmit();
						} else {
							form.submit();
						}
					} else if (passwordField) {
						passwordField.focus();
					}
				})
				.catch(function (error) {
					button.disabled = false;
					setStatus(error && error.message ? error.message : (strings.failed || ''));
				});
		});
	}

	/* ---------------- Profile registration ---------------- */

	function initRegisterButton(button) {
		var container = button.closest('.abss-passkey-register') || document;
		var status = container.querySelector('.abss-passkey-status');
		var labelField = container.querySelector('.abss-passkey-label');
		var passwordField = container.querySelector('.abss-passkey-password');

		function setStatus(text) {
			if (status) {
				status.textContent = text;
			}
		}

		button.addEventListener('click', function () {
			if (!window.PublicKeyCredential || !navigator.credentials) {
				setStatus(strings.unsupported || '');
				return;
			}

			var password = passwordField ? passwordField.value : '';
			if (!password) {
				setStatus(strings.passwordFirst || '');
				if (passwordField) {
					passwordField.focus();
				}
				return;
			}

			button.disabled = true;
			setStatus(strings.waiting || '');

			post('abss_passkey_register_options', config.registerNonce, {
				current_password: password
			}).then(function (options) {
				return navigator.credentials.create({
					publicKey: {
						challenge: base64urlToBuffer(options.challenge),
						rp: options.rp,
						user: {
							id: base64urlToBuffer(options.user.id),
							name: options.user.name,
							displayName: options.user.displayName
						},
						pubKeyCredParams: options.pubKeyCredParams,
						timeout: options.timeout,
						attestation: options.attestation,
						authenticatorSelection: options.authenticatorSelection,
						excludeCredentials: credentialList(options.excludeCredentials)
					}
				}).then(function (credential) {
					return { options: options, credential: credential };
				});
			}).then(function (result) {
				var response = result.credential.response;
				var transports = typeof response.getTransports === 'function'
					? response.getTransports().join(',')
					: '';
				return post('abss_passkey_register_verify', config.registerNonce, {
					challenge_token: result.options.challenge_token,
					label: labelField ? labelField.value : '',
					client_data_json: bufferToBase64url(response.clientDataJSON),
					attestation_object: bufferToBase64url(response.attestationObject),
					transports: transports
				});
			}).then(function (data) {
				if (passwordField) {
					passwordField.value = '';
				}

				if (data.recovery_codes && data.recovery_codes.length) {
					// Show the codes once, in place; do not reload
					// or they are gone.
					setStatus('');
					var box = document.createElement('div');
					box.className = 'notice notice-warning inline';
					var intro = document.createElement('p');
					var strong = document.createElement('strong');
					strong.textContent = (strings.added || '') + ' ' + (strings.recoveryIntro || '');
					intro.appendChild(strong);
					box.appendChild(intro);
					data.recovery_codes.forEach(function (code) {
						var line = document.createElement('p');
						var codeElement = document.createElement('code');
						codeElement.textContent = code;
						line.appendChild(codeElement);
						box.appendChild(line);
					});
					var reload = document.createElement('p');
					var link = document.createElement('a');
					link.href = window.location.href;
					link.textContent = 'Reload profile';
					reload.appendChild(link);
					box.appendChild(reload);
					if (status && status.parentNode) {
						status.parentNode.insertBefore(box, status.nextSibling);
					}
					button.disabled = false;
					return;
				}

				setStatus(strings.added || '');
				window.location.reload();
			}).catch(function (error) {
				button.disabled = false;
				setStatus(error && error.message ? error.message : (strings.failed || ''));
			});
		});
	}

	document.querySelectorAll('.abss-passkey-button').forEach(initLoginButton);
	document.querySelectorAll('.abss-passkey-register-button').forEach(initRegisterButton);
})();
