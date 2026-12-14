/*
 * Standalone test: passkey auto-submit must not skip a
 * CAPTCHA (2.3.6). DOM-stubbed, no browser needed.
 * Run: node tests/unit/passkey-captcha-test.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const source = fs.readFileSync(
	path.join(__dirname, '..', '..', 'assets', 'js', 'passkey.js'),
	'utf8'
);

let failures = 0;
function check(label, condition) {
	if (condition) {
		console.log('PASS  ' + label);
	} else {
		failures++;
		console.log('FAIL  ' + label);
	}
}

async function scenario(captchaMarker) {
	const status = { textContent: '' };
	const tokenField = { value: '' };
	const passwordField = { value: 'secret', focus() {} };
	const usernameField = { value: 'alice' };
	let submitted = 0;

	const form = {
		querySelector(selector) {
			if (selector.includes('abss-passkey-status')) {
				return status;
			}
			if (selector.includes('abss_passkey_token')) {
				return tokenField;
			}
			if (selector.includes('name="log"')) {
				return usernameField;
			}
			if (selector.includes('name="pwd"')) {
				return passwordField;
			}
			// Combined CAPTCHA selector list.
			if (captchaMarker && selector.includes(captchaMarker)) {
				return {};
			}
			return null;
		},
		requestSubmit() {
			submitted++;
		},
		submit() {
			submitted++;
		}
	};

	let clickHandler = null;
	const button = {
		disabled: false,
		closest() {
			return form;
		},
		addEventListener(event, handler) {
			if ('click' === event) {
				clickHandler = handler;
			}
		}
	};

	class FakeFormData {
		constructor() {
			this.fields = {};
		}
		append(key, value) {
			this.fields[key] = value;
		}
	}

	const buffer = new Uint8Array([1, 2, 3]).buffer;
	const window = {
		abssPasskey: {
			ajaxUrl: '/wp-admin/admin-ajax.php',
			assertNonce: 'nonce',
			strings: {
				verified: 'Passkey verified.',
				completeCaptcha: 'Passkey verified. Complete the CAPTCHA, then sign in.',
				failed: 'Failed.'
			}
		},
		PublicKeyCredential: function () {},
		FormData: FakeFormData,
		atob: global.atob,
		btoa: global.btoa,
		location: { href: 'https://example.test/wp-login.php', reload() {} },
		fetch(url, options) {
			const action = options.body.fields.action;
			const data = 'abss_passkey_assert_options' === action
				? {
					challenge: 'AQID',
					rpId: 'example.test',
					timeout: 60000,
					userVerification: 'preferred',
					allowCredentials: []
				}
				: { verified_token: 'token-123' };
			return Promise.resolve({
				json: () => Promise.resolve({ success: true, data })
			});
		}
	};

	const document = {
		querySelectorAll(selector) {
			return '.abss-passkey-button' === selector ? [button] : [];
		}
	};

	const navigator = {
		credentials: {
			get: () => Promise.resolve({
				rawId: buffer,
				response: {
					clientDataJSON: buffer,
					authenticatorData: buffer,
					signature: buffer,
					userHandle: null
				}
			})
		}
	};

	vm.runInNewContext(source, { window, document, navigator, console });
	clickHandler();
	// Flush the promise chain.
	for (let i = 0; i < 10; i++) {
		await new Promise((resolve) => setImmediate(resolve));
	}
	return { submitted, status: status.textContent, token: tokenField.value };
}

(async () => {
	let result = await scenario(null);
	check('no CAPTCHA: auto-submits once', 1 === result.submitted);
	check('no CAPTCHA: verified token stored', 'token-123' === result.token);

	const markers = [
		'abss_captcha_answer',
		'.cf-turnstile',
		'.h-captcha',
		'.g-recaptcha',
		'cf-turnstile-response',
		'h-captcha-response',
		'g-recaptcha-response',
		'abss_recaptcha_token'
	];
	for (const marker of markers) {
		result = await scenario(marker);
		check(marker + ': no auto-submit', 0 === result.submitted);
		check(
			marker + ': complete-CAPTCHA hint shown',
			result.status.includes('Complete the CAPTCHA')
		);
		check(marker + ': verified token still stored', 'token-123' === result.token);
	}

	console.log(failures ? '\n' + failures + ' failure(s)' : '\nAll passkey CAPTCHA tests passed.');
	process.exit(failures ? 1 : 0);
})();
