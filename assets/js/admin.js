/**
 * AB Security Shield admin behaviour.
 *
 * Progressive enhancement only: every page works fully without
 * JavaScript. This adds confirmation dialogs before enabling
 * risky toggles and before resetting settings, slide-over
 * drawers (focus trap, Esc, aria), and an unsaved-changes save
 * bar on forms that opt in with a [data-abss-save-bar] element.
 */
(function () {
	'use strict';

	function confirmChange(element) {
		var message = element.getAttribute('data-confirm');
		return !message || window.confirm(message);
	}

	function initConfirmations() {
		var riskyToggles = document.querySelectorAll('.abss-risky-toggle');
		riskyToggles.forEach(function (toggle) {
			toggle.addEventListener('change', function () {
				if (toggle.checked && !confirmChange(toggle)) {
					toggle.checked = false;
				}
			});
		});

		var riskySelects = document.querySelectorAll('.abss-risky-select');
		riskySelects.forEach(function (select) {
			var previous = select.value;
			select.addEventListener('change', function () {
				if (select.value === select.getAttribute('data-confirm-value') && !confirmChange(select)) {
					select.value = previous;
				} else {
					previous = select.value;
				}
			});
		});

		var confirmButtons = document.querySelectorAll('.abss-confirm');
		confirmButtons.forEach(function (button) {
			button.addEventListener('click', function (event) {
				if (!confirmChange(button)) {
					event.preventDefault();
				}
			});
		});
	}

	/**
	 * Drawers: buttons carry data-abss-drawer-open="<drawer id>".
	 * Opening moves focus into the drawer, Tab is trapped,
	 * Esc / backdrop / close button dismiss and focus returns
	 * to the opener. The drawer markup stays hidden without JS.
	 */
	function initDrawers() {
		var openDrawer = null;
		var lastOpener = null;

		function focusable(drawer) {
			return drawer.querySelectorAll(
				'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
			);
		}

		function close() {
			if (!openDrawer) {
				return;
			}
			var backdrop = document.querySelector(
				'[data-abss-drawer-backdrop="' + openDrawer.id + '"]'
			);
			openDrawer.hidden = true;
			openDrawer.removeAttribute('data-abss-drawer-open-state');
			if (backdrop) {
				backdrop.hidden = true;
			}
			openDrawer = null;
			if (lastOpener) {
				lastOpener.focus();
				lastOpener = null;
			}
		}

		function open(drawer, opener) {
			close();
			var backdrop = document.querySelector(
				'[data-abss-drawer-backdrop="' + drawer.id + '"]'
			);
			drawer.hidden = false;
			drawer.setAttribute('data-abss-drawer-open-state', 'open');
			if (backdrop) {
				backdrop.hidden = false;
			}
			openDrawer = drawer;
			lastOpener = opener || null;
			var targets = focusable(drawer);
			if (targets.length) {
				targets[0].focus();
			} else {
				drawer.setAttribute('tabindex', '-1');
				drawer.focus();
			}
		}

		document.querySelectorAll('[data-abss-drawer-open]').forEach(function (button) {
			button.addEventListener('click', function () {
				var drawer = document.getElementById(
					button.getAttribute('data-abss-drawer-open')
				);
				if (drawer) {
					open(drawer, button);
				}
			});
		});

		document.querySelectorAll('[data-abss-drawer-close]').forEach(function (button) {
			button.addEventListener('click', close);
		});

		document.querySelectorAll('[data-abss-drawer-backdrop]').forEach(function (backdrop) {
			backdrop.addEventListener('click', close);
		});

		document.addEventListener('keydown', function (event) {
			if (!openDrawer) {
				return;
			}
			if (event.key === 'Escape') {
				event.preventDefault();
				close();
				return;
			}
			if (event.key !== 'Tab') {
				return;
			}
			var targets = focusable(openDrawer);
			if (!targets.length) {
				event.preventDefault();
				return;
			}
			var first = targets[0];
			var last = targets[targets.length - 1];
			if (event.shiftKey && document.activeElement === first) {
				event.preventDefault();
				last.focus();
			} else if (!event.shiftKey && document.activeElement === last) {
				event.preventDefault();
				first.focus();
			}
		});
	}

	/**
	 * Unsaved-state detection: a form containing a hidden
	 * [data-abss-save-bar] reveals it on the first change and
	 * hides it again on submit. Without JS the bar never shows
	 * and the form's own submit button is used as before.
	 */
	function initSaveBars() {
		document.querySelectorAll('[data-abss-save-bar]').forEach(function (bar) {
			var form = bar.closest('form');
			if (!form) {
				return;
			}
			var dirty = false;
			function markDirty() {
				if (!dirty) {
					dirty = true;
					bar.hidden = false;
					form.setAttribute('data-abss-unsaved', '1');
				}
			}
			form.addEventListener('input', markDirty);
			form.addEventListener('change', markDirty);
			form.addEventListener('submit', function () {
				dirty = false;
				bar.hidden = true;
				form.removeAttribute('data-abss-unsaved');
			});
		});
	}

	/**
	 * Segmented controls that confirm one value (for example
	 * WAF Block mode): cancelling reverts to the previous
	 * radio. Without JS the warning text beside the control
	 * still applies and saving works as before.
	 */
	function initSegmentedConfirmations() {
		document
			.querySelectorAll('.abss-segmented[data-abss-confirm-value]')
			.forEach(function (fieldset) {
				var confirmValue = fieldset.getAttribute('data-abss-confirm-value');
				var radios = fieldset.querySelectorAll('input[type="radio"]');
				var previous = null;
				radios.forEach(function (radio) {
					if (radio.checked) {
						previous = radio;
					}
					radio.addEventListener('change', function () {
						if (radio.value === confirmValue && !confirmChange(fieldset)) {
							radio.checked = false;
							if (previous) {
								previous.checked = true;
							}
							return;
						}
						previous = radio;
					});
				});
			});
	}

	/**
	 * Pairing-code countdown: the server renders the correct
	 * remaining time; JS only keeps it ticking and reports
	 * expiry. No action depends on it.
	 */
	function initCountdowns() {
		document.querySelectorAll('[data-abss-countdown]').forEach(function (element) {
			var expires = parseInt(element.getAttribute('data-expires'), 10) * 1000;
			if (!expires) {
				return;
			}
			var timer = window.setInterval(function () {
				var remaining = Math.round((expires - Date.now()) / 1000);
				if (remaining <= 0) {
					window.clearInterval(timer);
					element.textContent =
						'The pairing code has expired. Generate a new one to pair.';
					return;
				}
				var minutes = Math.floor(remaining / 60);
				var seconds = remaining % 60;
				element.textContent =
					'A pairing code is active and expires in ' +
					minutes +
					' min ' +
					(seconds < 10 ? '0' : '') +
					seconds +
					' sec. Add this site on the hub before it expires; the code itself is shown only once, when generated.';
			}, 1000);
		});
	}

	document.addEventListener('DOMContentLoaded', function () {
		initConfirmations();
		initSegmentedConfirmations();
		initCountdowns();
		initDrawers();
		initSaveBars();
	});
})();
