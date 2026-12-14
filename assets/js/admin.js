/**
 * AB Security Shield admin behaviour.
 *
 * Progressive enhancement only: the settings page works fully
 * without JavaScript. This adds confirmation dialogs before
 * enabling risky toggles and before resetting settings.
 */
(function () {
	'use strict';

	function confirmChange(element) {
		var message = element.getAttribute('data-confirm');
		return !message || window.confirm(message);
	}

	document.addEventListener('DOMContentLoaded', function () {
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
	});
})();
