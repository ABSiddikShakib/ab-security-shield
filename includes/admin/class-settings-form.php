<?php
/**
 * Partial settings forms that save through options.php.
 *
 * The Settings API form is all-or-nothing: sanitize_settings()
 * treats an absent checkbox as OFF and an absent list as empty,
 * so a small form posting only one field (for example the WAF
 * mode segmented control on the Firewall tab) would silently
 * switch off every other boolean setting.
 *
 * These helpers therefore post a server-known scope ID (which
 * settings tab, or which partial form) plus the visible fields
 * only. SettingsPage::sanitize_settings() looks the scope up in
 * its server-side scope-to-keys map, merges the submitted
 * fields over the currently stored settings, and ignores every
 * submitted key outside the scope. No other setting is carried
 * in hidden inputs: carrying every value (one hidden input per
 * list entry) could exceed the server max_input_vars limit,
 * after which PHP silently truncates the submission and the
 * missing tail used to sanitise as OFF/empty.
 *
 * As a truncation tripwire, close() emits a sentinel hidden
 * field as the very last control in the form. If PHP truncated
 * the submission at max_input_vars the sentinel is missing and
 * the save is refused with a warning instead of applying a
 * partial form.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Opens/closes a scoped partial settings form.
 */
class SettingsForm {

	/**
	 * Setting keys whose saved value must never be rendered.
	 * Secret fields are rendered masked (blank = keep the
	 * saved secret, Replace toggle / clear checkbox to change
	 * it); no secret is ever carried in a hidden input.
	 *
	 * @var string[]
	 */
	const SECRET_KEYS = array(
		'vulnerability_api_key',
		'bot_captcha_secret_key',
		'waf_rule_feed_secret',
		'threat_signature_feed_secret',
		'threat_hash_feed_secret',
		'threat_ip_feed_secret',
		'threat_report_secret',
	);

	/**
	 * Marker field: this submission came from a settings form
	 * (unchecked checkboxes in scope mean OFF, blank secret
	 * fields in scope mean "keep the saved secret").
	 */
	const FORM_FIELD = '_abss_form';

	/**
	 * Scope field: server-known ID of the tab / partial form
	 * being saved. The server maps it to the exact setting
	 * keys that form may change; a posted key list is never
	 * trusted.
	 */
	const SCOPE_FIELD = '_abss_scope';

	/**
	 * Sentinel field, emitted last by close(). Missing on
	 * save means the submission was truncated (typically
	 * max_input_vars) and must be refused.
	 */
	const SENTINEL_FIELD = '_abss_sentinel';

	/**
	 * Partial (non-settings-tab) forms and the exact setting
	 * keys each one may change: scope ID => keys. Settings
	 * tabs are mapped server-side in SettingsPage from the
	 * field definitions. A new partial form must be added
	 * here, otherwise its save is refused (fail closed)
	 * rather than guessed from posted field names.
	 *
	 * @return array<string,string[]>
	 */
	public static function partial_scopes() {
		return array(
			// Firewall tab: mode segmented control.
			'partial-firewall-mode'  => array( 'waf_enabled', 'waf_mode' ),
			// Firewall tab: custom rules + rate limit card.
			'partial-firewall-rules' => array( 'waf_custom_rules', 'waf_rate_limit_enabled', 'waf_rate_limit_per_minute' ),
			// Bots tab: CAPTCHA provider card.
			'partial-bot-provider'   => array( 'bot_captcha_provider', 'bot_captcha_site_key', 'bot_captcha_secret_key' ),
			// Access > IP & Country form.
			'partial-ip-country'     => array( 'login_allowlist', 'ip_blocklist', 'country_block_enabled', 'blocked_countries', 'trusted_proxy_mode', 'trusted_proxy_cidrs' ),
		);
	}

	/**
	 * Scope ID for a partial form rendering exactly the given
	 * visible keys, or '' when no registered partial scope
	 * matches (the save will then be refused, not guessed).
	 *
	 * @param string[] $visible_keys Keys rendered visibly by the caller.
	 * @return string Scope ID or ''.
	 */
	public static function scope_for_keys( array $visible_keys ) {
		$visible = array_values( array_unique( array_map( 'strval', $visible_keys ) ) );
		sort( $visible );
		foreach ( self::partial_scopes() as $scope => $keys ) {
			$sorted = $keys;
			sort( $sorted );
			if ( $sorted === $visible ) {
				return $scope;
			}
		}
		return '';
	}

	/**
	 * Form field name for a setting key.
	 *
	 * @param string $key Setting key.
	 * @return string Field name, e.g. abss_settings[waf_mode].
	 */
	public static function field_name( $key ) {
		return Settings::OPTION_NAME . '[' . $key . ']';
	}

	/**
	 * Open the form. Only the marker and scope hidden fields
	 * are emitted; the caller renders the visible controls
	 * and must call close() so the sentinel lands last.
	 * Echoes, because settings_fields() echoes.
	 *
	 * @param string[] $visible_keys Keys rendered visibly by the caller.
	 * @param string   $scope        Scope ID; inferred from
	 *                               $visible_keys for registered
	 *                               partial forms when omitted.
	 *                               Settings tabs pass 'tab-<tab>'.
	 * @return void
	 */
	public static function open( array $visible_keys = array(), $scope = '' ) {
		if ( '' === $scope ) {
			$scope = self::scope_for_keys( $visible_keys );
		}
		echo '<form method="post" action="options.php">';
		settings_fields( SettingsPage::GROUP );
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hidden_input() escapes name and value.
		echo self::hidden_input( self::field_name( self::FORM_FIELD ), '1' );
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hidden_input() escapes name and value.
		echo self::hidden_input( self::field_name( self::SCOPE_FIELD ), (string) $scope );
	}

	/**
	 * Close a form opened with open(), emitting the sentinel
	 * as the last control so a max_input_vars-truncated
	 * submission is detectable on save.
	 *
	 * @return void
	 */
	public static function close() {
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hidden_input() escapes name and value.
		echo self::hidden_input( self::field_name( self::SENTINEL_FIELD ), '1' );
		echo '</form>';
	}

	/**
	 * One hidden input.
	 *
	 * @param string $name  Field name.
	 * @param string $value Field value.
	 * @return string Escaped HTML.
	 */
	private static function hidden_input( $name, $value ) {
		return '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '" />';
	}
}
