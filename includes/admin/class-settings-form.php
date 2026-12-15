<?php
/**
 * Partial settings forms that save through options.php.
 *
 * The Settings API form is all-or-nothing: sanitize_settings()
 * treats an absent checkbox as OFF and an absent list as empty,
 * so a small form posting only one field (for example the WAF
 * mode segmented control on the Firewall tab) would silently
 * switch off every other boolean setting. These helpers render
 * the exact same save path as the Settings page — options.php,
 * settings_fields() nonce, the _abss_form marker and the same
 * abss_settings[...] field names — while carrying every other
 * current value in hidden inputs, so submitting changes only
 * the visible controls. Secrets are carried blank, which the
 * sanitiser already defines as "keep the saved secret", so a
 * secret is never echoed into the page. WAF exclusions are
 * omitted entirely, which the sanitiser defines as "keep".
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Opens/closes a carry-all partial settings form.
 */
class SettingsForm {

	/**
	 * Setting keys whose saved value must never be rendered.
	 * Carried blank (= keep) unless the caller excludes the
	 * key and renders its own masked Replace field.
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
	 * Form field name for a setting key.
	 *
	 * @param string $key Setting key.
	 * @return string Field name, e.g. abss_settings[waf_mode].
	 */
	public static function field_name( $key ) {
		return Settings::OPTION_NAME . '[' . $key . ']';
	}

	/**
	 * Open the form and carry every current setting except
	 * the excluded keys (the visible controls) in hidden
	 * inputs. Echoes, because settings_fields() echoes.
	 *
	 * @param string[] $exclude Keys rendered visibly by the caller.
	 * @return void
	 */
	public static function open( array $exclude = array() ) {
		echo '<form method="post" action="options.php">';
		settings_fields( SettingsPage::GROUP );
		echo '<input type="hidden" name="' . esc_attr( self::field_name( '_abss_form' ) ) . '" value="1" />';
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hidden_carry() escapes every name and value.
		echo self::hidden_carry( $exclude );
	}

	/**
	 * Close a form opened with open().
	 *
	 * @return void
	 */
	public static function close() {
		echo '</form>';
	}

	/**
	 * Hidden inputs carrying current settings, minus the
	 * excluded keys. Empty arrays are omitted: the sanitiser
	 * reads an absent list as empty, which is the same value.
	 *
	 * @param string[] $exclude Keys rendered visibly by the caller.
	 * @return string Escaped HTML.
	 */
	public static function hidden_carry( array $exclude = array() ) {
		$html = '';
		foreach ( Settings::all() as $key => $value ) {
			if ( in_array( $key, $exclude, true ) || 'waf_exclusions' === $key ) {
				continue;
			}
			$name = self::field_name( $key );
			if ( in_array( $key, self::SECRET_KEYS, true ) ) {
				$html .= self::hidden_input( $name, '' );
			} elseif ( is_array( $value ) ) {
				$html .= self::hidden_array( $name, $value );
			} elseif ( is_bool( $value ) ) {
				$html .= self::hidden_input( $name, $value ? '1' : '0' );
			} elseif ( is_scalar( $value ) ) {
				$html .= self::hidden_input( $name, (string) $value );
			}
		}
		return $html;
	}

	/**
	 * Hidden inputs for an array value, recursively, using
	 * the same nested field names the Settings page posts
	 * (custom rules, IP/country lists, exclusions).
	 *
	 * @param string $name  Base field name.
	 * @param array  $value Array value.
	 * @return string Escaped HTML.
	 */
	private static function hidden_array( $name, array $value ) {
		$html = '';
		foreach ( $value as $sub_key => $sub_value ) {
			$sub_name = $name . '[' . $sub_key . ']';
			if ( is_array( $sub_value ) ) {
				$html .= self::hidden_array( $sub_name, $sub_value );
			} elseif ( is_bool( $sub_value ) ) {
				$html .= self::hidden_input( $sub_name, $sub_value ? '1' : '0' );
			} elseif ( is_scalar( $sub_value ) ) {
				$html .= self::hidden_input( $sub_name, (string) $sub_value );
			}
		}
		return $html;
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
