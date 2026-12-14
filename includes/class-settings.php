<?php
/**
 * Plugin settings: defaults, retrieval and sanitisation.
 *
 * All settings live in one option (autoload disabled). Every value
 * written through this class is sanitised and range-checked here, so
 * no caller can store an invalid setting.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Settings storage and validation.
 */
class Settings {

	/**
	 * Option name for all plugin settings.
	 */
	const OPTION_NAME = 'abss_settings';

	/**
	 * Option name storing the installed plugin version.
	 */
	const VERSION_OPTION = 'abss_version';

	/**
	 * Safe default settings.
	 *
	 * Risky hardening that can break real sites (XML-RPC, file editor,
	 * application passwords, CSP) defaults to OFF. The vulnerability
	 * check defaults to OFF because it needs the site owner's own API key.
	 *
	 * @return array<string,mixed>
	 */
	public static function defaults() {
		return array(
			// Login protection (Phase 2).
			'login_protection_enabled'           => true,
			'login_max_attempts'                 => 5,
			'login_lockout_minutes'              => 15,
			'login_allowlist'                    => array(),

			// Hardening (Phase 3).
			'hardening_hide_wp_version'          => true,
			'hardening_block_author_enumeration' => true,
			'hardening_restrict_rest_users'      => true,
			'hardening_strong_admin_passwords'   => true,
			'hardening_security_headers'         => true,
			'hardening_frame_options'            => 'sameorigin',
			'hardening_disable_xmlrpc'           => false,
			'hardening_disable_file_editor'      => false,
			'hardening_disable_app_passwords'    => false,
			'hardening_csp_report_only'          => false,

			// File integrity (Phase 5).
			'file_integrity_enabled'             => true,
			'file_integrity_schedule'            => 'daily',

			// Vulnerability check (Phase 6). API key is supplied by the
			// site owner, stored in the WordPress database, never in code.
			'vulnerability_check_enabled'        => false,
			'vulnerability_api_key'              => '',

			// Activity log (Phase 4).
			'activity_log_enabled'               => true,
			'activity_log_retention_days'        => 30,

			// Email alerts (Phase 7).
			'alerts_enabled'                     => true,
			'alerts_email'                       => '',
			'alerts_throttle_minutes'            => 60,

			// Weekly report (Phase 13). On by default like
			// alerts; sent to the alerts recipient above.
			'weekly_report_enabled'              => true,
			'weekly_report_day'                  => 'mon',

			// Login IP & country blocking (Phase 10). Country
			// blocking is off by default: it can lock out real
			// admins travelling or behind a VPN, and (without a
			// Cloudflare country header) sends the login IP to
			// ipapi.co. The blocklist is empty by default.
			'ip_blocklist'                       => array(),
			'country_block_enabled'              => false,
			'blocked_countries'                  => array(),

			// Two-factor authentication (Phase 9). Off by default:
			// enabling adds a code field to the login form.
			'two_factor_enabled'                 => false,
			'two_factor_require_admins'          => false,

			// Web application firewall (Phase 16). On by default
			// in MONITOR mode: matches are counted and logged,
			// nothing is blocked until the owner switches to
			// block mode after reviewing monitor results.
			'waf_enabled'                        => true,
			'waf_mode'                           => 'monitor',
			'waf_rule_sqli'                      => true,
			'waf_rule_xss'                       => true,
			'waf_rule_rce'                       => true,
			'waf_rule_lfi'                       => true,
			'waf_rule_scanner'                   => true,

			// Malware scan (Phase 19). Report-only; weekly by
			// default. Plugin checksums contact WordPress.org
			// with slug+version only; signatures are local.
			'malware_scan_schedule'              => 'weekly',
			'malware_checksums_enabled'          => true,
			'malware_signatures_enabled'         => true,
		);
	}

	/**
	 * All settings, stored values merged over defaults and sanitised.
	 *
	 * @return array<string,mixed>
	 */
	public static function all() {
		$stored = get_option( self::OPTION_NAME, array() );

		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		return self::sanitize( array_merge( self::defaults(), $stored ) );
	}

	/**
	 * Get one setting.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $fallback Returned when the key is unknown.
	 * @return mixed
	 */
	public static function get( $key, $fallback = null ) {
		$settings = self::all();

		return array_key_exists( $key, $settings ) ? $settings[ $key ] : $fallback;
	}

	/**
	 * Update settings. Unknown keys are ignored, known keys sanitised.
	 *
	 * Callers must check capabilities and nonces before calling this.
	 *
	 * @param array<string,mixed> $values Values to merge into current settings.
	 * @return bool Whether the option was updated.
	 */
	public static function update( array $values ) {
		$merged = array_merge( self::all(), $values );

		return update_option( self::OPTION_NAME, self::sanitize( $merged ), false );
	}

	/**
	 * Create the settings option if missing, and fill in any new
	 * default keys without overwriting existing choices. Used on
	 * activation and safe to run on every upgrade.
	 *
	 * @return void
	 */
	public static function ensure_defaults() {
		$stored = get_option( self::OPTION_NAME, null );

		if ( null === $stored || ! is_array( $stored ) ) {
			add_option( self::OPTION_NAME, self::defaults(), '', false );
			return;
		}

		$merged = self::sanitize( array_merge( self::defaults(), $stored ) );

		if ( $merged !== $stored ) {
			update_option( self::OPTION_NAME, $merged, false );
		}
	}

	/**
	 * Reset every setting to the safe defaults.
	 *
	 * Callers must check capabilities and nonces before calling this.
	 *
	 * @return bool Whether the option was updated.
	 */
	public static function reset_defaults() {
		return update_option( self::OPTION_NAME, self::defaults(), false );
	}

	/**
	 * Sanitise a settings array. Only known keys survive.
	 *
	 * @param array<string,mixed> $input Raw settings.
	 * @return array<string,mixed> Sanitised settings with every key present.
	 */
	public static function sanitize( array $input ) {
		$defaults = self::defaults();
		$output   = array();

		$booleans = array(
			'login_protection_enabled',
			'hardening_hide_wp_version',
			'hardening_block_author_enumeration',
			'hardening_restrict_rest_users',
			'hardening_strong_admin_passwords',
			'hardening_security_headers',
			'hardening_disable_xmlrpc',
			'hardening_disable_file_editor',
			'hardening_disable_app_passwords',
			'hardening_csp_report_only',
			'file_integrity_enabled',
			'vulnerability_check_enabled',
			'activity_log_enabled',
			'alerts_enabled',
			'weekly_report_enabled',
			'two_factor_enabled',
			'two_factor_require_admins',
			'country_block_enabled',
			'waf_enabled',
			'waf_rule_sqli',
			'waf_rule_xss',
			'waf_rule_rce',
			'waf_rule_lfi',
			'waf_rule_scanner',
			'malware_checksums_enabled',
			'malware_signatures_enabled',
		);

		foreach ( $booleans as $key ) {
			$output[ $key ] = isset( $input[ $key ] )
				? (bool) $input[ $key ]
				: $defaults[ $key ];
		}

		$output['login_max_attempts']          = self::clamp_int( $input, 'login_max_attempts', 3, 20, $defaults );
		$output['login_lockout_minutes']       = self::clamp_int( $input, 'login_lockout_minutes', 1, 1440, $defaults );
		$output['activity_log_retention_days'] = self::clamp_int( $input, 'activity_log_retention_days', 7, 365, $defaults );
		$output['alerts_throttle_minutes']     = self::clamp_int( $input, 'alerts_throttle_minutes', 5, 1440, $defaults );

		$output['login_allowlist'] = self::sanitize_ip_list(
			isset( $input['login_allowlist'] ) ? $input['login_allowlist'] : array()
		);

		$output['ip_blocklist'] = self::sanitize_ip_cidr_list(
			isset( $input['ip_blocklist'] ) ? $input['ip_blocklist'] : array()
		);

		$output['blocked_countries'] = self::sanitize_country_list(
			isset( $input['blocked_countries'] ) ? $input['blocked_countries'] : array()
		);

		$output['hardening_frame_options'] = self::sanitize_enum(
			$input,
			'hardening_frame_options',
			array( 'sameorigin', 'deny', 'off' ),
			$defaults
		);

		$output['weekly_report_day'] = self::sanitize_enum(
			$input,
			'weekly_report_day',
			array( 'mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun' ),
			$defaults
		);

		$output['waf_mode'] = self::sanitize_enum(
			$input,
			'waf_mode',
			array( 'monitor', 'block' ),
			$defaults
		);

		$output['malware_scan_schedule'] = self::sanitize_enum(
			$input,
			'malware_scan_schedule',
			array( 'off', 'daily', 'weekly' ),
			$defaults
		);

		$output['file_integrity_schedule'] = self::sanitize_enum(
			$input,
			'file_integrity_schedule',
			array( 'twicedaily', 'daily', 'weekly' ),
			$defaults
		);

		$email                  = isset( $input['alerts_email'] ) && is_string( $input['alerts_email'] )
			? sanitize_email( $input['alerts_email'] )
			: '';
		$output['alerts_email'] = is_email( $email ) ? $email : '';

		$output['vulnerability_api_key'] = isset( $input['vulnerability_api_key'] ) && is_string( $input['vulnerability_api_key'] )
			? sanitize_text_field( $input['vulnerability_api_key'] )
			: '';

		// Return in defaults order so stored values compare cleanly.
		return array_merge( $defaults, $output );
	}

	/**
	 * Clamp an integer setting to an allowed range.
	 *
	 * @param array<string,mixed> $input    Raw settings.
	 * @param string              $key      Setting key.
	 * @param int                 $min      Minimum allowed value.
	 * @param int                 $max      Maximum allowed value.
	 * @param array<string,mixed> $defaults Default settings.
	 * @return int
	 */
	private static function clamp_int( array $input, $key, $min, $max, array $defaults ) {
		if ( ! isset( $input[ $key ] ) || ! is_numeric( $input[ $key ] ) ) {
			return $defaults[ $key ];
		}

		return max( $min, min( $max, (int) $input[ $key ] ) );
	}

	/**
	 * Validate an enumerated string setting against an allowlist.
	 *
	 * @param array<string,mixed> $input    Raw settings.
	 * @param string              $key      Setting key.
	 * @param string[]            $allowed  Allowed values.
	 * @param array<string,mixed> $defaults Default settings.
	 * @return string
	 */
	private static function sanitize_enum( array $input, $key, array $allowed, array $defaults ) {
		if ( ! isset( $input[ $key ] ) || ! is_string( $input[ $key ] ) ) {
			return $defaults[ $key ];
		}

		$value = sanitize_key( $input[ $key ] );

		return in_array( $value, $allowed, true ) ? $value : $defaults[ $key ];
	}

	/**
	 * Sanitise a list of IP addresses (IPv4 and IPv6). Invalid entries
	 * and duplicates are removed.
	 *
	 * @param mixed $value Raw value: array of IPs, or newline/comma separated string.
	 * @return string[] Valid, unique IP addresses.
	 */
	private static function sanitize_ip_list( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\s,]+/', $value );
		}

		if ( ! is_array( $value ) ) {
			return array();
		}

		$ips = array();

		foreach ( $value as $candidate ) {
			if ( ! is_string( $candidate ) ) {
				continue;
			}

			$candidate = trim( $candidate );

			if ( '' !== $candidate && false !== filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
				$ips[] = $candidate;
			}
		}

		return array_values( array_unique( $ips ) );
	}

	/**
	 * Sanitise a list of IP addresses and CIDR ranges (IPv4 and
	 * IPv6). Invalid entries and duplicates are removed. A CIDR
	 * prefix must fit the address family: /0-/32 for IPv4,
	 * /0-/128 for IPv6.
	 *
	 * @param mixed $value Raw value: array, or newline/comma separated string.
	 * @return string[] Valid, unique IPs and CIDR ranges.
	 */
	private static function sanitize_ip_cidr_list( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\s,]+/', $value );
		}

		if ( ! is_array( $value ) ) {
			return array();
		}

		$rules = array();

		foreach ( $value as $candidate ) {
			if ( ! is_string( $candidate ) ) {
				continue;
			}

			$candidate = trim( $candidate );

			if ( '' !== $candidate && self::is_valid_ip_or_cidr( $candidate ) ) {
				$rules[] = $candidate;
			}
		}

		return array_values( array_unique( $rules ) );
	}

	/**
	 * Whether a string is a valid IP address or CIDR range.
	 *
	 * @param string $candidate Candidate rule.
	 * @return bool
	 */
	private static function is_valid_ip_or_cidr( $candidate ) {
		if ( false === strpos( $candidate, '/' ) ) {
			return false !== filter_var( $candidate, FILTER_VALIDATE_IP );
		}

		$parts = explode( '/', $candidate );

		if ( 2 !== count( $parts ) || ! ctype_digit( $parts[1] ) ) {
			return false;
		}

		$is_v6 = false !== filter_var( $parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 );
		$is_v4 = false !== filter_var( $parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 );

		if ( ! $is_v4 && ! $is_v6 ) {
			return false;
		}

		$prefix = (int) $parts[1];

		return $prefix >= 0 && $prefix <= ( $is_v6 ? 128 : 32 );
	}

	/**
	 * Sanitise a list of ISO 3166-1 alpha-2 country codes.
	 * Codes are uppercased, format-validated and deduplicated.
	 * Format only: a well-formed code for a non-existent country
	 * simply never matches a detected country.
	 *
	 * @param mixed $value Raw value: array, or comma/space separated string.
	 * @return string[] Valid, unique uppercase country codes.
	 */
	private static function sanitize_country_list( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\s,]+/', $value );
		}

		if ( ! is_array( $value ) ) {
			return array();
		}

		$codes = array();

		foreach ( $value as $candidate ) {
			if ( ! is_string( $candidate ) ) {
				continue;
			}

			$candidate = strtoupper( trim( $candidate ) );

			if ( 1 === preg_match( '/^[A-Z]{2}$/', $candidate ) ) {
				$codes[] = $candidate;
			}
		}

		return array_values( array_unique( $codes ) );
	}
}
