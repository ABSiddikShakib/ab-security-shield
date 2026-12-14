<?php
/**
 * Runs on plugin activation.
 *
 * Stores default settings, creates the login attempts,
 * activity log, WAF rate-limit, TOTP replay and WebAuthn
 * tables, and records the version.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Activation handler.
 */
class Activator {

	/**
	 * Activate the plugin.
	 *
	 * @return void
	 */
	public static function activate() {
		Settings::ensure_defaults();
		LoginProtection::ensure_table_if_needed();
		ActivityLog::ensure_table_if_needed();
		WafRateLimit::ensure_table_if_needed();
		TwoFactor::ensure_replay_table_if_needed();
		WebAuthn::ensure_tables_if_needed();
		// Central tables only when a non-standalone role was
		// already chosen (reactivation); fresh installs stay
		// standalone and grow no central tables.
		if ( 'standalone' !== CentralManagement::role() ) {
			CentralManagement::ensure_tables_if_needed();
		}

		update_option( Settings::VERSION_OPTION, ABSS_VERSION, false );
	}
}
