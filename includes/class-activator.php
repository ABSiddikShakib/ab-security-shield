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
		// Fresh install = no stored settings yet. Only then
		// does the setup wizard redirect once on the next
		// admin load; reactivating a configured site never
		// interrupts the admin.
		$is_fresh_install = null === get_option( Settings::OPTION_NAME, null );
		Settings::ensure_defaults();
		if ( $is_fresh_install ) {
			SetupWizard::initialize_fresh();
		}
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
