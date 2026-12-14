<?php
/**
 * Runs on plugin activation.
 *
 * Stores default settings, creates the login attempts (Phase 2)
 * and activity log (Phase 4) tables, and records the version.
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

		update_option( Settings::VERSION_OPTION, ABSS_VERSION, false );
	}
}
