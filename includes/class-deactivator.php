<?php
/**
 * Runs on plugin deactivation.
 *
 * Deactivation stops background work but keeps settings and data,
 * so reactivating restores the previous configuration. Full data
 * removal happens only in uninstall.php.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Deactivation handler.
 */
class Deactivator {

	/**
	 * Cron hooks used by this plugin. Cleared here so deactivating
	 * never leaves orphaned scheduled jobs behind.
	 *
	 * @var string[]
	 */
	const CRON_HOOKS = array(
		'abss_file_integrity_scan',
		'abss_file_integrity_continue',
		'abss_malware_scan',
		'abss_malware_scan_continue',
		'abss_vulnerability_check',
		'abss_prune_activity_log',
		'abss_weekly_report',
		'abss_cf_ranges_update',
	);

	/**
	 * Deactivate the plugin.
	 *
	 * @return void
	 */
	public static function deactivate() {
		foreach ( self::CRON_HOOKS as $hook ) {
			wp_clear_scheduled_hook( $hook );
		}

		// Transients and data are deliberately kept on
		// deactivation (they expire on their own, within 24h);
		// uninstall.php removes them all, including hashed
		// per-IP/per-component names.
	}
}
