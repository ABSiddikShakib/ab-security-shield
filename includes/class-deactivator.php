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
	 * Cron hooks used by later phases. Cleared here so deactivating
	 * never leaves orphaned scheduled jobs behind.
	 *
	 * @var string[]
	 */
	const CRON_HOOKS = array(
		'abss_file_integrity_scan',
		'abss_file_integrity_continue',
		'abss_vulnerability_check',
		'abss_prune_activity_log',
		'abss_weekly_report',
	);

	/**
	 * Transients used by later phases.
	 *
	 * @var string[]
	 */
	const TRANSIENTS = array(
		'abss_core_checksums',
		'abss_vulnerability_results',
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

		foreach ( self::TRANSIENTS as $transient ) {
			delete_transient( $transient );
		}
	}
}
