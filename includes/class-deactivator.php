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
		'abss_file_integrity_force',
		'abss_malware_scan',
		'abss_malware_scan_continue',
		'abss_malware_scan_force',
		'abss_vulnerability_check',
		'abss_prune_activity_log',
		'abss_weekly_report',
		'abss_cf_ranges_update',
		'abss_rate_limit_cleanup',
		'abss_waf_rule_feed_update',
		'abss_verify_activity_chain',
		'abss_threat_signature_feed_update',
		'abss_threat_hash_feed_update',
		'abss_threat_ip_feed_update',
		'abss_integrity_watchdog',
		'abss_central_refresh',
		'abss_vulnerable_auto_update',
		'abss_backup_schedule',
	);

	/**
	 * Sites processed per batch on network deactivation,
	 * so a large network never loads every site at once.
	 */
	const SITE_BATCH = 100;

	/**
	 * Deactivate the plugin.
	 *
	 * On network deactivation the cron hooks are cleared on
	 * every subsite (in bounded batches), not just the
	 * current one — otherwise each subsite keeps firing
	 * scheduled jobs for a plugin that no longer runs there.
	 * A per-site deactivation only touches the current site,
	 * where the plugin may still be active elsewhere.
	 *
	 * @param bool $network_wide Whether WordPress is network-deactivating.
	 * @return void
	 */
	public static function deactivate( $network_wide = false ) {
		if ( $network_wide && function_exists( 'is_multisite' ) && is_multisite()
			&& function_exists( 'get_sites' )
			&& function_exists( 'switch_to_blog' )
			&& function_exists( 'restore_current_blog' ) ) {
			$offset = 0;
			do {
				$site_ids = get_sites(
					array(
						'number'  => self::SITE_BATCH,
						'offset'  => $offset,
						'fields'  => 'ids',
						'orderby' => 'id',
						'order'   => 'ASC',
					)
				);
				$site_ids = is_array( $site_ids ) ? $site_ids : array();
				foreach ( $site_ids as $site_id ) {
					switch_to_blog( (int) $site_id );
					try {
						self::clear_cron_hooks();
					} finally {
						restore_current_blog();
					}
				}
				$batch_count = count( $site_ids );
				$offset     += $batch_count;
			} while ( self::SITE_BATCH === $batch_count );
			if ( $offset > 0 ) {
				return;
			}
			// No sites returned (lookup failure): fall through
			// and at least clear the current site.
		}

		self::clear_cron_hooks();

		// Transients and data are deliberately kept on
		// deactivation (they expire on their own, within 24h);
		// uninstall.php removes them all, including hashed
		// per-IP/per-component names.
	}

	/**
	 * Clear every plugin cron hook on the current site.
	 *
	 * @return void
	 */
	private static function clear_cron_hooks() {
		foreach ( self::CRON_HOOKS as $hook ) {
			wp_clear_scheduled_hook( $hook );
		}
	}
}
