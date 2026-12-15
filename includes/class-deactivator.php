<?php
/**
 * Runs on plugin deactivation.
 *
 * Deactivation stops background work but keeps settings and data,
 * so reactivating restores the previous configuration. Full data
 * removal happens only in uninstall.php. The deactivation itself
 * is recorded in the activity log (see log_own_deactivation()).
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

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
				self::log_own_deactivation();
				return;
			}
			// No sites returned (lookup failure): fall through
			// and at least clear the current site.
		}

		self::clear_cron_hooks();
		self::log_own_deactivation();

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

	/**
	 * Record this plugin's own deactivation in the activity log.
	 *
	 * ActivityLog normally logs plugin deactivations from
	 * the deactivated_plugin hook, which core fires right
	 * after this deactivation hook while the listener is
	 * still registered — so when that listener is present
	 * it logs the event and this method does nothing,
	 * keeping the record to exactly one row. When the
	 * listener is absent (deactivation invoked without
	 * Plugin::run() having registered it), log directly.
	 * If the activity table does not exist or logging
	 * fails, deactivation must not fail with it; the log
	 * writer itself also never throws.
	 *
	 * @return void
	 */
	private static function log_own_deactivation() {
		if ( self::activity_log_listener_registered( 'deactivated_plugin', 'log_plugin_deactivated' ) ) {
			return;
		}
		try {
			( new ActivityLog() )->log_plugin_deactivated( ABSS_PLUGIN_BASENAME );
		} catch ( Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * Whether ActivityLog's listener for a hook is registered.
	 *
	 * Inspects the core $wp_filter registry (WP_Hook objects
	 * since WordPress 4.7; plain arrays tolerated) for an
	 * ActivityLog callback with the given method name.
	 *
	 * @param string $hook   Hook name.
	 * @param string $method ActivityLog method name.
	 * @return bool
	 */
	private static function activity_log_listener_registered( $hook, $method ) {
		global $wp_filter;

		if ( ! isset( $wp_filter[ $hook ] ) ) {
			return false;
		}
		$registered = $wp_filter[ $hook ];
		$callbacks  = is_object( $registered ) && isset( $registered->callbacks ) && is_array( $registered->callbacks )
			? $registered->callbacks
			: ( is_array( $registered ) ? $registered : array() );

		foreach ( $callbacks as $priority_callbacks ) {
			if ( ! is_array( $priority_callbacks ) ) {
				continue;
			}
			foreach ( $priority_callbacks as $entry ) {
				$callback = is_array( $entry ) && isset( $entry['function'] ) ? $entry['function'] : $entry;
				if ( ! is_array( $callback ) || ! isset( $callback[0], $callback[1] ) || $method !== $callback[1] ) {
					continue;
				}
				if ( $callback[0] instanceof ActivityLog
					|| ( is_string( $callback[0] ) && 'ABSecurityShield\ActivityLog' === ltrim( $callback[0], '\\' ) ) ) {
					return true;
				}
			}
		}

		return false;
	}
}
