<?php
/**
 * Runs when the plugin is deleted from WordPress.
 *
 * Removes every option, transient (including hashed per-IP /
 * per-component transient rows), cron job, user meta key and
 * custom table the plugin created. On multisite this runs
 * for every subsite (in bounded batches) plus the network
 * options, so no subsite keeps orphaned settings, cron jobs
 * or tables after a network delete.
 *
 * NOTE: backups under wp-content/abss-backups/ and
 * quarantined files under wp-content/abss-quarantine/ are
 * deliberately KEPT on uninstall, on every site: they may
 * be the owner's only copy of a backup or of a quarantined
 * file, and deleting them with the plugin could destroy
 * evidence or a needed file. Remove those directories
 * manually once reviewed.
 *
 * @package ABSecurityShield
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

$abss_uninstall_options = array(
	'abss_settings',
	'abss_version',
	'abss_db_version',
	'abss_file_integrity_state',
	'abss_malware_scan_state',
	'abss_malware_scan_lock',
	'abss_integrity_baseline',
	'abss_vulnerability_state',
	'abss_alerts_state',
	'abss_database_check',
	'abss_weekly_report_last_sent',
	'abss_waf_stats',
	'abss_waf_learning',
	'abss_cf_ranges',
	'abss_malware_allowlist',
	'abss_malware_scan_cancel',
	'abss_quarantine_items',
	'abss_rate_limit_db_version',
	'abss_totp_replay_db_version',
	'abss_webauthn_db_version',
	'abss_waf_rule_feed_state',
	'abss_activity_chain_state',
	'abss_threat_signature_feed_state',
	'abss_threat_hash_feed_state',
	'abss_threat_ip_feed_state',
	'abss_threat_report_state',
	'abss_malware_scan_history',
	'abss_cron_first_seen',
	'abss_integrity_watchdog_state',
	'abss_bot_stats',
	'abss_central_agent',
	'abss_central_profiles',
	'abss_central_alert_state',
	'abss_central_db_version',
	'abss_vuln_auto_update_state',
	'abss_vuln_auto_update_lock',
	'abss_backup_state',
	'abss_backup_lock',
	'abss_setup_wizard',
	'abss_settings_undo',
	'abss_license',
);

$abss_uninstall_hooks = array(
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

$abss_uninstall_meta_keys = array(
	'abss_2fa_secret',
	'abss_2fa_enabled',
	'abss_2fa_recovery',
	'abss_2fa_last_step',
	'abss_2fa_pending_secret',
	'abss_2fa_pending_until',
	'abss_trusted_devices',
	'abss_known_login_combos',
);

$abss_uninstall_tables = array(
	'abss_login_attempts',
	'abss_activity_log',
	'abss_rate_limits',
	'abss_totp_replay',
	'abss_webauthn_credentials',
	'abss_webauthn_challenges',
	'abss_central_sites',
	'abss_central_nonces',
);

// Clean one site (the current blog context): options, cron,
// transients, user meta and tables. Table names are built
// only from the site prefix plus fixed suffixes owned by
// this plugin; no user input is involved.
$abss_uninstall_site = static function () use (
	$abss_uninstall_options,
	$abss_uninstall_hooks,
	$abss_uninstall_meta_keys,
	$abss_uninstall_tables
) {
	global $wpdb;

	foreach ( $abss_uninstall_options as $abss_option ) {
		delete_option( $abss_option );
	}

	foreach ( $abss_uninstall_hooks as $abss_hook ) {
		wp_clear_scheduled_hook( $abss_hook );
	}

	// Delete every plugin transient, including hashed per-IP /
	// per-component names (abss_country_<hash>, abss_vuln_<hash>,
	// abss_waf_log_<hash>, ...), by option-name prefix. Patterns
	// are escaped with esc_like() so underscores match literally.
	foreach ( array( '_transient_abss_', '_transient_timeout_abss_', '_site_transient_abss_', '_site_transient_timeout_abss_' ) as $abss_prefix ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Deleting this plugin's own transient rows on uninstall; prepared statement.
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE option_name LIKE %s',
				$wpdb->prefix . 'options',
				$wpdb->esc_like( $abss_prefix ) . '%'
			)
		);
	}

	foreach ( $abss_uninstall_meta_keys as $abss_meta_key ) {
		delete_metadata( 'user', 0, $abss_meta_key, '', true );
	}

	foreach ( $abss_uninstall_tables as $abss_table_suffix ) {
		$abss_table = $wpdb->prefix . $abss_table_suffix;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Dropping this plugin's own table on uninstall.
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $abss_table ) );
	}
};

if ( function_exists( 'is_multisite' ) && is_multisite()
	&& function_exists( 'get_sites' )
	&& function_exists( 'switch_to_blog' )
	&& function_exists( 'restore_current_blog' ) ) {
	// Every subsite, in bounded batches so a large network
	// never loads all sites at once. switch_to_blog() makes
	// delete_option(), cron clearing and $wpdb->prefix all
	// address that subsite.
	$abss_uninstall_offset = 0;
	do {
		$abss_uninstall_site_ids = get_sites(
			array(
				'number'  => 100,
				'offset'  => $abss_uninstall_offset,
				'fields'  => 'ids',
				'orderby' => 'id',
				'order'   => 'ASC',
			)
		);
		$abss_uninstall_site_ids = is_array( $abss_uninstall_site_ids ) ? $abss_uninstall_site_ids : array();
		foreach ( $abss_uninstall_site_ids as $abss_uninstall_site_id ) {
			switch_to_blog( (int) $abss_uninstall_site_id );
			try {
				$abss_uninstall_site();
			} finally {
				restore_current_blog();
			}
		}
		$abss_uninstall_batch   = count( $abss_uninstall_site_ids );
		$abss_uninstall_offset += $abss_uninstall_batch;
	} while ( 100 === $abss_uninstall_batch );

	if ( 0 === $abss_uninstall_offset ) {
		// Site lookup returned nothing: at least clean the
		// current site rather than nothing at all.
		$abss_uninstall_site();
	}

	// Network-level state: site options and site transients
	// (which live in sitemeta on multisite, not in any
	// site's options table).
	if ( function_exists( 'delete_site_option' ) ) {
		foreach ( $abss_uninstall_options as $abss_option ) {
			delete_site_option( $abss_option );
		}
	}
	global $wpdb;
	if ( isset( $wpdb->sitemeta ) ) {
		foreach ( array( '_site_transient_abss_', '_site_transient_timeout_abss_' ) as $abss_prefix ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Deleting this plugin's own site-transient rows on uninstall; prepared statement.
			$wpdb->query(
				$wpdb->prepare(
					'DELETE FROM %i WHERE meta_key LIKE %s',
					$wpdb->sitemeta,
					$wpdb->esc_like( $abss_prefix ) . '%'
				)
			);
		}
	}
} else {
	// Single site (or multisite helpers unavailable): the
	// current site is the only site.
	$abss_uninstall_site();
}
