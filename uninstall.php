<?php
/**
 * Runs when the plugin is deleted from WordPress.
 *
 * Removes every option, transient (including hashed per-IP /
 * per-component transient rows), cron job, user meta key and
 * custom table the plugin created.
 *
 * @package ABSecurityShield
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

delete_option( 'abss_settings' );
delete_option( 'abss_version' );
delete_option( 'abss_db_version' );
delete_option( 'abss_file_integrity_state' );
delete_option( 'abss_malware_scan_state' );
delete_option( 'abss_malware_scan_lock' );
delete_option( 'abss_integrity_baseline' );
delete_option( 'abss_vulnerability_state' );
delete_option( 'abss_alerts_state' );
delete_option( 'abss_database_check' );
delete_option( 'abss_weekly_report_last_sent' );
delete_option( 'abss_waf_stats' );
delete_option( 'abss_waf_learning' );
delete_option( 'abss_cf_ranges' );
delete_option( 'abss_malware_allowlist' );
delete_option( 'abss_malware_scan_cancel' );
delete_option( 'abss_quarantine_items' );
delete_option( 'abss_rate_limit_db_version' );
delete_option( 'abss_totp_replay_db_version' );
delete_option( 'abss_webauthn_db_version' );
delete_option( 'abss_waf_rule_feed_state' );
delete_option( 'abss_activity_chain_state' );
delete_option( 'abss_threat_signature_feed_state' );
delete_option( 'abss_threat_hash_feed_state' );
delete_option( 'abss_threat_ip_feed_state' );
delete_option( 'abss_threat_report_state' );
delete_option( 'abss_malware_scan_history' );
delete_option( 'abss_cron_first_seen' );
delete_option( 'abss_integrity_watchdog_state' );
delete_option( 'abss_bot_stats' );
delete_option( 'abss_central_agent' );
delete_option( 'abss_central_profiles' );
delete_option( 'abss_central_alert_state' );
delete_option( 'abss_central_db_version' );
delete_option( 'abss_vuln_auto_update_state' );
delete_option( 'abss_vuln_auto_update_lock' );
delete_option( 'abss_backup_state' );
delete_option( 'abss_backup_lock' );
// NOTE: backups under wp-content/abss-backups/ are
// deliberately KEPT on uninstall, like quarantine: they
// may be the owner's only copy. Remove manually.
// NOTE: quarantined files under wp-content/abss-quarantine/
// are deliberately KEPT on uninstall. They may be the only
// copy of a file the owner quarantined; deleting them with
// the plugin could destroy evidence or a needed file.
// Remove that directory manually once reviewed.

foreach ( array( 'abss_file_integrity_scan', 'abss_file_integrity_continue', 'abss_file_integrity_force', 'abss_malware_scan', 'abss_malware_scan_continue', 'abss_malware_scan_force', 'abss_vulnerability_check', 'abss_prune_activity_log', 'abss_weekly_report', 'abss_cf_ranges_update', 'abss_rate_limit_cleanup', 'abss_waf_rule_feed_update', 'abss_verify_activity_chain', 'abss_threat_signature_feed_update', 'abss_threat_hash_feed_update', 'abss_threat_ip_feed_update', 'abss_integrity_watchdog', 'abss_central_refresh', 'abss_vulnerable_auto_update', 'abss_backup_schedule' ) as $abss_hook ) {
	wp_clear_scheduled_hook( $abss_hook );
}

// Delete every plugin transient, including hashed per-IP /
// per-component names (abss_country_<hash>, abss_vuln_<hash>,
// abss_waf_log_<hash>, ...), by option-name prefix. Patterns
// are escaped with esc_like() so underscores match literally.
global $wpdb;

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

foreach ( array( 'abss_2fa_secret', 'abss_2fa_enabled', 'abss_2fa_recovery', 'abss_2fa_last_step', 'abss_2fa_pending_secret', 'abss_2fa_pending_until', 'abss_trusted_devices', 'abss_known_login_combos' ) as $abss_meta_key ) {
	delete_metadata( 'user', 0, $abss_meta_key, '', true );
}

// Table names are built only from the site prefix plus fixed suffixes
// owned by this plugin; no user input is involved.
foreach ( array( 'abss_login_attempts', 'abss_activity_log', 'abss_rate_limits', 'abss_totp_replay', 'abss_webauthn_credentials', 'abss_webauthn_challenges', 'abss_central_sites', 'abss_central_nonces' ) as $abss_table_suffix ) {
	$abss_table = $wpdb->prefix . $abss_table_suffix;
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Dropping this plugin's own table on uninstall.
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $abss_table ) );
}
