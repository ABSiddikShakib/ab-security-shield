<?php
/**
 * Runs when the plugin is deleted from WordPress.
 *
 * Removes every option, transient, cron job and custom table the
 * plugin created.
 *
 * @package ABSecurityShield
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

delete_option( 'abss_settings' );
delete_option( 'abss_version' );
delete_option( 'abss_db_version' );
delete_option( 'abss_file_integrity_state' );
delete_option( 'abss_vulnerability_state' );
delete_option( 'abss_alerts_state' );
delete_option( 'abss_database_check' );
delete_option( 'abss_weekly_report_last_sent' );
delete_option( 'abss_waf_stats' );

foreach ( array( 'abss_file_integrity_scan', 'abss_file_integrity_continue', 'abss_vulnerability_check', 'abss_prune_activity_log', 'abss_weekly_report' ) as $abss_hook ) {
	wp_clear_scheduled_hook( $abss_hook );
}

foreach ( array( 'abss_core_checksums', 'abss_vulnerability_results' ) as $abss_transient ) {
	delete_transient( $abss_transient );
}

foreach ( array( 'abss_2fa_secret', 'abss_2fa_enabled', 'abss_2fa_recovery', 'abss_2fa_last_step', 'abss_2fa_pending_secret', 'abss_2fa_pending_until' ) as $abss_meta_key ) {
	delete_metadata( 'user', 0, $abss_meta_key, '', true );
}

global $wpdb;

// Table names are built only from the site prefix plus fixed suffixes
// owned by this plugin; no user input is involved.
foreach ( array( 'abss_login_attempts', 'abss_activity_log' ) as $abss_table_suffix ) {
	$abss_table = $wpdb->prefix . $abss_table_suffix;
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Dropping this plugin's own table on uninstall.
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $abss_table ) );
}
