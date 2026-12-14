<?php
/**
 * Main plugin class. Wires modules together.
 *
 * Bootstrap: registers every module (WAF is registered from
 * the plugin file so it can inspect at plugins_loaded
 * priority 1) and the admin UI.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Plugin bootstrap.
 */
class Plugin {

	/**
	 * Singleton instance.
	 *
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * Get the singleton instance.
	 *
	 * @return Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Private constructor — use instance().
	 */
	private function __construct() {}

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function run() {
		// Keep the stored version current across zip upgrades
		// that never re-run the activation hook.
		if ( ABSS_VERSION !== get_option( Settings::VERSION_OPTION ) ) {
			update_option( Settings::VERSION_OPTION, ABSS_VERSION, false );
		}

		( new LoginProtection() )->register();
		( new IpBlocking() )->register();
		( new Hardening() )->register();
		( new ActivityLog() )->register();
		( new FileIntegrity() )->register();
		( new MalwareScan() )->register();
		( new VulnerabilityCheck() )->register();
		( new EmailAlerts() )->register();
		( new WeeklyReport() )->register();
		( new TwoFactor() )->register();

		if ( is_admin() ) {
			add_action( 'admin_post_abss_run_file_scan', array( new Admin\FileIntegrityPage(), 'handle_run_scan' ) );
			add_action( 'admin_post_abss_run_malware_scan', array( new Admin\MalwareScanPage(), 'handle_run_scan' ) );
			add_action( 'admin_post_abss_baseline_create', array( new Admin\FileIntegrityPage(), 'handle_baseline_create' ) );
			add_action( 'admin_post_abss_baseline_delete', array( new Admin\FileIntegrityPage(), 'handle_baseline_delete' ) );
			add_action( 'admin_post_abss_baseline_compare', array( new Admin\FileIntegrityPage(), 'handle_baseline_compare' ) );
			add_action( 'admin_post_abss_run_vuln_check', array( new Admin\VulnerabilityPage(), 'handle_run_check' ) );
			add_action( 'admin_post_abss_send_test_alert', array( new EmailAlerts(), 'handle_test_email' ) );
			add_action( 'admin_post_abss_send_weekly_report', array( new WeeklyReport(), 'handle_send_now' ) );
			add_action( 'admin_post_abss_database_cleanup', array( new Admin\DatabasePage(), 'handle_cleanup' ) );
			add_action( 'admin_post_abss_export_settings', array( new Admin\DatabasePage(), 'handle_export' ) );
			add_action( 'admin_post_abss_import_settings', array( new Admin\DatabasePage(), 'handle_import' ) );
		}

		if ( is_admin() ) {
			( new Admin\AdminMenu() )->register();
			( new Admin\TwoFactorProfile() )->register();
		}
	}
}
