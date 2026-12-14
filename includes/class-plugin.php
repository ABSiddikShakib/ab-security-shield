<?php
/**
 * Main plugin class. Wires modules together.
 *
 * Phase 7: bootstrap, translations, admin UI and every MVP
 * module: login protection, hardening, activity log, file
 * integrity, vulnerability check and email alerts.
 * are added in later phases and registered from here.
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
		( new LoginProtection() )->register();
		( new IpBlocking() )->register();
		( new Hardening() )->register();
		( new ActivityLog() )->register();
		( new FileIntegrity() )->register();
		( new VulnerabilityCheck() )->register();
		( new EmailAlerts() )->register();
		( new WeeklyReport() )->register();
		( new TwoFactor() )->register();

		if ( is_admin() ) {
			add_action( 'admin_post_abss_run_file_scan', array( new Admin\FileIntegrityPage(), 'handle_run_scan' ) );
			add_action( 'admin_post_abss_run_vuln_check', array( new Admin\VulnerabilityPage(), 'handle_run_check' ) );
			add_action( 'admin_post_abss_send_test_alert', array( new EmailAlerts(), 'handle_test_email' ) );
			add_action( 'admin_post_abss_send_weekly_report', array( new WeeklyReport(), 'handle_send_now' ) );
			add_action( 'admin_post_abss_database_cleanup', array( new Admin\DatabasePage(), 'handle_cleanup' ) );
		}

		if ( is_admin() ) {
			( new Admin\AdminMenu() )->register();
			( new Admin\TwoFactorProfile() )->register();
		}
	}
}
