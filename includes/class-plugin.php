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
			// Existing installs upgrading get a dismissible
			// setup-wizard banner once, never a forced
			// redirect. Fresh installs are handled by the
			// activator.
			SetupWizard::maybe_initialize_for_upgrade( get_option( Settings::VERSION_OPTION ) );
			Settings::ensure_defaults();
			update_option( Settings::VERSION_OPTION, ABSS_VERSION, false );
		}

		( new LoginProtection() )->register();
		( new BotProtection() )->register();
		( new IpBlocking() )->register();
		( new Hardening() )->register();
		( new ActivityLog() )->register();
		( new FileIntegrity() )->register();
		( new MalwareScan() )->register();
		( new VulnerabilityCheck() )->register();
		( new VulnerableAutoUpdate() )->register();
		( new BackupManager() )->register();
		( new EmailAlerts() )->register();
		( new WeeklyReport() )->register();
		( new TwoFactor() )->register();
		( new WebAuthn() )->register();
		( new SessionManager() )->register();
		( new WafRateLimit() )->register();
		( new WafRuleFeed() )->register();
		( new ThreatIntelFeed() )->register();
		( new IntegrityWatchdog() )->register();
		( new CentralManagement() )->register();
		( new License() )->register();
		ClientIp::register();
		// Cloudflare-range refresh only while cloudflare mode
		// is selected; clear it when the mode changes away.
		add_action( 'update_option_' . Settings::OPTION_NAME, array( $this, 'sync_cf_cron' ), 10, 2 );
		if ( 'cloudflare' !== Settings::get( 'trusted_proxy_mode', 'off' )
			&& function_exists( 'wp_next_scheduled' ) && wp_next_scheduled( ClientIp::CF_CRON_HOOK ) ) {
			wp_clear_scheduled_hook( ClientIp::CF_CRON_HOOK );
		}

		if ( is_admin() ) {
			( new Quarantine() )->register();
			add_action( 'admin_post_abss_run_file_scan', array( new Admin\FileIntegrityPage(), 'handle_run_scan' ) );
			add_action( 'admin_post_abss_run_malware_scan', array( new Admin\MalwareScanPage(), 'handle_run_scan' ) );
			add_action( 'admin_post_abss_baseline_create', array( new Admin\FileIntegrityPage(), 'handle_baseline_create' ) );
			add_action( 'admin_post_abss_baseline_delete', array( new Admin\FileIntegrityPage(), 'handle_baseline_delete' ) );
			add_action( 'admin_post_abss_baseline_compare', array( new Admin\FileIntegrityPage(), 'handle_baseline_compare' ) );
			add_action( 'admin_post_abss_run_vuln_check', array( new Admin\VulnerabilityPage(), 'handle_run_check' ) );
			add_action( 'admin_post_abss_vuln_auto_update_check', array( new Admin\VulnerabilityPage(), 'handle_auto_update_check' ) );
			add_action( 'admin_post_abss_vuln_auto_update_now', array( new Admin\VulnerabilityPage(), 'handle_auto_update_now' ) );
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
	/**
	 * Keep the Cloudflare-range refresh cron in sync with
	 * the trusted-proxy mode.
	 *
	 * @param mixed $old_value Previous settings.
	 * @param mixed $new_value New settings.
	 * @return void
	 */
	public function sync_cf_cron( $old_value, $new_value ) {
		$mode = is_array( $new_value ) && isset( $new_value['trusted_proxy_mode'] )
			? $new_value['trusted_proxy_mode'] : 'off';
		if ( 'cloudflare' === $mode ) {
			ClientIp::register();
		} elseif ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( ClientIp::CF_CRON_HOOK );
		}
	}
}
