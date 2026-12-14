<?php
/**
 * Admin menu, asset loading and settings reset handler.
 *
 * Everything in wp-admin for this plugin requires the
 * manage_options capability. Assets load only on this plugin's
 * own pages.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Registers the plugin's admin pages.
 */
class AdminMenu {

	/**
	 * Dashboard page slug.
	 */
	const DASHBOARD_SLUG = 'ab-security-shield';

	/**
	 * Settings page slug.
	 */
	const SETTINGS_SLUG = 'ab-security-shield-settings';

	/**
	 * Capability required for every plugin admin screen and action.
	 */
	const CAPABILITY = 'manage_options';

	/**
	 * Dashboard page object.
	 *
	 * @var DashboardPage
	 */
	private $dashboard_page;

	/**
	 * Settings page object.
	 *
	 * @var SettingsPage
	 */
	private $settings_page;

	/**
	 * Lockouts page object.
	 *
	 * @var LockoutsPage
	 */
	private $lockouts_page;

	/**
	 * Activity log page object.
	 *
	 * @var ActivityLogPage
	 */
	private $activity_log_page;

	/**
	 * File integrity page object.
	 *
	 * @var FileIntegrityPage
	 */
	private $file_integrity_page;

	/**
	 * Malware scan page object.
	 *
	 * @var MalwareScanPage
	 */
	private $malware_scan_page;

	/**
	 * Vulnerability page object.
	 *
	 * @var VulnerabilityPage
	 */
	private $vulnerability_page;

	/**
	 * Database page object.
	 *
	 * @var DatabasePage
	 */
	private $database_page;

	/**
	 * Sessions page object.
	 *
	 * @var SessionsPage
	 */
	private $sessions_page;

	/**
	 * Central management page object.
	 *
	 * @var CentralPage
	 */
	private $central_page;

	/**
	 * Backup page object.
	 *
	 * @var BackupPage
	 */
	private $backup_page;

	/**
	 * Setup wizard page object.
	 *
	 * @var SetupWizardPage
	 */
	private $setup_wizard_page;

	/**
	 * Page hooks returned by WordPress, used to load assets only
	 * on this plugin's screens.
	 *
	 * @var string[]
	 */
	private $page_hooks = array();

	/**
	 * Constructor.
	 */
	public function __construct() {
		$this->dashboard_page      = new DashboardPage();
		$this->settings_page       = new SettingsPage();
		$this->lockouts_page       = new LockoutsPage();
		$this->activity_log_page   = new ActivityLogPage();
		$this->file_integrity_page = new FileIntegrityPage();
		$this->malware_scan_page   = new MalwareScanPage();
		$this->vulnerability_page  = new VulnerabilityPage();
		$this->database_page       = new DatabasePage();
		$this->sessions_page       = new SessionsPage();
		$this->central_page        = new CentralPage();
		$this->backup_page         = new BackupPage();
		$this->setup_wizard_page   = new SetupWizardPage();
	}

	/**
	 * Register admin hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_init', array( $this->settings_page, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_abss_reset_settings', array( $this, 'handle_reset_settings' ) );
		add_action( 'admin_post_abss_unlock_login', array( $this->lockouts_page, 'handle_unlock' ) );
		add_action( 'admin_post_abss_waf_add_exclusion', array( $this->settings_page, 'handle_add_exclusion' ) );
		add_action( 'admin_post_abss_waf_remove_exclusion', array( $this->settings_page, 'handle_remove_exclusion' ) );
		add_action( 'admin_post_abss_waf_clear_learning', array( $this->settings_page, 'handle_clear_learning' ) );
		add_action( 'admin_post_abss_cf_refresh', array( $this->settings_page, 'handle_cf_refresh' ) );
		add_action( 'admin_post_abss_bot_test_keys', array( $this->settings_page, 'handle_bot_test_keys' ) );
		add_action( 'admin_post_abss_waf_rule_feed_update', array( $this->settings_page, 'handle_rule_feed_update' ) );
		add_action( 'admin_post_abss_waf_rule_feed_rollback', array( $this->settings_page, 'handle_rule_feed_rollback' ) );
		add_action( 'admin_post_abss_threat_feed_update', array( $this->settings_page, 'handle_threat_feed_update' ) );
		add_action( 'admin_post_abss_threat_feed_rollback', array( $this->settings_page, 'handle_threat_feed_rollback' ) );
		add_action( 'admin_post_abss_threat_report_send', array( $this->settings_page, 'handle_threat_report_send' ) );
		add_action( 'admin_post_abss_verify_log_chain', array( $this->activity_log_page, 'handle_verify_chain' ) );
		add_action( 'admin_post_abss_central_role', array( $this->central_page, 'handle_role' ) );
		add_action( 'admin_post_abss_central_pairing_code', array( $this->central_page, 'handle_pairing_code' ) );
		add_action( 'admin_post_abss_central_revoke', array( $this->central_page, 'handle_revoke' ) );
		add_action( 'admin_post_abss_central_add_site', array( $this->central_page, 'handle_add_site' ) );
		add_action( 'admin_post_abss_central_bulk', array( $this->central_page, 'handle_bulk' ) );
		add_action( 'admin_post_abss_central_profile_save', array( $this->central_page, 'handle_profile_save' ) );
		add_action( 'admin_post_abss_central_profile_delete', array( $this->central_page, 'handle_profile_delete' ) );
		add_action( 'admin_post_abss_backup_create', array( $this->backup_page, 'handle_create' ) );
		add_action( 'admin_post_abss_backup_restore', array( $this->backup_page, 'handle_restore' ) );
		add_action( 'admin_post_abss_backup_delete', array( $this->backup_page, 'handle_delete' ) );
		add_action( 'admin_post_abss_backup_download', array( $this->backup_page, 'handle_download' ) );
		add_action( 'admin_post_abss_backup_import', array( $this->backup_page, 'handle_import' ) );
		add_action( 'admin_post_abss_setup_wizard', array( $this->setup_wizard_page, 'handle' ) );
		add_action( 'admin_post_abss_setup_wizard_dismiss', array( $this->setup_wizard_page, 'handle_dismiss' ) );
		$this->setup_wizard_page->register();
	}

	/**
	 * Add the top-level menu and submenus.
	 *
	 * @return void
	 */
	public function register_menu() {
		$dashboard_hook = add_menu_page(
			__( 'AB Security Shield', 'ab-security-shield' ),
			__( 'Security Shield', 'ab-security-shield' ),
			self::CAPABILITY,
			self::DASHBOARD_SLUG,
			array( $this->dashboard_page, 'render' ),
			'dashicons-shield-alt',
			80
		);

		$lockouts_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Login Lockouts', 'ab-security-shield' ),
			__( 'Lockouts', 'ab-security-shield' ),
			self::CAPABILITY,
			LockoutsPage::SLUG,
			array( $this->lockouts_page, 'render' )
		);

		$activity_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Activity Log', 'ab-security-shield' ),
			__( 'Activity Log', 'ab-security-shield' ),
			self::CAPABILITY,
			ActivityLogPage::SLUG,
			array( $this->activity_log_page, 'render' )
		);

		$integrity_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'File Integrity', 'ab-security-shield' ),
			__( 'File Integrity', 'ab-security-shield' ),
			self::CAPABILITY,
			FileIntegrityPage::SLUG,
			array( $this->file_integrity_page, 'render' )
		);

		$malware_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Malware Scan', 'ab-security-shield' ),
			__( 'Malware Scan', 'ab-security-shield' ),
			self::CAPABILITY,
			MalwareScanPage::SLUG,
			array( $this->malware_scan_page, 'render' )
		);

		$vuln_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Vulnerabilities', 'ab-security-shield' ),
			__( 'Vulnerabilities', 'ab-security-shield' ),
			self::CAPABILITY,
			VulnerabilityPage::SLUG,
			array( $this->vulnerability_page, 'render' )
		);

		$database_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Database', 'ab-security-shield' ),
			__( 'Database', 'ab-security-shield' ),
			self::CAPABILITY,
			DatabasePage::SLUG,
			array( $this->database_page, 'render' )
		);

		$sessions_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Sessions', 'ab-security-shield' ),
			__( 'Sessions', 'ab-security-shield' ),
			self::CAPABILITY,
			SessionsPage::SLUG,
			array( $this->sessions_page, 'render' )
		);

		$central_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Central Management', 'ab-security-shield' ),
			__( 'Central', 'ab-security-shield' ),
			self::CAPABILITY,
			CentralPage::SLUG,
			array( $this->central_page, 'render' )
		);

		$backup_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Backup / Restore', 'ab-security-shield' ),
			__( 'Backup', 'ab-security-shield' ),
			self::CAPABILITY,
			BackupPage::SLUG,
			array( $this->backup_page, 'render' )
		);

		// Hidden page: reachable from the banner, dashboard
		// card and finish summary, not from the menu itself.
		$setup_hook = add_submenu_page(
			null,
			__( 'Setup Wizard', 'ab-security-shield' ),
			__( 'Setup Wizard', 'ab-security-shield' ),
			self::CAPABILITY,
			SetupWizardPage::SLUG,
			array( $this->setup_wizard_page, 'render' )
		);

		$settings_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Security Shield Settings', 'ab-security-shield' ),
			__( 'Settings', 'ab-security-shield' ),
			self::CAPABILITY,
			self::SETTINGS_SLUG,
			array( $this->settings_page, 'render' )
		);

		// Rename the auto-created first submenu from the plugin name
		// to "Dashboard" so the menu reads clearly.
		add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'AB Security Shield', 'ab-security-shield' ),
			__( 'Dashboard', 'ab-security-shield' ),
			self::CAPABILITY,
			self::DASHBOARD_SLUG,
			array( $this->dashboard_page, 'render' )
		);

		$this->page_hooks = array_filter( array( $dashboard_hook, $lockouts_hook, $activity_hook, $integrity_hook, $malware_hook, $vuln_hook, $database_hook, $sessions_hook, $central_hook, $backup_hook, $settings_hook, $setup_hook ) );
	}

	/**
	 * Enqueue admin CSS/JS only on this plugin's pages.
	 *
	 * @param string $hook_suffix Current admin page hook.
	 * @return void
	 */
	public function enqueue_assets( $hook_suffix ) {
		if ( ! in_array( $hook_suffix, $this->page_hooks, true ) ) {
			return;
		}

		$css_file = ABSS_PLUGIN_DIR . 'assets/css/admin.css';
		$js_file  = ABSS_PLUGIN_DIR . 'assets/js/admin.js';

		wp_enqueue_style(
			'abss-admin',
			ABSS_PLUGIN_URL . 'assets/css/admin.css',
			array(),
			file_exists( $css_file ) ? (string) filemtime( $css_file ) : ABSS_VERSION
		);

		wp_enqueue_script(
			'abss-admin',
			ABSS_PLUGIN_URL . 'assets/js/admin.js',
			array(),
			file_exists( $js_file ) ? (string) filemtime( $js_file ) : ABSS_VERSION,
			true
		);
	}

	/**
	 * Reset all settings to safe defaults.
	 *
	 * Capability and nonce are both verified before anything changes.
	 * This also clears the stored vulnerability API key.
	 *
	 * @return void
	 */
	public function handle_reset_settings() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_reset_settings' );

		Settings::reset_defaults();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'       => self::SETTINGS_SLUG,
					'abss-reset' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}
}
