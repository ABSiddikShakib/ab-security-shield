<?php
/**
 * Admin menu, asset loading and settings reset handler.
 *
 * Information architecture (v2.4.0): eight submenus — Dashboard,
 * Firewall & Bots, Scans & Integrity, Access & Auth, Activity
 * Log, Database & Recovery, Central, Settings — with in-page
 * tabs (?tab=) routing to the existing page renderers. This is
 * presentation only: settings, handlers, capability and nonces
 * are unchanged. Pre-2.4.0 page slugs redirect to their new
 * page+tab (see legacy_redirect_map()), so bookmarks, email
 * links and handler redirects keep working. The setup wizard
 * stays a hidden page.
 *
 * Everything in wp-admin for this plugin requires the
 * manage_options capability. Assets load only on this plugin's
 * own pages.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\Settings;
use ABSecurityShield\SettingsUndo;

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
	 * Firewall & Bots page slug (tabs: waf, bots).
	 */
	const FIREWALL_SLUG = 'ab-security-shield-firewall';

	/**
	 * Scans & Integrity page slug (tabs: malware,
	 * quarantine, file-integrity, vulnerabilities).
	 */
	const SCANS_SLUG = 'ab-security-shield-scans';

	/**
	 * Access & Auth page slug (tabs: lockouts, ip-country,
	 * sessions, two-factor).
	 */
	const ACCESS_SLUG = 'ab-security-shield-access';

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
	 * Firewall & Bots tab renderer.
	 *
	 * @var FirewallPage
	 */
	private $firewall_page;

	/**
	 * IP & country blocking tab renderer.
	 *
	 * @var IpBlockingPage
	 */
	private $ip_blocking_page;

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
		$this->firewall_page       = new FirewallPage();
		$this->ip_blocking_page    = new IpBlockingPage();
	}

	/**
	 * Register admin hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		// 'init', not 'admin_init': WordPress 7.2 menu.php dies
		// with a 404 for unregistered pages before admin_init
		// fires, so legacy slugs must redirect earlier.
		add_action( 'init', array( $this, 'handle_legacy_redirect' ) );
		add_action( 'admin_init', array( $this->settings_page, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_abss_reset_settings', array( $this, 'handle_reset_settings' ) );
		add_action( 'admin_post_abss_settings_undo', array( $this->settings_page, 'handle_settings_undo' ) );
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
	 * Tab groups: group key => page slug + tab key => label.
	 * The first tab of each group is its default. Dashboard,
	 * Activity Log and Central are single screens and keep
	 * their existing slugs; Settings has its own eight tabs
	 * (SettingsPage::tabs()); Database &
	 * Recovery reuses the Database slug with Backup as a tab.
	 *
	 * @return array<string,array{slug:string,tabs:array<string,string>}>
	 */
	public static function groups() {
		return array(
			'firewall' => array(
				'slug' => self::FIREWALL_SLUG,
				'tabs' => array(
					'waf'  => __( 'Web application firewall', 'ab-security-shield' ),
					'bots' => __( 'Bot protection / CAPTCHA', 'ab-security-shield' ),
				),
			),
			'scans'    => array(
				'slug' => self::SCANS_SLUG,
				'tabs' => array(
					'malware'         => __( 'Malware scan', 'ab-security-shield' ),
					'quarantine'      => __( 'Quarantine', 'ab-security-shield' ),
					'file-integrity'  => __( 'Core & baseline', 'ab-security-shield' ),
					'vulnerabilities' => __( 'Vulnerabilities', 'ab-security-shield' ),
				),
			),
			'access'   => array(
				'slug' => self::ACCESS_SLUG,
				'tabs' => array(
					'lockouts'   => __( 'Login lockouts', 'ab-security-shield' ),
					'ip-country' => __( 'IP & country blocking', 'ab-security-shield' ),
					'sessions'   => __( 'Sessions', 'ab-security-shield' ),
					'two-factor' => __( 'Two-factor & passkeys', 'ab-security-shield' ),
				),
			),
			'database' => array(
				'slug' => DatabasePage::SLUG,
				'tabs' => array(
					'database' => __( 'Database check & cleanup', 'ab-security-shield' ),
					'backup'   => __( 'Backup / restore', 'ab-security-shield' ),
				),
			),
		);
	}

	/**
	 * Pre-2.4.0 page slug => new page + tab. Slugs that did not
	 * move (dashboard, activity log, database, central,
	 * settings, setup wizard) are deliberately absent.
	 *
	 * @return array<string,array{page:string,tab:string}>
	 */
	public static function legacy_redirect_map() {
		return array(
			LockoutsPage::SLUG      => array(
				'page' => self::ACCESS_SLUG,
				'tab'  => 'lockouts',
			),
			SessionsPage::SLUG      => array(
				'page' => self::ACCESS_SLUG,
				'tab'  => 'sessions',
			),
			FileIntegrityPage::SLUG => array(
				'page' => self::SCANS_SLUG,
				'tab'  => 'file-integrity',
			),
			MalwareScanPage::SLUG   => array(
				'page' => self::SCANS_SLUG,
				'tab'  => 'malware',
			),
			VulnerabilityPage::SLUG => array(
				'page' => self::SCANS_SLUG,
				'tab'  => 'vulnerabilities',
			),
			BackupPage::SLUG        => array(
				'page' => DatabasePage::SLUG,
				'tab'  => 'backup',
			),
		);
	}

	/**
	 * Resolve a requested tab to a valid tab key for a group;
	 * anything unknown falls back to the group's default tab.
	 *
	 * @param string $group     Group key from groups().
	 * @param string $requested Requested tab key.
	 * @return string Valid tab key.
	 */
	public static function resolve_tab( $group, $requested ) {
		$groups = self::groups();
		if ( ! isset( $groups[ $group ] ) ) {
			return '';
		}
		$tabs = $groups[ $group ]['tabs'];
		return isset( $tabs[ $requested ] ) ? (string) $requested : (string) array_key_first( $tabs );
	}

	/**
	 * URL of a group tab.
	 *
	 * @param string $group Group key from groups().
	 * @param string $tab   Tab key.
	 * @return string Admin URL.
	 */
	public static function tab_url( $group, $tab ) {
		$groups = self::groups();
		$slug   = isset( $groups[ $group ] ) ? $groups[ $group ]['slug'] : self::DASHBOARD_SLUG;
		return add_query_arg(
			array(
				'page' => $slug,
				'tab'  => self::resolve_tab( $group, $tab ),
			),
			admin_url( 'admin.php' )
		);
	}

	/**
	 * Redirect target for a legacy slug, preserving every other
	 * scalar query parameter (status flags, filters, paging)
	 * so handler redirects and bookmarks land intact.
	 *
	 * @param string              $slug   Requested page slug.
	 * @param array<string,mixed> $params Query parameters.
	 * @return string|null Target URL, or null when no redirect applies.
	 */
	public static function legacy_redirect_target( $slug, array $params ) {
		$map = self::legacy_redirect_map();
		if ( ! isset( $map[ $slug ] ) ) {
			return null;
		}
		$args = array(
			'page' => $map[ $slug ]['page'],
			'tab'  => $map[ $slug ]['tab'],
		);
		foreach ( $params as $key => $value ) {
			if ( 'page' === $key || 'tab' === $key || ! is_scalar( $value ) ) {
				continue;
			}
			$args[ sanitize_key( $key ) ] = sanitize_text_field( (string) $value );
		}
		return add_query_arg( $args, admin_url( 'admin.php' ) );
	}

	/**
	 * Redirect pre-2.4.0 page slugs to their new page+tab.
	 * GET only, administrators only; anything else falls
	 * through to WordPress, which denies unregistered pages.
	 *
	 * @return void
	 */
	public function handle_legacy_redirect() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET';
		if ( 'GET' !== $method ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing of a bookmarked admin URL; capability is checked below and no state changes.
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( '' === $page || ! isset( self::legacy_redirect_map()[ $page ] ) ) {
			return;
		}
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Parameters are only carried into the redirect target, sanitised in legacy_redirect_target().
		$params = isset( $_GET ) && is_array( $_GET ) ? wp_unslash( $_GET ) : array();
		$target = self::legacy_redirect_target( $page, $params );
		if ( null !== $target ) {
			wp_safe_redirect( $target );
			exit;
		}
	}

	/**
	 * Add the top-level menu and the eight submenus.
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

		// Rename the auto-created first submenu from the plugin
		// name to "Dashboard" so the menu reads clearly.
		$dashboard_sub_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'AB Security Shield', 'ab-security-shield' ),
			__( 'Dashboard', 'ab-security-shield' ),
			self::CAPABILITY,
			self::DASHBOARD_SLUG,
			array( $this->dashboard_page, 'render' )
		);

		$firewall_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Firewall & Bots', 'ab-security-shield' ),
			__( 'Firewall & Bots', 'ab-security-shield' ),
			self::CAPABILITY,
			self::FIREWALL_SLUG,
			array( $this, 'render_firewall' )
		);

		$scans_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Scans & Integrity', 'ab-security-shield' ),
			__( 'Scans & Integrity', 'ab-security-shield' ),
			self::CAPABILITY,
			self::SCANS_SLUG,
			array( $this, 'render_scans' )
		);

		$access_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Access & Auth', 'ab-security-shield' ),
			__( 'Access & Auth', 'ab-security-shield' ),
			self::CAPABILITY,
			self::ACCESS_SLUG,
			array( $this, 'render_access' )
		);

		$activity_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Activity Log', 'ab-security-shield' ),
			__( 'Activity Log', 'ab-security-shield' ),
			self::CAPABILITY,
			ActivityLogPage::SLUG,
			array( $this->activity_log_page, 'render' )
		);

		$database_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Database & Recovery', 'ab-security-shield' ),
			__( 'Database & Recovery', 'ab-security-shield' ),
			self::CAPABILITY,
			DatabasePage::SLUG,
			array( $this, 'render_database' )
		);

		$central_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Central Management', 'ab-security-shield' ),
			__( 'Central', 'ab-security-shield' ),
			self::CAPABILITY,
			CentralPage::SLUG,
			array( $this->central_page, 'render' )
		);

		$settings_hook = add_submenu_page(
			self::DASHBOARD_SLUG,
			__( 'Security Shield Settings', 'ab-security-shield' ),
			__( 'Settings', 'ab-security-shield' ),
			self::CAPABILITY,
			self::SETTINGS_SLUG,
			array( $this->settings_page, 'render' )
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

		$this->page_hooks = array_filter( array( $dashboard_hook, $dashboard_sub_hook, $firewall_hook, $scans_hook, $access_hook, $activity_hook, $database_hook, $central_hook, $settings_hook, $setup_hook ) );
	}

	/**
	 * Render the Firewall & Bots group.
	 *
	 * @return void
	 */
	public function render_firewall() {
		$this->render_group( 'firewall' );
	}

	/**
	 * Render the Scans & Integrity group.
	 *
	 * @return void
	 */
	public function render_scans() {
		$this->render_group( 'scans' );
	}

	/**
	 * Render the Access & Auth group.
	 *
	 * @return void
	 */
	public function render_access() {
		$this->render_group( 'access' );
	}

	/**
	 * Render the Database & Recovery group.
	 *
	 * @return void
	 */
	public function render_database() {
		$this->render_group( 'database' );
	}

	/**
	 * Render a tab group: tab navigation and the tab heading,
	 * then the tab renderer. Delegated renderers no longer
	 * emit their own wrap/h1 under the tab navigation. The
	 * batch-1 firewall ip-blocking tab moved to Access &
	 * Auth; its old URL redirects there.
	 *
	 * @param string $group Group key from groups().
	 * @return void
	 */
	private function render_group( $group ) {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only tab routing; value is whitelist-resolved, never output raw.
		$requested = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : '';
		if ( 'firewall' === $group && 'ip-blocking' === $requested ) {
			$this->redirect_moved_ip_blocking_tab();
		}
		$tab = self::resolve_tab( $group, $requested );

		$tabs = array();
		foreach ( self::groups()[ $group ]['tabs'] as $key => $label ) {
			$tabs[ $key ] = array(
				'label' => $label,
				'url'   => self::tab_url( $group, $key ),
			);
		}

		echo '<div class="wrap abss-wrap">';
		echo '<h1>' . esc_html( self::groups()[ $group ]['tabs'][ $tab ] ) . '</h1>';
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::tabs() returns fully escaped markup.
		echo Ui::tabs( $tabs, $tab );

		switch ( $group . ':' . $tab ) {
			case 'firewall:waf':
				$this->firewall_page->render_waf();
				break;
			case 'firewall:bots':
				$this->firewall_page->render_bots();
				break;
			case 'scans:malware':
				$this->malware_scan_page->render();
				break;
			case 'scans:quarantine':
				$this->malware_scan_page->render_quarantine_tab();
				break;
			case 'scans:file-integrity':
				$this->file_integrity_page->render();
				break;
			case 'scans:vulnerabilities':
				$this->vulnerability_page->render();
				break;
			case 'access:lockouts':
				$this->lockouts_page->render();
				break;
			case 'access:ip-country':
				$this->ip_blocking_page->render();
				break;
			case 'access:sessions':
				$this->sessions_page->render();
				break;
			case 'access:two-factor':
				$this->render_two_factor_summary();
				break;
			case 'database:backup':
				$this->backup_page->render();
				break;
			default:
				$this->database_page->render();
				break;
		}

		echo '</div>';
	}

	/**
	 * Redirect the batch-1 firewall ip-blocking tab URL to
	 * its new home under Access & Auth, preserving other
	 * scalar query parameters.
	 *
	 * @return void
	 */
	private function redirect_moved_ip_blocking_tab() {
		$args = array(
			'page' => self::ACCESS_SLUG,
			'tab'  => 'ip-country',
		);
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing of a bookmarked admin URL; parameters are sanitised and only carried into the redirect.
		$params = isset( $_GET ) && is_array( $_GET ) ? wp_unslash( $_GET ) : array();
		foreach ( $params as $key => $value ) {
			if ( 'page' === $key || 'tab' === $key || ! is_scalar( $value ) ) {
				continue;
			}
			$args[ sanitize_key( $key ) ] = sanitize_text_field( (string) $value );
		}
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Two-factor tab: real status summary; enrolment is per
	 * user on the profile screen, policy stays in Settings.
	 *
	 * @return void
	 */
	private function render_two_factor_summary() {
		$settings = Settings::all();
		$totp     = ! empty( $settings['two_factor_enabled'] );
		$passkeys = ! empty( $settings['passkeys_enabled'] );
		?>
		<?php
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup.
		echo Ui::card_open( __( 'Status', 'ab-security-shield' ) );
		?>
		<p>
			<?php
			if ( ! $totp && ! $passkeys ) {
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
				echo Ui::pill( __( 'Off', 'ab-security-shield' ), 'neutral' );
				echo ' ' . esc_html__( 'Authenticator-app codes and passkeys are both switched off. Enable them in Settings, then each user enrols from their profile screen.', 'ab-security-shield' );
			} else {
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
				echo Ui::pill( __( 'On', 'ab-security-shield' ), 'ok' );
				echo ' ' . esc_html(
					sprintf(
						/* translators: 1: authenticator app on/off, 2: passkeys on/off, 3: required/optional for administrators. */
						__( 'Authenticator app %1$s, passkeys %2$s. %3$s Enrolment is per user, from each profile screen.', 'ab-security-shield' ),
						$totp ? __( 'on', 'ab-security-shield' ) : __( 'off', 'ab-security-shield' ),
						$passkeys ? __( 'on', 'ab-security-shield' ) : __( 'off', 'ab-security-shield' ),
						! empty( $settings['two_factor_require_admins'] )
							? __( 'Required for administrators.', 'ab-security-shield' )
							: __( 'Optional per user.', 'ab-security-shield' )
					)
				);
			}
			?>
		</p>
		<p>
			<a class="button button-primary" href="<?php echo esc_url( $this->settings_url( 'two_factor' ) ); ?>"><?php echo esc_html__( 'Open two-factor settings', 'ab-security-shield' ); ?></a>
			<a class="button" href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>"><?php echo esc_html__( 'Enrol on your profile', 'ab-security-shield' ); ?></a>
		</p>
		<?php
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup.
		echo Ui::card_close();
	}

	/**
	 * URL of a settings section.
	 *
	 * @param string $section Section key.
	 * @return string Admin URL with section anchor.
	 */
	private function settings_url( $section ) {
		return SettingsPage::url_for_section( $section );
	}

	/**
	 * Enqueue admin CSS/JS only on this plugin's pages.
	 *
	 * @param string $hook_suffix Current admin page hook.
	 * @return void
	 */
	public function enqueue_assets( $hook_suffix ) {
		// The profile two-factor/passkey section uses the
		// design-system card styles; load the stylesheet
		// (not the script) there too.
		if ( in_array( $hook_suffix, array( 'profile.php', 'user-edit.php' ), true ) ) {
			$css_file = ABSS_PLUGIN_DIR . 'assets/css/admin.css';
			wp_enqueue_style(
				'abss-admin',
				ABSS_PLUGIN_URL . 'assets/css/admin.css',
				array(),
				file_exists( $css_file ) ? (string) filemtime( $css_file ) : ABSS_VERSION
			);
			return;
		}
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

		// Snapshot first so the reset itself can be undone
		// (secret keys are excluded and stay cleared).
		SettingsUndo::capture(
			__( 'Reset to safe defaults', 'ab-security-shield' ),
			Settings::all(),
			Settings::defaults()
		);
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
