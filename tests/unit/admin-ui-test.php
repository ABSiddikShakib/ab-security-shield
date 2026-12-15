<?php
/**
 * Standalone test: Phase 1 admin UI.
 * Run: php tests/unit/admin-ui-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR'] = '203.0.113.99';

require __DIR__ . '/wp-stubs.php';
require __DIR__ . '/wp-admin-stubs.php';
require __DIR__ . '/fake-wpdb.php';
$GLOBALS['wpdb'] = new ABSS_Fake_WPDB();

$failures = 0;

function check( $label, $condition ) {
	global $failures;
	if ( $condition ) {
		echo "PASS  {$label}\n";
	} else {
		$failures++;
		echo "FAIL  {$label}\n";
	}
}

function capture( $callback ) {
	ob_start();
	call_user_func( $callback );
	return ob_get_clean();
}

// Bootstrap as WordPress would, then fire plugins_loaded.
require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\Admin\AdminMenu;
use ABSecurityShield\Admin\DashboardPage;
use ABSecurityShield\Admin\SettingsPage;

// Seed settings with a saved API key that must never be rendered.
Settings::ensure_defaults();
Settings::update( array( 'vulnerability_api_key' => 'SECRET-KEY-12345' ) );
update_option( 'admin_email', 'owner@example.com' );

// --- Menu registration -------------------------------------------------
foreach ( $GLOBALS['abss_test_hooks']['admin_menu'] as $callback ) {
	call_user_func( $callback );
}

$menus = $GLOBALS['abss_test_menus'];
check( 'top-level menu registered', 'menu' === $menus[0]['type'] && 'ab-security-shield' === $menus[0]['slug'] );
// v2.4.0 IA: exactly eight visible submenus, in order, plus the
// hidden setup wizard page.
$visible = array_values(
	array_filter(
		$menus,
		static function ( $menu ) {
			return 'submenu' === $menu['type'] && null !== $menu['parent'];
		}
	)
);
check( 'eight visible submenus', 8 === count( $visible ) );
check(
	'submenu titles in IA order',
	array( 'Dashboard', 'Firewall & Bots', 'Scans & Integrity', 'Access & Auth', 'Activity Log', 'Database & Recovery', 'Central', 'Settings' )
		=== array_column( $visible, 'menu_title' )
);
check(
	'submenu slugs in IA order',
	array( 'ab-security-shield', 'ab-security-shield-firewall', 'ab-security-shield-scans', 'ab-security-shield-access', 'ab-security-shield-activity-log', 'ab-security-shield-database', 'ab-security-shield-central', 'ab-security-shield-settings' )
		=== array_column( $visible, 'slug' )
);
$hidden = array_values(
	array_filter(
		$menus,
		static function ( $menu ) {
			return 'submenu' === $menu['type'] && null === $menu['parent'];
		}
	)
);
check( 'setup wizard stays hidden-accessible', 1 === count( $hidden ) && 'ab-security-shield-setup' === $hidden[0]['slug'] );
check(
	'all menus require manage_options',
	array_reduce(
		$menus,
		static function ( $carry, $menu ) {
			return $carry && 'manage_options' === $menu['capability'];
		},
		true
	)
);

// --- Tab groups, routing and legacy redirects ---------------------------
$groups = AdminMenu::groups();
check( 'four tab groups', array( 'firewall', 'scans', 'access', 'database' ) === array_keys( $groups ) );
check( 'firewall tabs', array( 'waf', 'bots' ) === array_keys( $groups['firewall']['tabs'] ) );
check( 'scans tabs', array( 'malware', 'quarantine', 'file-integrity', 'vulnerabilities' ) === array_keys( $groups['scans']['tabs'] ) );
check( 'access tabs', array( 'lockouts', 'ip-country', 'sessions', 'two-factor' ) === array_keys( $groups['access']['tabs'] ) );
check( 'backup is a tab under database', array( 'database', 'backup' ) === array_keys( $groups['database']['tabs'] ) && 'ab-security-shield-database' === $groups['database']['slug'] );
check( 'valid tab resolves to itself', 'sessions' === AdminMenu::resolve_tab( 'access', 'sessions' ) );
check( 'unknown tab falls back to group default', 'malware' === AdminMenu::resolve_tab( 'scans', 'bogus' ) && 'waf' === AdminMenu::resolve_tab( 'firewall', '' ) );
check( 'tab url carries page and tab', false !== strpos( AdminMenu::tab_url( 'scans', 'file-integrity' ), 'page=ab-security-shield-scans' ) && false !== strpos( AdminMenu::tab_url( 'scans', 'file-integrity' ), 'tab=file-integrity' ) );

$legacy = AdminMenu::legacy_redirect_map();
check(
	'legacy map covers moved slugs only',
	array( 'ab-security-shield-lockouts', 'ab-security-shield-sessions', 'ab-security-shield-file-integrity', 'ab-security-shield-malware-scan', 'ab-security-shield-vulnerabilities', 'ab-security-shield-backup' )
		=== array_keys( $legacy )
);
$target = AdminMenu::legacy_redirect_target(
	'ab-security-shield-backup',
	array(
		'page'        => 'ab-security-shield-backup',
		'abss-backup' => 'created',
		'tab'         => 'evil',
		'nested'      => array( 'x' ),
	)
);
check( 'legacy backup redirects to database backup tab', false !== strpos( $target, 'page=ab-security-shield-database' ) && false !== strpos( $target, 'tab=backup' ) );
check( 'legacy redirect preserves status params', false !== strpos( $target, 'abss-backup=created' ) );
check( 'legacy redirect drops nested params and requested tab', false === strpos( $target, 'nested' ) && false === strpos( $target, 'evil' ) );
// WP 7.2 menu.php 404s unregistered pages before admin_init,
// so the legacy redirect must be hooked on init.
$init_callbacks = isset( $GLOBALS['abss_test_hooks']['init'] ) ? $GLOBALS['abss_test_hooks']['init'] : array();
$legacy_on_init = false;
foreach ( $init_callbacks as $callback ) {
	if ( is_array( $callback ) && 'handle_legacy_redirect' === $callback[1] ) {
		$legacy_on_init = true;
	}
}
check( 'legacy redirect hooked on init (pre-menu.php 404)', $legacy_on_init );
check( 'unmoved slug needs no redirect', null === AdminMenu::legacy_redirect_target( 'ab-security-shield-activity-log', array() ) );
check( 'unknown slug needs no redirect', null === AdminMenu::legacy_redirect_target( 'some-other-plugin', array() ) );

// Tab pages render the existing screens / real summaries.
$_GET = array( 'tab' => 'bots' );
$firewall_html = capture( array( new AdminMenu(), 'render_firewall' ) );
check( 'firewall bots tab shows tab nav without ip-blocking', false !== strpos( $firewall_html, 'abss-tabs' ) && false !== strpos( $firewall_html, 'tab=waf' ) && false === strpos( $firewall_html, 'tab=ip-blocking' ) );
check( 'firewall bots tab shows pipeline, metrics, provider test + settings link', false !== strpos( $firewall_html, 'abss-pipeline' ) && false !== strpos( $firewall_html, 'Failed CAPTCHAs' ) && false !== strpos( $firewall_html, 'Test provider keys' ) && false !== strpos( $firewall_html, '#abss-section-bot' ) && false !== strpos( $firewall_html, 'tab=bot' ) );
$_GET = array( 'tab' => 'bogus' );
$scans_html = capture( array( new AdminMenu(), 'render_scans' ) );
check( 'unknown scans tab renders default malware screen', false !== strpos( $scans_html, 'Malware scan' ) && false !== strpos( $scans_html, 'tab=quarantine' ) && false !== strpos( $scans_html, 'tab=file-integrity' ) );
$_GET = array( 'tab' => 'two-factor' );
$access_html = capture( array( new AdminMenu(), 'render_access' ) );
check( 'access two-factor tab shows status + profile link', false !== strpos( $access_html, 'Two-factor &amp; passkeys' ) && false !== strpos( $access_html, 'profile.php' ) );
$_GET = array( 'tab' => 'backup' );
$database_html = capture( array( new AdminMenu(), 'render_database' ) );
check( 'database backup tab renders backup screen', false !== strpos( $database_html, 'Create a backup now' ) && false !== strpos( $database_html, 'tab=database' ) );
$_GET = array();

// --- Settings registration ----------------------------------------------
foreach ( $GLOBALS['abss_test_hooks']['admin_init'] as $callback ) {
	call_user_func( $callback );
}

check( 'setting registered for abss_settings', 'abss_settings' === $GLOBALS['abss_test_registered']['option'] );
check( 'setting not exposed in REST', false === $GLOBALS['abss_test_registered']['args']['show_in_rest'] );
check( 'eleven sections registered', 11 === count( $GLOBALS['abss_test_sections'] ) );
check( 'all 131 fields registered', 131 === count( $GLOBALS['abss_test_fields'] ) );

// --- Form sanitisation ----------------------------------------------------
$page = new SettingsPage();

// Scoped tab save: unchecked checkboxes absent within the
// submitted tab mean OFF for that tab only; every other tab's
// settings are preserved from the stored value, and keys
// posted outside the scope are ignored.
$clean = $page->sanitize_settings(
	array(
		'_abss_form'            => '1',
		'_abss_scope'           => 'tab-login-ip',
		'_abss_sentinel'        => '1',
		'login_max_attempts'    => '9',
		'vulnerability_api_key' => '',
		'waf_enabled'           => '0',
		'evil_key'              => 'x',
	)
);
check( 'unchecked checkbox in tab becomes off', false === $clean['login_protection_enabled'] );
check( 'submitted number kept', 9 === $clean['login_max_attempts'] );
check( 'other tab secret preserved on login save', 'SECRET-KEY-12345' === $clean['vulnerability_api_key'] );
check( 'out-of-scope boolean ignored, not switched off', true === $clean['waf_enabled'] );
check( 'form marker not stored', ! array_key_exists( '_abss_form', $clean ) );
check( 'scope/sentinel not stored', ! array_key_exists( '_abss_scope', $clean ) && ! array_key_exists( '_abss_sentinel', $clean ) );
check( 'unknown key removed', ! array_key_exists( 'evil_key', $clean ) );

// Blank API key field on its own tab means "keep the saved key".
$clean = $page->sanitize_settings(
	array(
		'_abss_form'            => '1',
		'_abss_scope'           => 'tab-scans',
		'_abss_sentinel'        => '1',
		'vulnerability_api_key' => '',
	)
);
check( 'blank API key keeps saved key', 'SECRET-KEY-12345' === $clean['vulnerability_api_key'] );
check( 'scans save preserves login boolean', true === $clean['login_protection_enabled'] );

// Clear checkbox removes the key; a new key replaces it.
$clean = $page->sanitize_settings(
	array(
		'_abss_form'                  => '1',
		'_abss_scope'                 => 'tab-scans',
		'_abss_sentinel'              => '1',
		'clear_vulnerability_api_key' => '1',
		'vulnerability_api_key'       => '',
	)
);
check( 'clear checkbox removes API key', '' === $clean['vulnerability_api_key'] );
check( 'clear flag not stored', ! array_key_exists( 'clear_vulnerability_api_key', $clean ) );

$clean = $page->sanitize_settings(
	array(
		'_abss_form'            => '1',
		'_abss_scope'           => 'tab-scans',
		'_abss_sentinel'        => '1',
		'vulnerability_api_key' => 'NEW-KEY-678',
	)
);
check( 'new API key replaces saved key', 'NEW-KEY-678' === $clean['vulnerability_api_key'] );

// Missing sentinel (max_input_vars truncation / stale form):
// refuse with a warning, change nothing.
$GLOBALS['abss_test_settings_errors'] = array();
$before_truncated                     = Settings::all();
$clean                                = $page->sanitize_settings(
	array(
		'_abss_form'         => '1',
		'_abss_scope'        => 'tab-license',
		'license_online_url' => 'https://licenses.example.org/check',
	)
);
check( 'sentinel missing refuses save unchanged', $before_truncated === $clean );
check(
	'sentinel missing warns about incomplete submission',
	1 === count( $GLOBALS['abss_test_settings_errors'] )
	&& 'abss_incomplete_form' === $GLOBALS['abss_test_settings_errors'][0]['code']
	&& false !== strpos( $GLOBALS['abss_test_settings_errors'][0]['message'], 'max_input_vars' )
);

// Unknown scope is refused too, never guessed from posted keys.
$GLOBALS['abss_test_settings_errors'] = array();
$clean                                = $page->sanitize_settings(
	array(
		'_abss_form'     => '1',
		'_abss_scope'    => 'tab-bogus',
		'_abss_sentinel' => '1',
		'waf_enabled'    => '0',
	)
);
check( 'unknown scope refuses save unchanged', $before_truncated === $clean && true === $clean['waf_enabled'] );
check( 'unknown scope warns', 1 === count( $GLOBALS['abss_test_settings_errors'] ) );

// Non-form writes (reset) must really clear the key.
$clean = $page->sanitize_settings( Settings::defaults() );
check( 'reset-style write clears API key', '' === $clean['vulnerability_api_key'] );

// --- Dashboard rendering --------------------------------------------------
$dashboard_html = capture( array( new DashboardPage(), 'render' ) );
check( 'dashboard shows KPI strip', false !== strpos( $dashboard_html, 'abss-kpi-grid' ) && false !== strpos( $dashboard_html, 'Firewall (7 days)' ) && false !== strpos( $dashboard_html, 'Lockouts &amp; bots (7 days)' ) );
check( 'dashboard shows action-needed panel with real issues', false !== strpos( $dashboard_html, 'Action needed' ) && false !== strpos( $dashboard_html, 'Not blocking' ) );
check( 'dashboard shows module posture grid', false !== strpos( $dashboard_html, 'Module posture' ) && false !== strpos( $dashboard_html, 'abss-posture-grid' ) );
check( 'dashboard malware KPI honest when not run', false !== strpos( $dashboard_html, 'Not yet run' ) );
check( 'dashboard has no bypass banner without constants', false === strpos( $dashboard_html, 'abss-bypass-banner' ) && array() === DashboardPage::bypassed_modules() );
check( 'dashboard pills carry icons, never colour-only', false !== strpos( $dashboard_html, 'abss-pill abss-pill-' ) && false !== strpos( $dashboard_html, 'dashicons-' ) );
check( 'dashboard links into tab groups', false !== strpos( $dashboard_html, 'page=ab-security-shield-scans' ) && false !== strpos( $dashboard_html, 'tab=malware' ) && false !== strpos( $dashboard_html, 'page=ab-security-shield-access' ) );
check( 'dashboard no longer says coming phase 2', false === strpos( $dashboard_html, 'Coming in Phase 2' ) );
check( 'dashboard shows no coming phases', false === strpos( $dashboard_html, 'Coming in Phase' ) );
check( 'dashboard no longer says coming phase 4', false === strpos( $dashboard_html, 'Coming in Phase 4' ) );
check( 'dashboard no longer says coming phase 5', false === strpos( $dashboard_html, 'Coming in Phase 5' ) );
check( 'dashboard no longer says coming phase 3', false === strpos( $dashboard_html, 'Coming in Phase 3' ) );
check( 'dashboard hardening count shown', false !== strpos( $dashboard_html, '6 of 11 hardening options selected' ) );
check( 'dashboard shows honest module states', false !== strpos( $dashboard_html, 'Monitor mode' ) || false !== strpos( $dashboard_html, 'Not blocking' ) );
check( 'dashboard has no security score', false === stripos( $dashboard_html, 'score' ) );
check( 'dashboard links to settings sections', false !== strpos( $dashboard_html, '#abss-section-login' ) && false !== strpos( $dashboard_html, 'tab=login-ip' ) );
check( 'dashboard never prints API key', false === strpos( $dashboard_html, 'SECRET-KEY-12345' ) );
check( 'dashboard shows alert recipient', false !== strpos( $dashboard_html, 'owner@example.com' ) );

// --- Settings rendering ---------------------------------------------------
// v2.4.0: seven tabs. Render every tab; $settings_html is the
// concatenation for content checks that predate tabs.
$settings_tabs_html = array();
foreach ( array_keys( SettingsPage::tabs() ) as $settings_tab ) {
	$_GET = array( 'tab' => $settings_tab );
	$settings_tabs_html[ $settings_tab ] = capture( array( new SettingsPage(), 'render' ) );
}
$_GET          = array();
$settings_html = implode( "\n", $settings_tabs_html );
check( 'settings form posts to options.php', false !== strpos( $settings_html, 'action="options.php"' ) );
check( 'settings form carries marker', false !== strpos( $settings_html, '[_abss_form]' ) );
check( 'every settings tab posts scope and sentinel, no hidden carry', 8 === substr_count( $settings_html, '[_abss_scope]' ) && 8 === substr_count( $settings_html, '[_abss_sentinel]' ) && false === strpos( $settings_tabs_html['license'], 'abss_settings[ip_blocklist]' ) && false === strpos( $settings_tabs_html['license'], 'abss_settings[login_protection_enabled]' ) );
check( 'settings page never prints API key', false === strpos( $settings_html, 'SECRET-KEY-12345' ) );
check( 'saved key placeholder shown', false !== strpos( $settings_html, 'leave blank to keep it' ) );
check( 'remove-key checkbox shown', false !== strpos( $settings_html, 'Remove the saved key' ) );
check( 'risky XML-RPC warning shown', false !== strpos( $settings_html, 'breaks Jetpack' ) );
check( 'risky toggles carry confirm data', false !== strpos( $settings_html, 'abss-risky-toggle' ) );
check( 'current IP hint shown', false !== strpos( $settings_html, '203.0.113.99' ) );
check( 'reset form with nonce shown', false !== strpos( $settings_html, 'nonce-for-abss_reset_settings' ) );
check( 'section anchors present', false !== strpos( $settings_html, 'id="abss-section-hardening"' ) );
check( 'require-admins warning text renders', false !== strpos( $settings_html, 'Only enable after at least one administrator has enrolled' ) );
check( 'no boolean warning renders as Careful 1', false === strpos( $settings_html, 'Careful:</strong> 1' ) && false === strpos( $settings_html, 'data-confirm="1"' ) );
check( 'settings tab nav markup present', false !== strpos( $settings_html, 'abss-tabs' ) && false !== strpos( $settings_html, 'tab=two-factor' ) && false !== strpos( $settings_html, 'id="abss-section-two_factor"' ) );
$admin_css = file_get_contents( dirname( __DIR__, 2 ) . '/assets/css/admin.css' );
check( 'section nav links have margin spacing fallback', false !== strpos( $admin_css, '.abss-wrap .abss-section-nav a' ) && false !== strpos( $admin_css, 'margin: 0 16px 4px 0' ) );
$admin_js = file_get_contents( dirname( __DIR__, 2 ) . '/assets/js/admin.js' );
check( 'design tokens present', false !== strpos( $admin_css, '--abss-bg: #f0f0f1' ) && false !== strpos( $admin_css, '--abss-danger-border: #d63638' ) && false !== strpos( $admin_css, 'max-width: 1320px' ) );
check( 'drawer, save bar, tabs, KPI and posture styles present', false !== strpos( $admin_css, '.abss-drawer' ) && false !== strpos( $admin_css, 'width: 480px' ) && false !== strpos( $admin_css, '.abss-save-bar' ) && false !== strpos( $admin_css, '.abss-kpi-grid' ) && false !== strpos( $admin_css, '.abss-posture-grid' ) && false !== strpos( $admin_css, '.abss-table-wrap' ) && false !== strpos( $admin_css, '.abss-segmented' ) );
check( 'responsive single-column breakpoint present', false !== strpos( $admin_css, '@media (max-width: 782px)' ) );
check( 'legacy pill classes still styled', false !== strpos( $admin_css, '.abss-pill-on' ) && false !== strpos( $admin_css, '.abss-pill-off' ) && false !== strpos( $admin_css, '.abss-pill-phase' ) );
check( 'JS drawer focus trap and Esc present', false !== strpos( $admin_js, 'data-abss-drawer-open' ) && false !== strpos( $admin_js, 'Escape' ) && false !== strpos( $admin_js, 'data-abss-save-bar' ) );
check( 'JS confirmations preserved', false !== strpos( $admin_js, 'abss-risky-toggle' ) && false !== strpos( $admin_js, 'abss-confirm' ) );

$ui_pill = ABSecurityShield\Admin\Ui::pill( '<b>On</b>', 'ok' );
check( 'ui pill escapes label and carries icon', false !== strpos( $ui_pill, 'abss-pill-ok' ) && false !== strpos( $ui_pill, 'dashicons-yes-alt' ) && false === strpos( $ui_pill, '<b>On</b>' ) );
check( 'ui pill unknown tone falls back to neutral', false !== strpos( ABSecurityShield\Admin\Ui::pill( 'X', 'bogus' ), 'abss-pill-neutral' ) );
$ui_tabs = ABSecurityShield\Admin\Ui::tabs( array( 'a' => array( 'label' => 'A', 'url' => 'https://example.test/?tab=a' ) ), 'a' );
check( 'ui tabs mark current tab', false !== strpos( $ui_tabs, 'nav-tab-active' ) && false !== strpos( $ui_tabs, 'aria-current="page"' ) );
$ui_drawer = ABSecurityShield\Admin\Ui::drawer_open( 'abss-test-drawer', 'Details' ) . ABSecurityShield\Admin\Ui::drawer_close();
check( 'ui drawer shell is a hidden dialog', false !== strpos( $ui_drawer, 'role="dialog"' ) && false !== strpos( $ui_drawer, 'aria-modal="true"' ) && false !== strpos( $ui_drawer, 'hidden' ) );
check( 'ui save bar starts hidden for no-JS', false !== strpos( ABSecurityShield\Admin\Ui::save_bar(), 'data-abss-save-bar hidden' ) );
check( 'ui table wrapper scrolls', false !== strpos( ABSecurityShield\Admin\Ui::table_open(), 'abss-table-wrap' ) );

// --- Batch C settings UI -----------------------------------------------------
check( 'Permissions-Policy field shown', false !== strpos( $settings_html, 'Permissions-Policy header' ) );
check( 'COOP field with popup warning shown', false !== strpos( $settings_html, 'Cross-Origin-Opener-Policy' ) && false !== strpos( $settings_html, 'PayPal/Stripe checkout popups' ) );
check( 'CSP mode field with enforce warning shown', false !== strpos( $settings_html, 'Content Security Policy (CSP)' ) && false !== strpos( $settings_html, 'ABSS_DISABLE_CSP' ) );
check( 'CSP enforce select carries confirm', false !== strpos( $settings_html, 'abss-risky-select' ) && false !== strpos( $settings_html, 'data-confirm-value="enforce"' ) );
check( 'CSP policy textarea shows starter policy', false !== strpos( $settings_html, 'frame-ancestors' ) );
check( 'correlation toggle shown', false !== strpos( $settings_html, 'Suspicious-activity correlation' ) );

check( 'learning mode option shown', false !== strpos( $settings_html, 'Learning (monitor + record contexts' ) );
check( 'custom rules editor shown', false !== strpos( $settings_html, 'Custom WAF rules' ) && false !== strpos( $settings_html, '[waf_custom_rules][0][pattern]' ) );
check( 'proxy diagnostics + CF refresh shown', false !== strpos( $settings_html, 'Trusted-proxy diagnostics' ) && false !== strpos( $settings_html, 'nonce-for-abss_cf_refresh' ) );
check( 'learning/exclusions panels shown', false !== strpos( $settings_html, 'WAF learning entries' ) && false !== strpos( $settings_html, 'WAF exclusions' ) );
check( 'HSTS + xmlrpc mode + sensitive files shown', false !== strpos( $settings_html, 'HSTS (Strict-Transport-Security)' ) && false !== strpos( $settings_html, 'Disable pingback methods only' ) && false !== strpos( $settings_html, 'Sensitive files &amp; directory browsing' ) || false !== strpos( $settings_html, 'Sensitive files' ) );

// --- Batch 3: settings tabs -----------------------------------------------
// Seven tabs in order, routing fallback, old section anchors map
// to their new tab, sticky save bar + no-JS submit on every tab,
// safe/risky hardening separation, masked secrets with Replace.
check( 'eight settings tabs in order', array( 'waf', 'login-ip', 'bot', 'hardening', 'scans', 'two-factor', 'alerts', 'license' ) === array_keys( SettingsPage::tabs() ) );
check( 'settings tab labels', 'WAF & Rate Limiting' === SettingsPage::tabs()['waf'] && 'Alerts / Feeds / Logs' === SettingsPage::tabs()['alerts'] );
check( 'unknown settings tab falls back to waf', 'waf' === SettingsPage::resolve_tab( 'bogus' ) && 'bot' === SettingsPage::resolve_tab( 'bot' ) );
check( 'old section anchors map to tabs', false !== strpos( SettingsPage::url_for_section( 'ip_blocking' ), 'tab=login-ip' ) && false !== strpos( SettingsPage::url_for_section( 'ip_blocking' ), '#abss-section-ip_blocking' ) && false !== strpos( SettingsPage::url_for_section( 'backup' ), 'tab=scans' ) && false !== strpos( SettingsPage::url_for_section( 'log' ), 'tab=alerts' ) );
foreach ( $settings_tabs_html as $tab_key => $tab_html ) {
	check( "settings tab {$tab_key} has save bar, submit, single h1", false !== strpos( $tab_html, 'data-abss-save-bar' ) && false !== strpos( $tab_html, 'Save settings' ) && 1 === substr_count( $tab_html, '<h1>' ) && false !== strpos( $tab_html, 'action="options.php"' ) );
}
check( 'hardening safe/risky groups separated', false !== strpos( $settings_tabs_html['hardening'], 'abss-hardening-safe' ) && false !== strpos( $settings_tabs_html['hardening'], 'abss-hardening-risky' ) && strpos( $settings_tabs_html['hardening'], 'Safe toggles' ) < strpos( $settings_tabs_html['hardening'], 'Risky toggles' ) );
check( 'feed fields on alerts tab, not waf tab', false !== strpos( $settings_tabs_html['alerts'], 'abss_settings[waf_rule_feed_url]' ) && false !== strpos( $settings_tabs_html['alerts'], 'abss_settings[threat_ip_feed_url]' ) && false === strpos( $settings_tabs_html['waf'], 'id="abss-field-waf_rule_feed_url"' ) );
check( 'backup schedule on scans tab', false !== strpos( $settings_tabs_html['scans'], 'id="abss-field-backup_schedule"' ) );
check( 'secret replace toggle shown, secret never echoed', false !== strpos( $settings_tabs_html['scans'], 'abss-secret-replace' ) && false !== strpos( $settings_tabs_html['scans'], 'Replace saved secret' ) && false === strpos( $settings_html, 'SECRET-KEY-12345' ) );
check( 'two-factor tab links sessions + profile', false !== strpos( $settings_tabs_html['two-factor'], 'tab=sessions' ) && false !== strpos( $settings_tabs_html['two-factor'], 'profile.php' ) );

// abss-status notices render visibly on the settings page.
$_GET        = array(
	'tab'         => 'waf',
	'abss-status' => 'exclusion-added',
);
$notice_html = capture( array( new SettingsPage(), 'render' ) );
check( 'exclusion status notice visible', false !== strpos( $notice_html, 'notice-success' ) && false !== strpos( $notice_html, 'WAF exclusion added' ) );
$_GET        = array(
	'tab'         => 'login-ip',
	'abss-status' => 'cf-refresh-failed',
);
$notice_html = capture( array( new SettingsPage(), 'render' ) );
check( 'cf refresh failure notice visible', false !== strpos( $notice_html, 'notice-error' ) && false !== strpos( $notice_html, 'could not be refreshed' ) );
$_GET        = array(
	'tab'         => 'bot',
	'abss-status' => 'bot-test-error',
);
$notice_html = capture( array( new SettingsPage(), 'render' ) );
check( 'bot test status notice visible', false !== strpos( $notice_html, 'CAPTCHA provider test reported a problem' ) );
$_GET        = array(
	'tab'         => 'waf',
	'abss-status' => 'bogus-status',
);
$notice_html = capture( array( new SettingsPage(), 'render' ) );
check( 'unknown status renders no notice, value not output', false === strpos( $notice_html, 'bogus-status' ) );
$_GET = array();

// Per-tab save round-trip through the real rendered form and the
// real sanitiser: seed distinctive values everywhere (secrets,
// exclusions, custom rules, lists, central role, mixed booleans),
// submit each tab's form as a browser would with one field
// changed, and assert every other setting is preserved exactly.
$settings_snapshot = Settings::all();
Settings::update(
	array(
		'login_max_attempts'          => 7,
		'login_allowlist'             => array( '203.0.113.10', '198.51.100.0/24' ),
		'ip_blocklist'                => array( '192.0.2.55' ),
		'blocked_countries'           => array( 'XX', 'YY' ),
		'bot_honeypot_enabled'        => false,
		'bot_captcha_secret_key'      => 'BOT-SECRET-999',
		'waf_mode'                    => 'learning',
		'waf_custom_rules'            => array(
			array(
				'pattern' => 'evilbot',
				'action'  => 'block',
				'label'   => 'Known bad bot',
			),
		),
		'waf_exclusions'              => array(
			array(
				'path'  => '/checkout/',
				'param' => 'note',
				'rule'  => 'sqli',
			),
		),
		'waf_rule_feed_secret'        => 'feed-secret-1234567890',
		'threat_ip_feed_secret'       => 'threat-secret-12345678',
		'vulnerability_api_key'       => 'SECRET-KEY-12345',
		'central_role'                => 'agent',
		'hardening_csp_policy'        => "default-src 'self'; frame-ancestors 'none'",
		'alerts_email'                => 'alerts@example.com',
		'activity_log_retention_days' => 45,
	)
);
$seeded_settings = Settings::all();

// Simulate a browser submission of the options.php form in $html:
// checked checkboxes only, selected options, textarea contents,
// blank password fields. Returns the abss_settings input array.
$simulate_tab_submit = static function ( $html ) {
	$form_start = strpos( $html, 'action="options.php"' );
	$form_end   = strpos( $html, '</form>', $form_start );
	$form       = substr( $html, $form_start, $form_end - $form_start );
	$pairs      = array();
	preg_match_all( '/<input[^>]*>/', $form, $inputs );
	foreach ( $inputs[0] as $input ) {
		if ( ! preg_match( '/name="([^"]+)"/', $input, $name_match ) ) {
			continue;
		}
		$type = preg_match( '/type="([^"]+)"/', $input, $type_match ) ? $type_match[1] : 'text';
		if ( 'submit' === $type || 'button' === $type ) {
			continue;
		}
		if ( ( 'checkbox' === $type || 'radio' === $type ) && false === strpos( $input, 'checked' ) ) {
			continue;
		}
		$value   = preg_match( '/value="([^"]*)"/', $input, $value_match ) ? html_entity_decode( $value_match[1], ENT_QUOTES ) : '';
		$pairs[] = urlencode( html_entity_decode( $name_match[1], ENT_QUOTES ) ) . '=' . urlencode( $value );
	}
	preg_match_all( '/<select[^>]*name="([^"]+)"[^>]*>(.*?)<\/select>/s', $form, $selects, PREG_SET_ORDER );
	foreach ( $selects as $select ) {
		$value   = preg_match( '/<option value="([^"]*)"[^>]*selected/', $select[2], $option_match ) ? html_entity_decode( $option_match[1], ENT_QUOTES ) : '';
		$pairs[] = urlencode( html_entity_decode( $select[1], ENT_QUOTES ) ) . '=' . urlencode( $value );
	}
	preg_match_all( '/<textarea[^>]*name="([^"]+)"[^>]*>(.*?)<\/textarea>/s', $form, $textareas, PREG_SET_ORDER );
	foreach ( $textareas as $textarea ) {
		$pairs[] = urlencode( html_entity_decode( $textarea[1], ENT_QUOTES ) ) . '=' . urlencode( html_entity_decode( $textarea[2], ENT_QUOTES ) );
	}
	parse_str( implode( '&', $pairs ), $post );
	return isset( $post['abss_settings'] ) && is_array( $post['abss_settings'] ) ? $post['abss_settings'] : array();
};

$tab_changes = array(
	'waf'        => array( 'waf_rate_limit_per_minute', '77', 77 ),
	'login-ip'   => array( 'login_max_attempts', '9', 9 ),
	'bot'        => array( 'bot_risk_threshold', '5', 5 ),
	'hardening'  => array( 'hsts_max_age', '86400', 86400 ),
	'scans'      => array( 'backup_retention', '9', 9 ),
	'two-factor' => array( 'two_factor_enabled', '1', true ),
	'alerts'     => array( 'alerts_throttle_minutes', '30', 30 ),
	'license'    => array( 'license_online_enabled', '1', true ),
);
foreach ( $tab_changes as $tab_key => $change ) {
	$_GET     = array( 'tab' => $tab_key );
	$tab_html = capture( array( new SettingsPage(), 'render' ) );
	check( "tab {$tab_key} never echoes secrets", false === strpos( $tab_html, 'SECRET-KEY-12345' ) && false === strpos( $tab_html, 'BOT-SECRET-999' ) && false === strpos( $tab_html, 'feed-secret-1234567890' ) && false === strpos( $tab_html, 'threat-secret-12345678' ) );
	$input                  = $simulate_tab_submit( $tab_html );
	$input[ $change[0] ]    = $change[1];
	$clean                  = $page->sanitize_settings( $input );
	$expected               = $seeded_settings;
	$expected[ $change[0] ] = $change[2];
	$diff_keys              = array();
	foreach ( $expected as $key => $value ) {
		if ( ! array_key_exists( $key, $clean ) || $clean[ $key ] !== $value ) {
			$diff_keys[] = $key;
		}
	}
	check( "tab {$tab_key} save changes only {$change[0]}" . ( $diff_keys ? ' (diff: ' . implode( ',', $diff_keys ) . ')' : '' ), array() === $diff_keys && $change[2] === $clean[ $change[0] ] );
}
$_GET = array();

// Audit item 2: a huge blocklist elsewhere must not endanger
// an innocent License-tab save. The rendered form posts only
// the license fields (far below max_input_vars=1000, no
// blocklist entries, sentinel last), and the merge preserves
// every boolean and list from the stored settings.
$huge_blocklist = array();
for ( $i = 0; $i < 1500; $i++ ) {
	$huge_blocklist[] = '10.' . intdiv( $i, 65536 ) . '.' . intdiv( $i % 65536, 256 ) . '.' . ( $i % 256 );
}
Settings::update( array( 'ip_blocklist' => $huge_blocklist ) );
$seeded_huge = Settings::all();
check( 'huge blocklist seeded over 1000 entries', 1500 === count( $seeded_huge['ip_blocklist'] ) );
$_GET        = array( 'tab' => 'license' );
$license_html = capture( array( new SettingsPage(), 'render' ) );
$_GET         = array();
check( 'license form carries no blocklist entries', false === strpos( $license_html, 'abss_settings[ip_blocklist]' ) && false === strpos( $license_html, '10.0.5.220' ) );
check( 'license form posts scope and sentinel', false !== strpos( $license_html, 'abss_settings[_abss_scope]' ) && false !== strpos( $license_html, 'value="tab-license"' ) && false !== strpos( $license_html, 'abss_settings[_abss_sentinel]' ) );
$form_start   = strpos( $license_html, 'action="options.php"' );
$form_html    = substr( $license_html, $form_start, strpos( $license_html, '</form>', $form_start ) - $form_start );
check( 'sentinel is the last control in the form', strrpos( $form_html, '_abss_sentinel' ) > strrpos( $form_html, 'license_online_url' ) && strrpos( $form_html, '_abss_sentinel' ) > strrpos( $form_html, 'name="submit"' ) );
$input                          = $simulate_tab_submit( $license_html );
$input['license_online_enabled'] = '1';
$clean                          = $page->sanitize_settings( $input );
check( 'license save applies its own change', true === $clean['license_online_enabled'] );
check( 'license save preserves huge blocklist exactly', $seeded_huge['ip_blocklist'] === $clean['ip_blocklist'] );
check( 'license save preserves booleans and lists', true === $clean['login_protection_enabled'] && false === $clean['bot_honeypot_enabled'] && $seeded_huge['login_allowlist'] === $clean['login_allowlist'] && $seeded_huge['blocked_countries'] === $clean['blocked_countries'] && $seeded_huge['waf_exclusions'] === $clean['waf_exclusions'] );
check( 'license save preserves secrets', 'SECRET-KEY-12345' === $clean['vulnerability_api_key'] && 'BOT-SECRET-999' === $clean['bot_captcha_secret_key'] );

// Simulated truncated POST (>1000 input vars, tail cut off so
// the sentinel never arrives): refuse, warn, change nothing.
$GLOBALS['abss_test_settings_errors'] = array();
$truncated                            = $input;
unset( $truncated['_abss_sentinel'] );
for ( $i = 0; $i < 1200; $i++ ) {
	$truncated[ 'filler_' . $i ] = 'x';
}
$clean = $page->sanitize_settings( $truncated );
check( 'truncated submission refused unchanged', $seeded_huge === $clean );
check( 'truncated submission warns', 1 === count( $GLOBALS['abss_test_settings_errors'] ) && 'abss_incomplete_form' === $GLOBALS['abss_test_settings_errors'][0]['code'] );

// Out-of-scope posted values (stale carry / tampering) are
// ignored even with a valid scope and sentinel.
$tampered = $input;
$tampered['login_protection_enabled']    = '0';
$tampered['ip_blocklist']                = array();
$tampered['hardening_disable_xmlrpc']    = '1';
$tampered['clear_bot_captcha_secret_key'] = '1';
$tampered['central_role']                = 'hub';
$clean                                   = $page->sanitize_settings( $tampered );
check( 'out-of-scope tamper cannot disable protections', true === $clean['login_protection_enabled'] && 1500 === count( $clean['ip_blocklist'] ) );
check( 'derived legacy key posted out of scope ignored', 'default' === $clean['xmlrpc_mode'] && false === $clean['hardening_disable_xmlrpc'] );
check( 'out-of-scope clear-secret ignored', 'BOT-SECRET-999' === $clean['bot_captcha_secret_key'] );
check( 'out-of-scope central role ignored', 'agent' === $clean['central_role'] );

// Audit item 3 through the real hardening tab form: every
// XML-RPC transition round-trips, including disable_all back
// to default (previously stuck), with the legacy key derived.
foreach ( array( 'disable_all', 'default', 'disable_pingback', 'disable_all', 'default' ) as $xmlrpc_mode ) {
	Settings::update( array( 'xmlrpc_mode' => 'disable_all' ) );
	$_GET          = array( 'tab' => 'hardening' );
	$hardening_html = capture( array( new SettingsPage(), 'render' ) );
	$_GET           = array();
	$input          = $simulate_tab_submit( $hardening_html );
	$input['xmlrpc_mode'] = $xmlrpc_mode;
	// A stale derived legacy value in the submission must not win.
	$input['hardening_disable_xmlrpc'] = '1';
	$clean          = $page->sanitize_settings( $input );
	check(
		"hardening tab xmlrpc_mode {$xmlrpc_mode} round-trips",
		$xmlrpc_mode === $clean['xmlrpc_mode']
		&& ( 'disable_all' === $xmlrpc_mode ) === $clean['hardening_disable_xmlrpc']
		&& 1500 === count( $clean['ip_blocklist'] )
	);
	update_option( Settings::OPTION_NAME, $clean );
	Settings::clear_cache();
}
Settings::update( array( 'xmlrpc_mode' => 'default' ) );

// Restore pre-seed settings for the checks below.
update_option( Settings::OPTION_NAME, $settings_snapshot );
Settings::clear_cache();

// --- Asset loading scope --------------------------------------------------
$menu = new AdminMenu();
$menu->register_menu();
$GLOBALS['abss_test_enqueued'] = array();
$menu->enqueue_assets( 'plugins.php' );
check( 'assets not loaded on other admin pages', 0 === count( $GLOBALS['abss_test_enqueued'] ) );

$GLOBALS['abss_test_enqueued'] = array();
$menu->enqueue_assets( 'ab-security-shield_page_ab-security-shield-firewall' );
check( 'assets loaded on tab-group pages', 2 === count( $GLOBALS['abss_test_enqueued'] ) );

$GLOBALS['abss_test_enqueued'] = array();
$menu->enqueue_assets( 'toplevel_page_ab-security-shield' );
check( 'assets loaded on dashboard page', 2 === count( $GLOBALS['abss_test_enqueued'] ) );
check( 'asset version is filemtime based', is_numeric( $GLOBALS['abss_test_enqueued'][0][3] ) );


// --- Batch 2 screens -------------------------------------------------------
use ABSecurityShield\Admin\ActivityLogPage;
use ABSecurityShield\Admin\CentralPage;
use ABSecurityShield\Admin\DatabasePage;
use ABSecurityShield\Admin\SettingsForm;
use ABSecurityShield\Admin\TwoFactorProfile;

// Secrets seeded for masking checks on the extracted-control tabs.
Settings::update( array( 'bot_captcha_secret_key' => 'BOT-SECRET-999' ) );

// Partial settings form: only the visible fields plus scope
// and sentinel are posted (no hidden carry of every setting);
// the server-side merge preserves unrelated booleans, secrets
// and exclusions when only the WAF mode changes.
Settings::update(
	array(
		'login_protection_enabled' => true,
		'bot_honeypot_enabled'     => false,
		'waf_exclusions'           => array(
			array(
				'path'  => '/checkout/',
				'param' => 'note',
				'rule'  => 'sqli',
			),
		),
	)
);
$partial_html = capture(
	static function () {
		SettingsForm::open( array( 'waf_enabled', 'waf_mode' ) );
		echo '<input type="checkbox" name="abss_settings[waf_enabled]" value="1" checked />';
		echo '<input type="radio" name="abss_settings[waf_mode]" value="block" checked />';
		SettingsForm::close();
	}
);
check( 'partial form posts registered scope', false !== strpos( $partial_html, 'abss_settings[_abss_scope]' ) && false !== strpos( $partial_html, 'value="partial-firewall-mode"' ) );
check( 'partial form carries no other settings', false === strpos( $partial_html, 'login_protection_enabled' ) && false === strpos( $partial_html, 'ip_blocklist' ) && false === strpos( $partial_html, 'hardening_disable_xmlrpc' ) );
check( 'partial form never echoes secrets', false === strpos( $partial_html, 'BOT-SECRET-999' ) && false === strpos( $partial_html, 'SECRET-KEY-12345' ) && false === strpos( $partial_html, 'NEW-KEY-678' ) );
check( 'partial form sentinel after visible fields', strrpos( $partial_html, '_abss_sentinel' ) > strrpos( $partial_html, 'waf_mode' ) );
$carry_clean = $page->sanitize_settings(
	array(
		'_abss_form'     => '1',
		'_abss_scope'    => 'partial-firewall-mode',
		'_abss_sentinel' => '1',
		'waf_enabled'    => '1',
		'waf_mode'       => 'block',
	)
);
check( 'partial form changes only the visible field', 'block' === $carry_clean['waf_mode'] );
check( 'partial form preserves unrelated booleans', true === $carry_clean['login_protection_enabled'] && false === $carry_clean['bot_honeypot_enabled'] );
check( 'partial form preserves saved secrets', 'BOT-SECRET-999' === $carry_clean['bot_captcha_secret_key'] );
check( 'partial form preserves WAF exclusions', 1 === count( $carry_clean['waf_exclusions'] ) && '/checkout/' === $carry_clean['waf_exclusions'][0]['path'] );
// Unchecked visible checkbox in a partial form means OFF for
// that field only.
$carry_clean = $page->sanitize_settings(
	array(
		'_abss_form'     => '1',
		'_abss_scope'    => 'partial-firewall-mode',
		'_abss_sentinel' => '1',
		'waf_mode'       => 'monitor',
	)
);
check( 'partial form unchecked checkbox off, others preserved', false === $carry_clean['waf_enabled'] && true === $carry_clean['login_protection_enabled'] );

// WAF tab: segmented mode with Block confirm, coverage, learning
// table with escaped drawer, custom rules, no secret output.
update_option(
	'abss_waf_learning',
	array(
		array(
			'rule'       => 'sqli<script>',
			'path'       => '/search/"><script>alert(1)</script>',
			'param'      => 'q" onmouseover="x',
			'count'      => 7,
			'first_seen' => time() - 3600,
			'last_seen'  => time(),
		),
	)
);
$_GET     = array( 'tab' => 'waf' );
$waf_html = capture( array( new AdminMenu(), 'render_firewall' ) );
check( 'waf tab segmented mode confirms Block', false !== strpos( $waf_html, 'abss-segmented' ) && false !== strpos( $waf_html, 'data-abss-confirm-value="block"' ) && false !== strpos( $waf_html, 'abss_settings[waf_mode]' ) );
check( 'waf tab coverage bar 7d/30d', false !== strpos( $waf_html, 'abss-coverage-bar' ) && false !== strpos( $waf_html, 'Last 7 days' ) && false !== strpos( $waf_html, 'Last 30 days' ) );
check( 'waf learning table columns', false !== strpos( $waf_html, 'Last seen' ) && false !== strpos( $waf_html, 'Add exclusion' ) );
check( 'waf learning drawer + noscript fallback, never auto', false !== strpos( $waf_html, 'data-abss-drawer-open="abss-exclusion-0"' ) && false !== strpos( $waf_html, '<noscript>' ) && false !== strpos( $waf_html, 'abss_waf_add_exclusion' ) );
check( 'waf learning entry escaped everywhere', false === strpos( $waf_html, '<script>alert(1)</script>' ) && false === strpos( $waf_html, 'onmouseover="x' ) );
check( 'waf custom rules + rate limit controls extracted', false !== strpos( $waf_html, '[waf_custom_rules][0][pattern]' ) && false !== strpos( $waf_html, 'abss_settings[waf_rate_limit_per_minute]' ) );
check( 'waf tab posts via options.php and hides secrets', false !== strpos( $waf_html, 'action="options.php"' ) && false === strpos( $waf_html, 'BOT-SECRET-999' ) );
check( 'waf tab single h1, no nested wrap', 1 === substr_count( $waf_html, '<h1>' ) && 1 === substr_count( $waf_html, 'class="wrap abss-wrap"' ) );

// Bots tab secret masking (provider form).
$_GET      = array( 'tab' => 'bots' );
$bots_html = capture( array( new AdminMenu(), 'render_firewall' ) );
check( 'bots tab masks saved CAPTCHA secret with replace behaviour', false === strpos( $bots_html, 'BOT-SECRET-999' ) && false !== strpos( $bots_html, 'leave blank to keep it' ) && false !== strpos( $bots_html, 'clear_bot_captcha_secret_key' ) );
check( 'bots pipeline has four layers', 4 === substr_count( $bots_html, 'abss-pipeline-layer' ) );

// IP & Country tab under Access.
$_GET    = array( 'tab' => 'ip-country' );
$ip_html = capture( array( new AdminMenu(), 'render_access' ) );
check( 'ip-country panels + proxy diagnostics', false !== strpos( $ip_html, 'abss_settings[login_allowlist]' ) && false !== strpos( $ip_html, 'abss_settings[ip_blocklist]' ) && false !== strpos( $ip_html, 'Trusted proxy diagnostics' ) && false !== strpos( $ip_html, 'REMOTE_ADDR' ) && false !== strpos( $ip_html, '203.0.113.99' ) );
check( 'ip-country CF refresh + secret masking', false !== strpos( $ip_html, 'abss_cf_refresh' ) && false === strpos( $ip_html, 'BOT-SECRET-999' ) );

// Lockouts + sessions tabs render without nested wrap/h1.
$_GET         = array( 'tab' => 'lockouts' );
$lockout_html = capture( array( new AdminMenu(), 'render_access' ) );
check( 'lockouts tab single h1', 1 === substr_count( $lockout_html, '<h1>' ) && false !== strpos( $lockout_html, 'No active lockouts' ) );
$_GET          = array( 'tab' => 'sessions' );
$sessions_html = capture( array( new AdminMenu(), 'render_access' ) );
check( 'sessions tab cards + confirm actions', false !== strpos( $sessions_html, 'Your trusted devices' ) && false !== strpos( $sessions_html, 'Incident response' ) && 1 === substr_count( $sessions_html, '<h1>' ) );

// Malware tab: steps, partial badge, filter pills, inspect drawer,
// wp-config snippet withheld, quarantine disabled for core-critical.
update_option(
	'abss_malware_scan_state',
	array(
		'status'           => 'complete',
		'phase'            => 'done',
		'progress_percent' => 100,
		'finished_at'      => time(),
		'counts'           => array( 'partial_files' => 2 ),
		'findings'         => array(
			array(
				'severity' => 'critical',
				'rule'     => 'eval-obfuscated',
				'file'     => 'wp-config.php',
				'line'     => 12,
				'snippet'  => "define('DB_PASSWORD','hunter2-secret');",
				'partial'  => true,
				'hash'     => str_repeat( 'a', 64 ),
			),
			array(
				'severity' => 'high',
				'rule'     => 'webshell',
				'file'     => 'uploads/evil.php',
				'line'     => 3,
				'snippet'  => 'eval($_POST["x"]);',
				'hash'     => str_repeat( 'b', 64 ),
			),
		),
	)
);
$_GET         = array( 'tab' => 'malware' );
$malware_html = capture( array( new AdminMenu(), 'render_scans' ) );
check( 'malware 4-step progress aria-live', false !== strpos( $malware_html, 'abss-steps' ) && false !== strpos( $malware_html, 'aria-live="polite"' ) && false !== strpos( $malware_html, 'Scheduled tasks (cron)' ) );
check( 'malware partial badge + per-finding partial pill', false !== strpos( $malware_html, 'Partial: 2 file(s) partially scanned' ) && false !== strpos( $malware_html, 'Partial scan' ) );
check( 'malware filter pills', false !== strpos( $malware_html, 'abss-filter-pills' ) && false !== strpos( $malware_html, 'abss_severity=allowlisted' ) );
check( 'malware inspect drawer with hash/permissions', false !== strpos( $malware_html, 'data-abss-drawer-open="abss-inspect-0"' ) && false !== strpos( $malware_html, 'SHA-256 at scan time' ) && false !== strpos( $malware_html, 'File permissions now' ) );
check( 'wp-config snippet withheld', false === strpos( $malware_html, 'hunter2-secret' ) && false !== strpos( $malware_html, 'withheld' ) );
check( 'quarantine disabled for wp-config, enabled for uploads', false !== strpos( $malware_html, 'Quarantine file (not allowed)' ) && false !== strpos( $malware_html, 'disabled' ) && false !== strpos( $malware_html, 'abss_quarantine_file' ) && false !== strpos( $malware_html, 'abss_malware_allowlist_add' ) );
$_GET          = array(
	'tab'           => 'malware',
	'abss_severity' => 'high',
);
$filtered_html = capture( array( new AdminMenu(), 'render_scans' ) );
check( 'malware severity filter narrows findings', false !== strpos( $filtered_html, 'uploads/evil.php' ) && false === strpos( $filtered_html, 'eval-obfuscated' ) );

// Quarantine tab.
$_GET            = array( 'tab' => 'quarantine' );
$quarantine_html = capture( array( new AdminMenu(), 'render_scans' ) );
check( 'quarantine tab list + reconcile + nginx notice', false !== strpos( $quarantine_html, 'Quarantined files' ) && false !== strpos( $quarantine_html, 'abss_quarantine_reconcile' ) && false !== strpos( $quarantine_html, 'nginx' ) && 1 === substr_count( $quarantine_html, '<h1>' ) );

// Core & baseline tab.
$_GET      = array( 'tab' => 'file-integrity' );
$core_html = capture( array( new AdminMenu(), 'render_scans' ) );
check( 'core tab checksums card + baseline card', false !== strpos( $core_html, 'Core checksums' ) && false !== strpos( $core_html, 'Plugin/theme integrity baseline' ) && 1 === substr_count( $core_html, '<h1>' ) );

// Vulnerabilities tab.
$_GET      = array( 'tab' => 'vulnerabilities' );
$vuln_html = capture( array( new AdminMenu(), 'render_scans' ) );
check( 'vulnerabilities tab renders check status + auto-update', false !== strpos( $vuln_html, 'Check status' ) && false !== strpos( $vuln_html, 'Auto-update vulnerable components' ) && 1 === substr_count( $vuln_html, '<h1>' ) );

// Activity Log tabs + filters.
$GLOBALS['wpdb']->insert(
	ABSecurityShield\ActivityLog::table_name(),
	array(
		'event_type'  => 'suspicious_activity',
		'user_id'     => 1,
		'user_login'  => 'admin<script>',
		'ip_address'  => '198.51.100.7',
		'description' => 'Correlated <b>incident</b>',
		'created_at'  => '2026-12-10 10:00:00',
		'prev_hash'   => '',
		'row_hash'    => '',
	)
);
$GLOBALS['wpdb']->insert(
	ABSecurityShield\ActivityLog::table_name(),
	array(
		'event_type'  => 'failed_login',
		'user_id'     => 0,
		'user_login'  => 'bob',
		'ip_address'  => '198.51.100.8',
		'description' => 'Failed login for bob',
		'created_at'  => '2026-12-11 10:00:00',
		'prev_hash'   => '',
		'row_hash'    => '',
	)
);
$_GET          = array( 'tab' => 'timeline' );
$activity_html = capture( array( new ActivityLogPage(), 'render' ) );
check( 'activity timeline tabs + filters', false !== strpos( $activity_html, 'Chain Verification' ) && false !== strpos( $activity_html, 'name="abss_ip"' ) && false !== strpos( $activity_html, 'name="abss_category"' ) && false !== strpos( $activity_html, 'name="abss_severity"' ) && false !== strpos( $activity_html, 'name="abss_from"' ) );
check( 'activity rows escaped with severity pill', false === strpos( $activity_html, 'admin<script>' ) && false !== strpos( $activity_html, 'Critical' ) );
$_GET         = array(
	'tab'     => 'timeline',
	'abss_ip' => '198.51.100.8',
);
$ip_filtered  = capture( array( new ActivityLogPage(), 'render' ) );
check( 'activity IP filter narrows rows', false !== strpos( $ip_filtered, 'Failed login for bob' ) && false === strpos( $ip_filtered, 'Correlated' ) );
$_GET         = array(
	'tab'           => 'timeline',
	'abss_severity' => 'critical',
);
$sev_filtered = capture( array( new ActivityLogPage(), 'render' ) );
check( 'activity severity filter narrows rows', false !== strpos( $sev_filtered, 'Correlated' ) && false === strpos( $sev_filtered, 'Failed login for bob' ) );
$_GET           = array( 'tab' => 'incidents' );
$incidents_html = capture( array( new ActivityLogPage(), 'render' ) );
check( 'activity incidents cards', false !== strpos( $incidents_html, 'abss-incident-card' ) && false !== strpos( $incidents_html, 'Correlation' ) && false === strpos( $incidents_html, 'Failed login for bob' ) );
$_GET       = array( 'tab' => 'chain' );
$chain_html = capture( array( new ActivityLogPage(), 'render' ) );
check( 'activity chain tab verify form + honest limit', false !== strpos( $chain_html, 'abss_verify_log_chain' ) && false !== strpos( $chain_html, 'evidence of integrity, not proof' ) );

// Database tab: health grid, cleanup caps, export/import card.
$_GET    = array( 'tab' => 'database' );
$db_html = capture( array( new AdminMenu(), 'render_database' ) );
check( 'database health grid + cleanup batch caps', false !== strpos( $db_html, 'abss-health-grid' ) && false !== strpos( $db_html, 'Batch cap per click' ) && false !== strpos( $db_html, 'Up to 1000 rows' ) && false !== strpos( $db_html, 'Up to 100 rows' ) );
check( 'database export/import card, single h1', false !== strpos( $db_html, 'Settings export / import (recovery)' ) && 1 === substr_count( $db_html, '<h1>' ) );
$preview_html = capture(
	static function () {
		( new DatabasePage() )->render_import_preview(
			'{"x":1}',
			array(
				'ok'      => true,
				'errors'  => array(),
				'changes' => array(
					'waf_mode' => array(
						'from' => 'monitor',
						'to'   => 'block<script>',
					),
				),
			)
		);
	}
);
check( 'import diff table Setting|Current|Incoming escaped + confirm', false !== strpos( $preview_html, 'Incoming' ) && false === strpos( $preview_html, 'block<script>' ) && false !== strpos( $preview_html, 'Confirm import' ) && false !== strpos( $preview_html, 'abss_import_step' ) );

// Central: role radio cards + boundary; agent countdown.
$_GET         = array();
$central_html = capture( array( new CentralPage(), 'render' ) );
check( 'central role radio cards + boundary callout', false !== strpos( $central_html, 'abss-radio-cards' ) && false !== strpos( $central_html, 'name="central_role"' ) && false !== strpos( $central_html, 'Trust boundary' ) && false !== strpos( $central_html, 'never pushed' ) );
Settings::update( array( 'central_role' => 'agent' ) );
update_option(
	'abss_central_agent',
	array(
		'pairing_hash'       => 'hash-not-shown',
		'pairing_expires_at' => time() + 600,
		'secret_encrypted'   => 'secret-not-shown',
		'hub_url'            => '',
		'hub_name'           => '',
		'paired_at'          => 0,
		'last_contact_at'    => 0,
		'generation'         => 1,
	)
);
$agent_html = capture( array( new CentralPage(), 'render' ) );
check( 'central agent pairing countdown, secrets hidden', false !== strpos( $agent_html, 'data-abss-countdown' ) && false !== strpos( $agent_html, 'expires in' ) && false === strpos( $agent_html, 'secret-not-shown' ) && false === strpos( $agent_html, 'hash-not-shown' ) );
Settings::update( array( 'central_role' => 'standalone' ) );

// Profile wizard + passkey panel.
Settings::update(
	array(
		'two_factor_enabled' => true,
		'passkeys_enabled'   => true,
	)
);
$profile_user        = new stdClass();
$profile_user->ID    = get_current_user_id();
$profile_user->user_login = 'admin';
$profile_html        = capture(
	static function () use ( $profile_user ) {
		( new TwoFactorProfile() )->render( $profile_user );
	}
);
check( 'profile TOTP wizard steps + passkey panel', false !== strpos( $profile_html, 'abss-profile' ) && false !== strpos( $profile_html, 'Step 1 of 3' ) && false !== strpos( $profile_html, 'Scan the QR code' ) && false !== strpos( $profile_html, 'Passkeys' ) );

// Login form order: 2FA (10) < passkey (20) < bot CAPTCHA (30) < login CAPTCHA (40).
$login_priorities = array();
foreach ( $GLOBALS['abss_test_hook_priorities']['login_form'] as $entry ) {
	if ( is_array( $entry['callback'] ) && is_object( $entry['callback'][0] ) ) {
		$login_priorities[ get_class( $entry['callback'][0] ) ] = $entry['priority'];
	}
}
check(
	'login form order 2FA/passkey/CAPTCHA',
	10 === ( $login_priorities['ABSecurityShield\TwoFactor'] ?? 0 )
	&& 20 === ( $login_priorities['ABSecurityShield\WebAuthn'] ?? 0 )
	&& 30 === ( $login_priorities['ABSecurityShield\BotProtection'] ?? 0 )
	&& 40 === ( $login_priorities['ABSecurityShield\LoginProtection'] ?? 0 )
);

// Batch 2 CSS/JS components.
check( 'batch2 component styles present', false !== strpos( $admin_css, '.abss-filter-pill' ) && false !== strpos( $admin_css, '.abss-coverage-bar' ) && false !== strpos( $admin_css, '.abss-steps' ) && false !== strpos( $admin_css, '.abss-radio-card' ) && false !== strpos( $admin_css, '.abss-pipeline' ) && false !== strpos( $admin_css, '.abss-progress' ) && false !== strpos( $admin_css, '.abss-profile' ) );
check( 'batch2 JS segmented confirm + countdown', false !== strpos( $admin_js, 'data-abss-confirm-value' ) && false !== strpos( $admin_js, 'data-abss-countdown' ) );
$_GET = array();


// --- Capability enforcement ------------------------------------------------
$GLOBALS['abss_test_can'] = false;

foreach ( array( new DashboardPage(), new SettingsPage() ) as $screen ) {
	$denied = false;
	try {
		capture( array( $screen, 'render' ) );
	} catch ( ABSS_Test_WP_Die $e ) {
		$denied = true;
	}
	check( get_class( $screen ) . ' denies non-admins', $denied );
}

$denied = false;
try {
	$menu->handle_reset_settings();
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'reset denies non-admins before nonce check', $denied && false === $GLOBALS['abss_test_nonce_verified'] );

$GLOBALS['abss_test_can'] = true;

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll admin UI tests passed.\n";
exit( $failures ? 1 : 0 );
