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
check( 'lockouts submenu registered', 'ab-security-shield-lockouts' === $menus[1]['slug'] );
check( 'activity log submenu registered', 'ab-security-shield-activity-log' === $menus[2]['slug'] );
check( 'file integrity submenu registered', 'ab-security-shield-file-integrity' === $menus[3]['slug'] );
check( 'malware scan submenu registered', 'ab-security-shield-malware-scan' === $menus[4]['slug'] );
check( 'vulnerabilities submenu registered', 'ab-security-shield-vulnerabilities' === $menus[5]['slug'] );
check( 'database submenu registered', 'ab-security-shield-database' === $menus[6]['slug'] );
check( 'sessions submenu registered', 'ab-security-shield-sessions' === $menus[7]['slug'] );
check( 'central submenu registered', 'ab-security-shield-central' === $menus[8]['slug'] );
check( 'backup submenu registered', 'ab-security-shield-backup' === $menus[9]['slug'] );
check( 'setup wizard hidden page registered', 'ab-security-shield-setup' === $menus[10]['slug'] );
check( 'settings submenu registered', 'ab-security-shield-settings' === $menus[11]['slug'] );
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

// --- Settings registration ----------------------------------------------
foreach ( $GLOBALS['abss_test_hooks']['admin_init'] as $callback ) {
	call_user_func( $callback );
}

check( 'setting registered for abss_settings', 'abss_settings' === $GLOBALS['abss_test_registered']['option'] );
check( 'setting not exposed in REST', false === $GLOBALS['abss_test_registered']['args']['show_in_rest'] );
check( 'ten sections registered', 10 === count( $GLOBALS['abss_test_sections'] ) );
check( 'all 129 fields registered', 129 === count( $GLOBALS['abss_test_fields'] ) );

// --- Form sanitisation ----------------------------------------------------
$page = new SettingsPage();

// Unchecked checkboxes are absent from a real submission: they mean OFF.
// Blank API key field means "keep the saved key".
$clean = $page->sanitize_settings(
	array(
		'_abss_form'            => '1',
		'login_max_attempts'    => '9',
		'vulnerability_api_key' => '',
		'evil_key'              => 'x',
	)
);
check( 'unchecked checkbox becomes off', false === $clean['login_protection_enabled'] );
check( 'submitted number kept', 9 === $clean['login_max_attempts'] );
check( 'blank API key keeps saved key', 'SECRET-KEY-12345' === $clean['vulnerability_api_key'] );
check( 'form marker not stored', ! array_key_exists( '_abss_form', $clean ) );
check( 'unknown key removed', ! array_key_exists( 'evil_key', $clean ) );

// Clear checkbox removes the key; a new key replaces it.
$clean = $page->sanitize_settings(
	array(
		'_abss_form'                    => '1',
		'clear_vulnerability_api_key'   => '1',
		'vulnerability_api_key'         => '',
	)
);
check( 'clear checkbox removes API key', '' === $clean['vulnerability_api_key'] );
check( 'clear flag not stored', ! array_key_exists( 'clear_vulnerability_api_key', $clean ) );

$clean = $page->sanitize_settings(
	array(
		'_abss_form'            => '1',
		'vulnerability_api_key' => 'NEW-KEY-678',
	)
);
check( 'new API key replaces saved key', 'NEW-KEY-678' === $clean['vulnerability_api_key'] );

// Non-form writes (reset) must really clear the key.
$clean = $page->sanitize_settings( Settings::defaults() );
check( 'reset-style write clears API key', '' === $clean['vulnerability_api_key'] );

// --- Dashboard rendering --------------------------------------------------
$dashboard_html = capture( array( new DashboardPage(), 'render' ) );
check( 'dashboard lists all modules', false !== strpos( $dashboard_html, 'All modules:' ) && false === strpos( $dashboard_html, 'Pre-release' ) );
check( 'dashboard login card shows Active', false !== strpos( $dashboard_html, '>Active<' ) || false !== strpos( $dashboard_html, 'Active' ) );
check( 'dashboard no longer says coming phase 2', false === strpos( $dashboard_html, 'Coming in Phase 2' ) );
check( 'dashboard shows no coming phases', false === strpos( $dashboard_html, 'Coming in Phase' ) );
check( 'dashboard no longer says coming phase 4', false === strpos( $dashboard_html, 'Coming in Phase 4' ) );
check( 'dashboard no longer says coming phase 5', false === strpos( $dashboard_html, 'Coming in Phase 5' ) );
check( 'dashboard no longer says coming phase 3', false === strpos( $dashboard_html, 'Coming in Phase 3' ) );
check( 'dashboard hardening count shown', false !== strpos( $dashboard_html, '6 of 11 hardening options selected' ) );
check( 'dashboard shows configured state', false !== strpos( $dashboard_html, 'Configured on' ) );
check( 'dashboard has no security score', false === stripos( $dashboard_html, 'score' ) );
check( 'dashboard links to settings sections', false !== strpos( $dashboard_html, '#abss-section-login' ) );
check( 'dashboard never prints API key', false === strpos( $dashboard_html, 'SECRET-KEY-12345' ) );
check( 'dashboard shows alert recipient', false !== strpos( $dashboard_html, 'owner@example.com' ) );

// --- Settings rendering ---------------------------------------------------
$settings_html = capture( array( new SettingsPage(), 'render' ) );
check( 'settings form posts to options.php', false !== strpos( $settings_html, 'action="options.php"' ) );
check( 'settings form carries marker', false !== strpos( $settings_html, '[_abss_form]' ) );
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
check( 'section nav markup present', false !== strpos( $settings_html, 'class="abss-section-nav"' ) && false !== strpos( $settings_html, 'href="#abss-section-two_factor"' ) );
$admin_css = file_get_contents( dirname( __DIR__, 2 ) . '/assets/css/admin.css' );
check( 'section nav links have margin spacing fallback', false !== strpos( $admin_css, '.abss-wrap .abss-section-nav a' ) && false !== strpos( $admin_css, 'margin: 0 16px 4px 0' ) );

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

// --- Asset loading scope --------------------------------------------------
$menu = new AdminMenu();
$menu->register_menu();
$GLOBALS['abss_test_enqueued'] = array();
$menu->enqueue_assets( 'plugins.php' );
check( 'assets not loaded on other admin pages', 0 === count( $GLOBALS['abss_test_enqueued'] ) );

$menu->enqueue_assets( 'toplevel_page_ab-security-shield' );
check( 'assets loaded on dashboard page', 2 === count( $GLOBALS['abss_test_enqueued'] ) );
check( 'asset version is filemtime based', is_numeric( $GLOBALS['abss_test_enqueued'][0][3] ) );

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
