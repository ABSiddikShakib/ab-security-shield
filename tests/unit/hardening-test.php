<?php
/**
 * Standalone test: Phase 3 hardening.
 * Run: php tests/unit/hardening-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$GLOBALS['wp_version'] = '6.8.1';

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

require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\Hardening;

Settings::ensure_defaults();
$hardening = new Hardening();

// Registration: generator removed, filters/actions present.
$removed = array_map(
	static function ( $item ) {
		return $item[0] . ':' . $item[1];
	},
	$GLOBALS['abss_test_removed_actions']
);
check( 'generator tag removed from wp_head', in_array( 'wp_head:wp_generator', $removed, true ) );
check( 'RSD link kept while XML-RPC allowed', ! in_array( 'wp_head:rsd_link', $removed, true ) );
check( 'rest_pre_dispatch filter registered', isset( $GLOBALS['abss_test_filters']['rest_pre_dispatch'] ) );
check( 'template_redirect hook registered', isset( $GLOBALS['abss_test_hooks']['template_redirect'] ) );
// Regression (0.11.1): author block must run before core redirect_canonical
// (template_redirect priority 10), else ?author=1 leaks /author/<username>/
// under pretty permalinks.
$author_priorities = array();
foreach ( $GLOBALS['abss_test_hook_priorities']['template_redirect'] ?? array() as $entry ) {
	if ( is_array( $entry['callback'] ) && 'maybe_block_author_enumeration' === $entry['callback'][1] ) {
		$author_priorities[] = $entry['priority'];
	}
}
check( 'author enumeration runs before canonical redirect (priority < 10)', array( 1 ) === $author_priorities );
check( 'send_headers hook registered', isset( $GLOBALS['abss_test_hooks']['send_headers'] ) );
check( 'file editor constant not defined by default', ! defined( 'DISALLOW_FILE_EDIT' ) );

// Hide version.
check( 'generator content emptied', '' === $hardening->filter_generator( '<meta name="generator" content="WordPress 6.8.1" />' ) );
check(
	'core asset version stripped',
	'https://example.test/wp-includes/js/jquery.js' === $hardening->strip_version_query( 'https://example.test/wp-includes/js/jquery.js?ver=6.8.1' )
);
check(
	'plugin asset version kept for cache busting',
	'https://example.test/wp-content/plugins/x/a.css?ver=2.4.0' === $hardening->strip_version_query( 'https://example.test/wp-content/plugins/x/a.css?ver=2.4.0' )
);
check(
	'other query params preserved',
	'https://example.test/a.js?foo=bar' === $hardening->strip_version_query( 'https://example.test/a.js?foo=bar&ver=6.8.1' )
);
Settings::update( array( 'hardening_hide_wp_version' => false ) );
check( 'generator restored when toggle off', 'gen' === $hardening->filter_generator( 'gen' ) );
check(
	'asset version kept when toggle off',
	false !== strpos( $hardening->strip_version_query( 'https://example.test/a.js?ver=6.8.1' ), 'ver=6.8.1' )
);
Settings::update( array( 'hardening_hide_wp_version' => true ) );

// Author enumeration decisions.
check( 'numeric author probe blocked logged out', $hardening->should_block_author_request( false, array( 'author' => '1' ) ) );
check( 'author name archive allowed', ! $hardening->should_block_author_request( false, array( 'author' => 'siddik' ) ) );
check( 'logged-in author request allowed', ! $hardening->should_block_author_request( true, array( 'author' => '1' ) ) );
check( 'no author param allowed', ! $hardening->should_block_author_request( false, array() ) );
Settings::update( array( 'hardening_block_author_enumeration' => false ) );
check( 'author probe allowed when toggle off', ! $hardening->should_block_author_request( false, array( 'author' => '1' ) ) );
Settings::update( array( 'hardening_block_author_enumeration' => true ) );

// REST user routes.
check( 'REST users list blocked logged out', $hardening->should_block_rest_route( '/wp/v2/users', false ) );
check( 'REST user detail blocked logged out', $hardening->should_block_rest_route( '/wp/v2/users/3', false ) );
check( 'REST users/me allowed through', ! $hardening->should_block_rest_route( '/wp/v2/users/me', false ) );
check( 'REST posts allowed', ! $hardening->should_block_rest_route( '/wp/v2/posts', false ) );
check( 'WooCommerce REST route allowed', ! $hardening->should_block_rest_route( '/wc/store/v1/products', false ) );
check( 'logged-in users list allowed', ! $hardening->should_block_rest_route( '/wp/v2/users', true ) );

$request = new class {
	public function get_route() {
		return '/wp/v2/users';
	}
};
$GLOBALS['abss_test_logged_in'] = false;
$result = $hardening->maybe_block_rest_users( null, null, $request );
check( 'REST block returns 403 error', $result instanceof WP_Error && 403 === $result->get_error_data()['status'] );
$GLOBALS['abss_test_logged_in'] = true;
check( 'REST dispatch untouched when logged in', null === $hardening->maybe_block_rest_users( null, null, $request ) );

// Strong admin passwords: pure rule.
check( 'strong password passes', array() === Hardening::password_failures( 'Str0ng!Passw0rd' ) );
check( 'short password fails length', in_array( 'at least 12 characters', Hardening::password_failures( 'Ab1!xyz' ), true ) );
check( 'missing classes reported', 3 === count( Hardening::password_failures( 'onlylowercaseletters' ) ) );

// Enforcement on admin save.
$admin_user = (object) array( 'roles' => array( 'administrator' ) );
$subscriber = (object) array( 'roles' => array( 'subscriber' ) );

$_POST['pass1'] = 'weak';
$errors = new WP_Error();
$hardening->validate_admin_password( $errors, true, $admin_user );
check( 'weak admin password rejected', 'abss_weak_admin_password' === $errors->get_error_code() );

$_POST['pass1'] = 'Str0ng!Passw0rd';
$errors = new WP_Error();
$hardening->validate_admin_password( $errors, true, $admin_user );
check( 'strong admin password accepted', '' === $errors->get_error_code() );

$_POST['pass1'] = 'weak';
$errors = new WP_Error();
$hardening->validate_admin_password( $errors, true, $subscriber );
check( 'subscriber password not forced', '' === $errors->get_error_code() );

$_POST['pass1'] = '';
$errors = new WP_Error();
$hardening->validate_admin_password( $errors, true, $admin_user );
check( 'no password change means no error', '' === $errors->get_error_code() );

// Role promotion to administrator is enforced too.
$_POST['pass1'] = 'weak';
$_POST['role']  = 'administrator';
$errors = new WP_Error();
$hardening->validate_admin_password( $errors, true, $subscriber );
check( 'promotion to admin enforces rule', 'abss_weak_admin_password' === $errors->get_error_code() );
unset( $_POST['pass1'], $_POST['role'] );

// Registration only when default role is administrator.
update_option( 'default_role', 'subscriber' );
$_POST['user_pass'] = 'weak';
$errors = new WP_Error();
$hardening->validate_registration_password( 'newuser', 'n@example.com', $errors );
check( 'normal registration not forced', '' === $errors->get_error_code() );
update_option( 'default_role', 'administrator' );
$errors = new WP_Error();
$hardening->validate_registration_password( 'newuser', 'n@example.com', $errors );
check( 'admin-default registration enforced', 'abss_weak_admin_password' === $errors->get_error_code() );
unset( $_POST['user_pass'] );
update_option( 'default_role', 'subscriber' );

// Security headers from settings.
$headers = Hardening::headers_to_send( Settings::all() );
check( 'nosniff header', 'nosniff' === $headers['X-Content-Type-Options'] );
check( 'referrer policy header', 'strict-origin-when-cross-origin' === $headers['Referrer-Policy'] );
check( 'frame options sameorigin', 'SAMEORIGIN' === $headers['X-Frame-Options'] );
check( 'no CSP by default', ! isset( $headers['Content-Security-Policy-Report-Only'] ) );

Settings::update(
	array(
		'hardening_frame_options'   => 'deny',
		'hardening_csp_report_only' => true,
	)
);
$headers = Hardening::headers_to_send( Settings::all() );
check( 'frame options deny', 'DENY' === $headers['X-Frame-Options'] );
check(
	'CSP is report-only, never enforcing',
	isset( $headers['Content-Security-Policy-Report-Only'] ) && ! isset( $headers['Content-Security-Policy'] )
);

Settings::update(
	array(
		'hardening_security_headers' => false,
		'hardening_frame_options'    => 'sameorigin',
		'hardening_csp_report_only'  => false,
	)
);
check( 'no headers when master toggle off', array() === Hardening::headers_to_send( Settings::all() ) );
Settings::update( array( 'hardening_security_headers' => true ) );

// Duplicate detection.
$filtered = Hardening::filter_new_headers(
	array(
		'X-Frame-Options'        => 'SAMEORIGIN',
		'X-Content-Type-Options' => 'nosniff',
	),
	array( 'X-Frame-Options: SAMEORIGIN', 'Content-Type: text/html' )
);
check( 'existing header not duplicated', ! isset( $filtered['X-Frame-Options'] ) && isset( $filtered['X-Content-Type-Options'] ) );

// Header sending once, via injected sender.
$sent = array();
$sender = new Hardening(
	static function ( $line ) use ( &$sent ) {
		$sent[] = $line;
	}
);
$sender->send_security_headers();
$sender->send_security_headers();
check( 'headers sent once per request', 4 === count( $sent ) );
check( 'header line format correct', in_array( 'X-Content-Type-Options: nosniff', $sent, true ) );

// XML-RPC toggles.
check( 'XML-RPC allowed by default', true === $hardening->filter_xmlrpc_enabled( true ) );
check( 'XML-RPC methods kept by default', array( 'pingback.ping' => 'x' ) === $hardening->filter_xmlrpc_methods( array( 'pingback.ping' => 'x' ) ) );
Settings::update( array( 'hardening_disable_xmlrpc' => true ) );
check( 'XML-RPC disabled when toggle on', false === $hardening->filter_xmlrpc_enabled( true ) );
check( 'XML-RPC methods removed when toggle on', array() === $hardening->filter_xmlrpc_methods( array( 'pingback.ping' => 'x' ) ) );
Settings::update( array( 'hardening_disable_xmlrpc' => false ) );

// Application passwords toggle.
check( 'app passwords available by default', true === $hardening->filter_app_passwords_available( true ) );
Settings::update( array( 'hardening_disable_app_passwords' => true ) );
check( 'app passwords disabled when toggle on', false === $hardening->filter_app_passwords_available( true ) );
Settings::update( array( 'hardening_disable_app_passwords' => false ) );

// File editor states and menu removal.
check( 'editor enabled state', 'enabled' === Hardening::file_editor_state( false, false, false ) );
check( 'editor plugin state', 'disabled_by_plugin' === Hardening::file_editor_state( true, false, false ) );
check( 'editor constant state', 'disabled_by_constant' === Hardening::file_editor_state( false, true, true ) );
check( 'editor blocked-by-constant state', 'blocked_by_constant' === Hardening::file_editor_state( true, true, false ) );

$GLOBALS['abss_test_removed_menus'] = array();
$hardening->maybe_remove_editor_menus();
check( 'editor menus kept by default', 0 === count( $GLOBALS['abss_test_removed_menus'] ) );
Settings::update( array( 'hardening_disable_file_editor' => true ) );
$hardening->maybe_remove_editor_menus();
check( 'editor menus removed when toggle on', 2 === count( $GLOBALS['abss_test_removed_menus'] ) );
Settings::update( array( 'hardening_disable_file_editor' => false ) );

// --- Batch C: Permissions-Policy / COOP / CSP modes -------------------------
$defaults = Settings::defaults();
check( 'PP conservative by default', 'conservative' === $defaults['hardening_permissions_policy'] );
check( 'COOP off by default (payment/OAuth popups)', 'off' === $defaults['hardening_coop'] );
check( 'CSP off by default, never enforce', 'off' === $defaults['hardening_csp_mode'] );
check( 'CSP admin enforcement off by default', false === $defaults['hardening_csp_enforce_admin'] );

Settings::reset_defaults();
$headers = Hardening::headers_to_send( Settings::all() );
check( 'conservative PP sent by default', Hardening::PERMISSIONS_POLICY_CONSERVATIVE === $headers['Permissions-Policy'] );
check(
	'conservative PP cannot break payment/geolocation/fullscreen/autoplay',
	false === strpos( $headers['Permissions-Policy'], 'payment' )
	&& false === strpos( $headers['Permissions-Policy'], 'geolocation' )
	&& false === strpos( $headers['Permissions-Policy'], 'fullscreen' )
	&& false === strpos( $headers['Permissions-Policy'], 'autoplay' )
);
check( 'no COOP header by default', ! isset( $headers['Cross-Origin-Opener-Policy'] ) );
check( 'no CSP header by default', ! isset( $headers['Content-Security-Policy'] ) && ! isset( $headers['Content-Security-Policy-Report-Only'] ) );

// PP off / custom / invalid custom.
Settings::update( array( 'hardening_permissions_policy' => 'off' ) );
check( 'PP off sends no header', ! isset( Hardening::headers_to_send( Settings::all() )['Permissions-Policy'] ) );
Settings::update(
	array(
		'hardening_permissions_policy'        => 'custom',
		'hardening_permissions_policy_custom' => 'camera=(), payment=(self "https://pay.example.com")',
	)
);
check(
	'custom PP sent when valid',
	'camera=(), payment=(self "https://pay.example.com")' === Hardening::headers_to_send( Settings::all() )['Permissions-Policy']
);
check( 'PP CRLF injection rejected/normalised', '' === Hardening::sanitize_permissions_policy( "camera=()\r\nSet-Cookie: evil" ) );
check( 'PP garbage rejected', '' === Hardening::sanitize_permissions_policy( 'not a policy' ) );
check( 'PP unquoted origin rejected', '' === Hardening::sanitize_permissions_policy( 'camera=(https://evil.example)' ) );
check( 'PP over-length rejected', '' === Hardening::sanitize_permissions_policy( 'camera=(' . str_repeat( 'self ', 400 ) . ')' ) );
Settings::update( array( 'hardening_permissions_policy_custom' => 'garbage!!' ) );
check( 'invalid custom PP stores empty, sends nothing', '' === Settings::get( 'hardening_permissions_policy_custom' ) && ! isset( Hardening::headers_to_send( Settings::all() )['Permissions-Policy'] ) );

// COOP values.
foreach ( array( 'same-origin', 'same-origin-allow-popups', 'unsafe-none' ) as $coop ) {
	Settings::update( array( 'hardening_coop' => $coop ) );
	check( 'COOP ' . $coop . ' sent', $coop === Hardening::headers_to_send( Settings::all() )['Cross-Origin-Opener-Policy'] );
}
Settings::update( array( 'hardening_coop' => 'bogus' ) );
check( 'invalid COOP falls back to off', 'off' === Settings::get( 'hardening_coop' ) );

// CSP report-only uses the editable policy.
Settings::update(
	array(
		'hardening_csp_mode'   => 'report-only',
		'hardening_csp_policy' => "default-src 'self'; script-src 'self' https://cdn.example.com",
	)
);
$headers = Hardening::headers_to_send( Settings::all() );
check( 'report-only CSP uses custom policy', "default-src 'self'; script-src 'self' https://cdn.example.com" === $headers['Content-Security-Policy-Report-Only'] && ! isset( $headers['Content-Security-Policy'] ) );
check( 'legacy boolean synced on report-only', true === Settings::get( 'hardening_csp_report_only' ) );

// CSP enforce: front end only by default, admin/login report-only.
Settings::update( array( 'hardening_csp_mode' => 'enforce' ) );
$front = Hardening::headers_to_send( Settings::all(), 'frontend' );
$admin = Hardening::headers_to_send( Settings::all(), 'admin' );
$login = Hardening::headers_to_send( Settings::all(), 'login' );
check( 'CSP enforced on front end', isset( $front['Content-Security-Policy'] ) && ! isset( $front['Content-Security-Policy-Report-Only'] ) );
check( 'CSP report-only in wp-admin by default (no lockout)', isset( $admin['Content-Security-Policy-Report-Only'] ) && ! isset( $admin['Content-Security-Policy'] ) );
check( 'CSP report-only on login by default', isset( $login['Content-Security-Policy-Report-Only'] ) && ! isset( $login['Content-Security-Policy'] ) );
check( 'legacy boolean off in enforce mode', false === Settings::get( 'hardening_csp_report_only' ) );

Settings::update( array( 'hardening_csp_enforce_admin' => true ) );
$admin = Hardening::headers_to_send( Settings::all(), 'admin' );
check( 'CSP enforced in wp-admin only when opted in', isset( $admin['Content-Security-Policy'] ) );
Settings::update( array( 'hardening_csp_enforce_admin' => false ) );

// CSP policy validation: CRLF collapsed, injection impossible, caps.
$collapsed = Hardening::sanitize_csp_policy( "default-src 'self';\r\nscript-src 'self'" );
check( 'CSP CRLF collapsed, no header injection', "default-src 'self'; script-src 'self'" === $collapsed && false === strpos( $collapsed, "\n" ) && false === strpos( $collapsed, "\r" ) );
check( 'CSP control bytes rejected', '' === Hardening::sanitize_csp_policy( "default-src 'self'\x00" ) );
check( 'CSP over-length rejected', '' === Hardening::sanitize_csp_policy( "default-src " . str_repeat( 'https://example.com ', 300 ) ) );
check( 'CSP garbage rejected', '' === Hardening::sanitize_csp_policy( '!!! not a policy !!!' ) );
Settings::update( array( 'hardening_csp_policy' => '' ) );
check( 'blank CSP policy resets to starter', Hardening::STARTER_CSP_POLICY === Settings::get( 'hardening_csp_policy' ) );
Settings::update( array( 'hardening_csp_mode' => 'bogus' ) );
check( 'invalid CSP mode falls back to off', 'off' === Settings::get( 'hardening_csp_mode' ) );

// Legacy stored settings migration: old checkbox on, no mode key.
update_option( Settings::OPTION_NAME, array( 'hardening_csp_report_only' => true ) );
check( 'legacy report-only checkbox migrates to mode', 'report-only' === Settings::get( 'hardening_csp_mode' ) );
Settings::reset_defaults();


// --- v2.2.1 Batch A: HSTS, XML-RPC modes, sensitive files, browsing -------
$hsts_settings = array(
	'hardening_security_headers' => true,
	'hsts_enabled'               => true,
	'hsts_max_age'               => 31536000,
	'hsts_include_subdomains'    => true,
	'hsts_preload'               => true,
);
$headers = Hardening::headers_to_send( $hsts_settings, 'frontend', true );
check( 'HSTS sent over HTTPS with preload', isset( $headers['Strict-Transport-Security'] ) && 'max-age=31536000; includeSubDomains; preload' === $headers['Strict-Transport-Security'] );
$headers = Hardening::headers_to_send( $hsts_settings, 'frontend', false );
check( 'HSTS not sent over HTTP', ! isset( $headers['Strict-Transport-Security'] ) );
$hsts_settings['hsts_enabled'] = false;
$headers = Hardening::headers_to_send( $hsts_settings, 'frontend', true );
check( 'HSTS off by setting sends nothing', ! isset( $headers['Strict-Transport-Security'] ) );
$headers = Hardening::headers_to_send( array( 'hsts_enabled' => true, 'hsts_max_age' => 86400, 'hsts_preload' => true ), 'frontend', true );
check( 'HSTS preload withheld until requirements met', 'max-age=86400' === $headers['Strict-Transport-Security'] );
$headers = Hardening::headers_to_send( array( 'hsts_enabled' => true, 'hsts_max_age' => 999999999 ), 'frontend', true );
check( 'HSTS max-age clamped', 'max-age=63072000' === $headers['Strict-Transport-Security'] );
check( 'HSTS warning on HTTP', count( Hardening::hsts_warnings( array( 'hsts_enabled' => true ), false ) ) >= 1 );
check( 'HSTS warning preload requirements', count( Hardening::hsts_warnings( array( 'hsts_enabled' => true, 'hsts_preload' => true, 'hsts_max_age' => 86400 ), true ) ) >= 1 );
check( 'HSTS no warnings when disabled', array() === Hardening::hsts_warnings( array(), false ) );

// XML-RPC granularity + legacy compatibility.
function hardening_set_raw( $key, $value ) {
	$raw         = get_option( Settings::OPTION_NAME, array() );
	$raw         = is_array( $raw ) ? $raw : array();
	$raw[ $key ] = $value;
	update_option( Settings::OPTION_NAME, $raw );
}
Settings::reset_defaults();
check( 'xmlrpc default mode', 'default' === $hardening->xmlrpc_mode() && true === $hardening->filter_xmlrpc_enabled( true ) );
hardening_set_raw( 'xmlrpc_mode', 'disable_pingback' );
$methods = $hardening->filter_xmlrpc_methods( array( 'pingback.ping' => 'x', 'wp.getPosts' => 'y' ) );
check( 'xmlrpc pingback mode removes pingback only', ! isset( $methods['pingback.ping'] ) && isset( $methods['wp.getPosts'] ) && true === $hardening->filter_xmlrpc_enabled( true ) );
hardening_set_raw( 'xmlrpc_mode', 'disable_all' );
check( 'xmlrpc disable_all removes everything', array() === $hardening->filter_xmlrpc_methods( array( 'wp.getPosts' => 'y' ) ) && false === $hardening->filter_xmlrpc_enabled( true ) );
hardening_set_raw( 'xmlrpc_mode', 'default' );
Settings::update( array( 'hardening_disable_xmlrpc' => true ) );
check( 'xmlrpc legacy toggle still disables all', 'disable_all' === $hardening->xmlrpc_mode() );
Settings::update( array( 'hardening_disable_xmlrpc' => false ) );
hardening_set_raw( 'xmlrpc_mode', 'bogus' );
check( 'xmlrpc bogus mode falls back to default', 'default' === $hardening->xmlrpc_mode() );
Settings::reset_defaults();

// Sensitive files.
foreach ( array( '/wp-config.php', '/wp-config.php.bak', '/.env', '/.env.local', '/.git/config', '/.svn/entries', '/wp-content/debug.log', '/dump.sql.gz' ) as $path ) {
	check( "sensitive path {$path}", Hardening::is_sensitive_file_request( $path ) );
}
foreach ( array( '/', '/blog/fix-wp-config-php-errors/', '/wp-login.php', '/environment/', '/debug-log-tips/' ) as $path ) {
	check( "non-sensitive path {$path}", ! Hardening::is_sensitive_file_request( $path ) );
}
$status = Hardening::sensitive_files_status( '/tmp/abss-nonexistent-root/' );
check( 'sensitive status reports absence honestly', false === $status['wp-config.php']['exists'] && true === $status['wp-config.php']['blocked_by_plugin'] );

// Directory browsing.
$tmp_base = sys_get_temp_dir() . '/abss-browsing-' . getmypid();
mkdir( $tmp_base . '/with-index', 0777, true );
mkdir( $tmp_base . '/without-index', 0777, true );
file_put_contents( $tmp_base . '/with-index/index.php', '<?php // Silence is golden.' );
$browsing = Hardening::check_directory_browsing( array(
	'with'    => $tmp_base . '/with-index',
	'without' => $tmp_base . '/without-index',
) );
check( 'directory with index protected', true === $browsing['with']['protected'] && 'index.php' === $browsing['with']['index_file'] );
check( 'directory without index unprotected', false === $browsing['without']['protected'] && null === $browsing['without']['index_file'] );
unlink( $tmp_base . '/with-index/index.php' );
rmdir( $tmp_base . '/with-index' );
rmdir( $tmp_base . '/without-index' );
rmdir( $tmp_base );


echo $failures ? "\n{$failures} failure(s)\n" : "\nAll hardening tests passed.\n";
exit( $failures ? 1 : 0 );
