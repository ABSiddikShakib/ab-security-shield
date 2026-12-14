<?php
/**
 * Standalone test: Phase 10 login IP & country blocking.
 * Run: php tests/unit/ip-blocking-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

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
use ABSecurityShield\IpBlocking;
use ABSecurityShield\ActivityLog;

Settings::ensure_defaults();

// --- Registration ---------------------------------------------------------
$priorities = array_column( $GLOBALS['abss_test_filters']['authenticate'], 'priority' );
check( 'authenticate filter registered at priority 25', in_array( 25, $priorities, true ) );
check( 'lockout filter still at priority 30', in_array( 30, $priorities, true ) );

// --- CIDR matching --------------------------------------------------------
check( 'exact IPv4 match', IpBlocking::ip_matches_rule( '203.0.113.10', '203.0.113.10' ) );
check( 'exact IPv4 no match', ! IpBlocking::ip_matches_rule( '203.0.113.11', '203.0.113.10' ) );
check( 'IPv4 /24 match', IpBlocking::ip_matches_rule( '203.0.113.99', '203.0.113.0/24' ) );
check( 'IPv4 /24 no match', ! IpBlocking::ip_matches_rule( '203.0.114.1', '203.0.113.0/24' ) );
check( 'IPv4 /25 boundary in', IpBlocking::ip_matches_rule( '203.0.113.127', '203.0.113.0/25' ) );
check( 'IPv4 /25 boundary out', ! IpBlocking::ip_matches_rule( '203.0.113.128', '203.0.113.0/25' ) );
check( 'IPv4 /0 matches all v4', IpBlocking::ip_matches_rule( '198.51.100.1', '0.0.0.0/0' ) );
check( 'IPv4 /32 exact only', IpBlocking::ip_matches_rule( '203.0.113.10', '203.0.113.10/32' ) && ! IpBlocking::ip_matches_rule( '203.0.113.11', '203.0.113.10/32' ) );
check( 'IPv6 exact match', IpBlocking::ip_matches_rule( '2001:db8::1', '2001:db8::1' ) );
check( 'IPv6 /32 match', IpBlocking::ip_matches_rule( '2001:db8:ffff::1', '2001:db8::/32' ) );
check( 'IPv6 /32 no match', ! IpBlocking::ip_matches_rule( '2001:db9::1', '2001:db8::/32' ) );
check( 'IPv6 /128 exact only', IpBlocking::ip_matches_rule( '2001:db8::1', '2001:db8::1/128' ) && ! IpBlocking::ip_matches_rule( '2001:db8::2', '2001:db8::1/128' ) );
check( 'families never cross-match', ! IpBlocking::ip_matches_rule( '203.0.113.10', '::/0' ) && ! IpBlocking::ip_matches_rule( '2001:db8::1', '0.0.0.0/0' ) );
check( 'invalid rule never matches', ! IpBlocking::ip_matches_rule( '203.0.113.10', 'not-an-ip' ) );
check( 'oversized prefix never matches', ! IpBlocking::ip_matches_rule( '203.0.113.10', '203.0.113.0/33' ) && ! IpBlocking::ip_matches_rule( '2001:db8::1', '2001:db8::/129' ) );
check( 'negative prefix never matches', ! IpBlocking::ip_matches_rule( '203.0.113.10', '203.0.113.0/-1' ) );
check( 'invalid visitor IP never matches', ! IpBlocking::ip_matches_rule( 'garbage', '0.0.0.0/0' ) );

// --- Settings sanitisation -------------------------------------------------
$clean = Settings::sanitize(
	array(
		'ip_blocklist'      => "203.0.113.0/24\nbad-entry\n203.0.113.0/24, 2001:db8::/32\n10.0.0.0/33\n999.1.1.1",
		'blocked_countries' => 'ru, CN, ru, USA, x1, bd',
		'country_block_enabled' => '1',
	)
);
check( 'blocklist keeps valid unique rules', array( '203.0.113.0/24', '2001:db8::/32' ) === $clean['ip_blocklist'] );
check( 'country codes normalised and deduped', array( 'RU', 'CN', 'BD' ) === $clean['blocked_countries'] );
check( 'country blocking bool sanitised', true === $clean['country_block_enabled'] );
$defaults = Settings::defaults();
check( 'country blocking off by default', false === $defaults['country_block_enabled'] );
check( 'blocklist empty by default', array() === $defaults['ip_blocklist'] && array() === $defaults['blocked_countries'] );

// --- IP blocking behaviour --------------------------------------------------
$blocking  = new IpBlocking();
$fake_user = (object) array( 'user_login' => 'admin' );

Settings::update( array( 'ip_blocklist' => array( '203.0.113.0/24' ), 'login_allowlist' => array() ) );
$result = $blocking->check_authentication( $fake_user, 'admin', 'correct-password' );
check( 'blocklisted IP rejected even with correct password', $result instanceof WP_Error && IpBlocking::ERROR_CODE === $result->get_error_code() );
check( 'block message reveals no rule', false === stripos( $result->get_error_message(), '203.0.113' ) && false === stripos( $result->get_error_message(), 'blocklist' ) );

// Log throttling: second blocked attempt from same IP adds no entry.
$log    = new ActivityLog();
$events = $log->get_events( 1, 50, 'ip_blocked' );
check( 'blocked attempt logged once', 1 === count( $events ) );
$blocking->check_authentication( $fake_user, 'admin', 'correct-password' );
$events = $log->get_events( 1, 50, 'ip_blocked' );
check( 'repeat blocked attempt throttled in log', 1 === count( $events ) );
check( 'blocked event type is known', isset( ActivityLog::event_types()['ip_blocked'] ) );

// Allowlist exemption.
Settings::update( array( 'login_allowlist' => array( '203.0.113.10' ) ) );
check( 'allowlisted IP exempt from blocklist', $blocking->check_authentication( $fake_user, 'admin', 'pw' ) === $fake_user );
Settings::update( array( 'login_allowlist' => array() ) );

// Non-blocked IP passes through untouched.
$_SERVER['REMOTE_ADDR'] = '198.51.100.7';
check( 'unlisted IP allowed', $blocking->check_authentication( $fake_user, 'admin', 'pw' ) === $fake_user );

// Invalid/missing IP fails open.
$_SERVER['REMOTE_ADDR'] = 'not-an-ip';
check( 'invalid REMOTE_ADDR fails open', $blocking->check_authentication( $fake_user, 'admin', 'pw' ) === $fake_user );
unset( $_SERVER['REMOTE_ADDR'] );
check( 'missing REMOTE_ADDR fails open', $blocking->check_authentication( $fake_user, 'admin', 'pw' ) === $fake_user );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

// Empty username untouched (core handles it).
check( 'empty username untouched', $blocking->check_authentication( $fake_user, '', 'pw' ) === $fake_user );

// --- Country blocking -------------------------------------------------------
Settings::update(
	array(
		'ip_blocklist'          => array(),
		'country_block_enabled' => true,
		'blocked_countries'     => array( 'RU' ),
	)
);

// Injected resolver: blocked country rejected.
$GLOBALS['abss_test_filter_values']['abss_country_for_ip'] = 'RU';
$result = $blocking->check_authentication( $fake_user, 'admin', 'pw' );
check( 'blocked country via resolver rejected', $result instanceof WP_Error && IpBlocking::ERROR_CODE === $result->get_error_code() );

// Injected resolver: allowed country passes.
$GLOBALS['abss_test_filter_values']['abss_country_for_ip'] = 'BD';
check( 'allowed country passes', $blocking->check_authentication( $fake_user, 'admin', 'pw' ) === $fake_user );

// Unknown country fails open.
$GLOBALS['abss_test_filter_values']['abss_country_for_ip'] = '';
check( 'unknown country fails open', $blocking->check_authentication( $fake_user, 'admin', 'pw' ) === $fake_user );
unset( $GLOBALS['abss_test_filter_values']['abss_country_for_ip'] );

// Cloudflare header detection: only honoured from a real
// Cloudflare connection address (104.16.0.0/13 range).
$_SERVER['REMOTE_ADDR']      = '104.16.0.5';
$_SERVER['HTTP_CF_IPCOUNTRY'] = 'ru';
check( 'CF header country detected', 'RU' === IpBlocking::cloudflare_country() );
$result = $blocking->check_authentication( $fake_user, 'admin', 'pw' );
check( 'blocked country via CF header rejected', $result instanceof WP_Error );
$_SERVER['HTTP_CF_IPCOUNTRY'] = 'XX';
check( 'CF XX treated as unknown', null === IpBlocking::cloudflare_country() );
$_SERVER['HTTP_CF_IPCOUNTRY'] = 'T1';
check( 'CF T1 treated as unknown', null === IpBlocking::cloudflare_country() );
unset( $_SERVER['HTTP_CF_IPCOUNTRY'] );
// Spoofed CF header direct to origin is ignored.
$_SERVER['REMOTE_ADDR']      = '198.51.100.55';
$_SERVER['HTTP_CF_IPCOUNTRY'] = 'RU';
check( 'spoofed CF country header from non-Cloudflare IP ignored', null === IpBlocking::cloudflare_country() );
unset( $_SERVER['HTTP_CF_IPCOUNTRY'] );
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

// ipapi.co lookup: private IP never sent externally.
$GLOBALS['abss_test_remote_calls'] = array();
check( 'private IP country unknown without lookup', null === $blocking->country_for_ip( '192.168.1.5' ) );
check( 'no external call for private IP', 0 === count( $GLOBALS['abss_test_remote_calls'] ) );

// ipapi.co lookup: public IP, plain-text code, cached.
$GLOBALS['abss_test_remote'] = array( 'code' => 200, 'body' => "DE\n" );
check( 'ipapi lookup returns code', 'DE' === $blocking->country_for_ip( '198.51.100.23' ) );
check( 'ipapi URL is the documented country endpoint', 'https://ipapi.co/198.51.100.23/country/' === $GLOBALS['abss_test_remote_calls'][0][0] );
$calls = count( $GLOBALS['abss_test_remote_calls'] );
check( 'cached country reused', 'DE' === $blocking->country_for_ip( '198.51.100.23' ) );
check( 'cache avoids second external call', $calls === count( $GLOBALS['abss_test_remote_calls'] ) );

// Lookup failure fails open and is not cached as a country.
$GLOBALS['abss_test_remote'] = new WP_Error( 'http_request_failed', 'boom' );
check( 'lookup failure returns unknown', null === $blocking->country_for_ip( '198.51.100.24' ) );
$GLOBALS['abss_test_remote'] = array( 'code' => 429, 'body' => 'Rate limited' );
check( 'rate-limited lookup returns unknown', null === $blocking->country_for_ip( '198.51.100.25' ) );
$GLOBALS['abss_test_remote'] = array( 'code' => 200, 'body' => 'not a country' );
check( 'malformed lookup body returns unknown', null === $blocking->country_for_ip( '198.51.100.26' ) );
$GLOBALS['abss_test_remote'] = null;

// Country blocking off: no detection, no external call.
Settings::update( array( 'country_block_enabled' => false ) );
$GLOBALS['abss_test_remote_calls'] = array();
check( 'country blocking off allows login', $blocking->check_authentication( $fake_user, 'admin', 'pw' ) === $fake_user );
check( 'country blocking off makes no external call', 0 === count( $GLOBALS['abss_test_remote_calls'] ) );

// Blocked error code must not count toward lockouts.
$protection = new ABSecurityShield\LoginProtection();
check(
	'blocked attempts do not count toward lockout',
	! $protection->record_failure( 'admin', new WP_Error( IpBlocking::ERROR_CODE, 'blocked' ) )
);

// Failed-login log skips blocked attempts (own throttled event covers it).
$before = count( $log->get_events( 1, 50, 'failed_login' ) );
$log->log_failed_login( 'admin', new WP_Error( IpBlocking::ERROR_CODE, 'blocked' ) );
check( 'failed-login log skips blocked attempts', $before === count( $log->get_events( 1, 50, 'failed_login' ) ) );


// --- M1 regressions (2.0.1): lookup only after password verified ----------
Settings::update(
	array(
		'ip_blocklist'          => array(),
		'login_allowlist'       => array(),
		'country_block_enabled' => true,
		'blocked_countries'     => array( 'RU' ),
	)
);
$_SERVER['REMOTE_ADDR'] = '198.51.100.99';
unset( $_SERVER['HTTP_CF_IPCOUNTRY'] );
$GLOBALS['abss_test_remote']       = array( 'code' => 200, 'body' => 'RU' );
$GLOBALS['abss_test_remote_calls'] = array();
$wrong = new WP_Error( 'incorrect_password', 'nope' );
check(
	'wrong password triggers no country lookup',
	$blocking->check_authentication( $wrong, 'admin', 'wrong' ) === $wrong
		&& 0 === count( $GLOBALS['abss_test_remote_calls'] )
);
$result = $blocking->check_authentication( $fake_user, 'admin', 'correct' );
check(
	'verified password from blocked country rejected after lookup',
	$result instanceof WP_Error && 1 === count( $GLOBALS['abss_test_remote_calls'] )
);
// Negative cache: failure is cached briefly, second call makes no request.
$GLOBALS['abss_test_remote']       = new WP_Error( 'http_request_failed', 'boom' );
$GLOBALS['abss_test_remote_calls'] = array();
check( 'failed lookup unknown (negative cache set)', null === $blocking->country_for_ip( '198.51.100.77' ) );
check(
	'negative cache avoids second external call',
	null === $blocking->country_for_ip( '198.51.100.77' )
		&& 1 === count( $GLOBALS['abss_test_remote_calls'] )
);
$GLOBALS['abss_test_remote'] = null;

// --- 2.0.2 regression: CF header applies before password verification -----
Settings::update(
	array(
		'country_block_enabled' => true,
		'blocked_countries'     => array( 'RU' ),
	)
);
$_SERVER['REMOTE_ADDR']           = '104.16.0.9';
$_SERVER['HTTP_CF_IPCOUNTRY']     = 'RU';
$GLOBALS['abss_test_remote_calls'] = array();
$result = $blocking->check_authentication( $wrong, 'admin', 'wrong' );
check(
	'blocked CF country + wrong password blocked, no external lookup',
	$result instanceof WP_Error && IpBlocking::ERROR_CODE === $result->get_error_code()
		&& 0 === count( $GLOBALS['abss_test_remote_calls'] )
);
$_SERVER['HTTP_CF_IPCOUNTRY'] = 'BD';
check(
	'allowed CF country + wrong password passes through',
	$blocking->check_authentication( $wrong, 'admin', 'wrong' ) === $wrong
);
unset( $_SERVER['HTTP_CF_IPCOUNTRY'] );
Settings::update( array( 'country_block_enabled' => false ) );

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll IP blocking tests passed.\n";
exit( $failures ? 1 : 0 );
