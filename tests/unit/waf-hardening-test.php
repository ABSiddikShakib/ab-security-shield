<?php
/**
 * Standalone test: Batch A WAF hardening (atomic rate
 * limiting, oversized/multipart/admin policies,
 * normalization depth, parameter pollution, SVG uploads,
 * coverage counters, signed rule feed, quarantine
 * hardening, activity-log chain verification).
 * Run: php tests/unit/waf-hardening-test.php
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

use ABSecurityShield\ActivityLog;
use ABSecurityShield\EmailAlerts;
use ABSecurityShield\Quarantine;
use ABSecurityShield\Settings;
use ABSecurityShield\SettingsTransfer;
use ABSecurityShield\Waf;
use ABSecurityShield\WafRateLimit;
use ABSecurityShield\WafRuleFeed;
use ABSecurityShield\Admin\DashboardPage;
use ABSecurityShield\Admin\MalwareScanPage;
use ABSecurityShield\Admin\SettingsPage;

Settings::ensure_defaults();

$now   = strtotime( '2026-12-14 12:00:00 UTC' );
$clock = static function () use ( &$now ) {
	return $now;
};
$waf   = new Waf( $clock );

function reset_settings( $overrides = array() ) {
	update_option( Settings::OPTION_NAME, array_merge( Settings::defaults(), $overrides ), false );
}

function reset_rate_table() {
	$GLOBALS['wpdb']->tables['wp_abss_rate_limits'] = array();
	$GLOBALS['abss_test_transient_store']           = array();
	$GLOBALS['abss_test_object_cache']              = array();
	$GLOBALS['abss_test_ext_object_cache']          = true;
	delete_option( Waf::COVERAGE_LAST_FLUSH_OPTION );
	delete_option( Waf::COVERAGE_FLUSH_LOCK_OPTION );
}

function waf_request( $overrides = array() ) {
	return array_merge(
		array(
			'uri'                => '/',
			'get'                => array(),
			'post'               => array(),
			'files'              => array(),
			'raw_body'           => '',
			'body_truncated'     => false,
			'content_length'     => 0,
			'content_type'       => '',
			'user_agent'         => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36',
			'method'             => 'GET',
			'ip'                 => '203.0.113.10',
			// Simulated web request: the tests themselves run
			// under the CLI SAPI, which is rate-limit exempt.
			'remote_addr'        => '203.0.113.10',
			'sapi'               => 'fpm-fcgi',
			'wp_cli'             => false,
			'logged_in'          => false,
			'can_manage_options' => false,
			'can_edit_posts'     => false,
		),
		$overrides
	);
}

function capture( $callback ) {
	ob_start();
	call_user_func( $callback );
	return ob_get_clean();
}

// ------------------------------------------------------------------
// Settings defaults + sanitisation for the new keys.
// ------------------------------------------------------------------
reset_settings();
$defaults = Settings::defaults();
check( 'admin sensitive policy defaults to exempt', 'exempt' === $defaults['waf_admin_sensitive_policy'] );
check( 'oversized action defaults to block_sensitive', 'block_sensitive' === $defaults['waf_oversized_action'] );
check( 'parameter pollution on by default', true === $defaults['waf_param_pollution_enabled'] );
check( 'SVG action defaults to block', 'block' === $defaults['waf_svg_action'] );
check( 'coverage stats on by default', true === $defaults['waf_coverage_stats_enabled'] );
check( 'rule feed off by default with no invented URL', false === $defaults['waf_rule_feed_enabled'] && '' === $defaults['waf_rule_feed_url'] && '' === $defaults['waf_rule_feed_secret'] );
check( 'rule feed cron off by default', false === $defaults['waf_rule_feed_cron_enabled'] );
check( 'chain verification on by default', true === $defaults['activity_log_chain_verify_enabled'] );

$clean = Settings::sanitize(
	array(
		'waf_admin_sensitive_policy' => 'destroy',
		'waf_oversized_action'       => 'destroy',
		'waf_svg_action'             => 'allow',
		'waf_rule_feed_url'          => 'http://feeds.example.com/rules.json',
		'waf_rule_feed_secret'       => 'short',
	)
);
check( 'invalid admin policy falls back to exempt', 'exempt' === $clean['waf_admin_sensitive_policy'] );
check( 'invalid oversized action falls back to block_sensitive', 'block_sensitive' === $clean['waf_oversized_action'] );
check( 'invalid SVG action falls back to block', 'block' === $clean['waf_svg_action'] );
check( 'non-HTTPS feed URL not stored', '' === $clean['waf_rule_feed_url'] );
check( 'too-short feed secret not stored', '' === $clean['waf_rule_feed_secret'] );

$clean = Settings::sanitize(
	array(
		'waf_admin_sensitive_policy' => 'monitor',
		'waf_oversized_action'       => 'block_all',
		'waf_svg_action'             => 'sanitize',
		'waf_rule_feed_url'          => 'https://feeds.example.com/rules.json',
		'waf_rule_feed_secret'       => 'valid-secret-1234567890',
		'waf_rule_feed_enabled'      => '1',
	)
);
check( 'valid new enums kept', 'monitor' === $clean['waf_admin_sensitive_policy'] && 'block_all' === $clean['waf_oversized_action'] && 'sanitize' === $clean['waf_svg_action'] );
check( 'valid feed URL/secret kept', 'https://feeds.example.com/rules.json' === $clean['waf_rule_feed_url'] && 'valid-secret-1234567890' === $clean['waf_rule_feed_secret'] && true === $clean['waf_rule_feed_enabled'] );
check(
	'private feed URL not stored',
	'' === Settings::sanitize( array( 'waf_rule_feed_url' => 'https://127.0.0.1/rules.json' ) )['waf_rule_feed_url']
);

// ------------------------------------------------------------------
// Atomic rate limiting.
// ------------------------------------------------------------------
reset_settings();
delete_option( WafRateLimit::DB_VERSION_OPTION );
$GLOBALS['abss_test_dbdelta'] = array();
WafRateLimit::ensure_table_if_needed();
check( 'rate-limit table created via dbDelta', false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'CREATE TABLE wp_abss_rate_limits' ) );
check( 'rate-limit bucket_key is primary key', false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'PRIMARY KEY  (bucket_key)' ) );
check( 'rate-limit schema version stored', 1 === (int) get_option( WafRateLimit::DB_VERSION_OPTION ) );
$dbdelta_count = count( $GLOBALS['abss_test_dbdelta'] );
WafRateLimit::ensure_table_if_needed();
check( 'rate-limit table creation is migration-safe no-op when current', $dbdelta_count === count( $GLOBALS['abss_test_dbdelta'] ) );

reset_rate_table();
$web_context = array( 'sapi' => 'fpm-fcgi', 'wp_cli' => false, 'remote_addr' => '203.0.113.10' );
$limiter     = new WafRateLimit( $clock, $web_context );
$first   = $limiter->check( '203.0.113.10', 'login', 2 );
$second  = $limiter->check( '203.0.113.10', 'login', 2 );
$third   = $limiter->check( '203.0.113.10', 'login', 2 );
check( 'rate limit counts sequentially in database', 1 === $first['count'] && 2 === $second['count'] && 3 === $third['count'] && 'database' === $third['storage'] );
check( 'rate limit allows up to limit then blocks', $first['allowed'] && $second['allowed'] && ! $third['allowed'] && $third['retry_after'] > 0 );
check( 'rate limit isolated per IP', 1 === $limiter->check( '198.51.100.20', 'login', 2 )['count'] );
check( 'rate limit isolated per endpoint group', 1 === $limiter->check( '203.0.113.10', 'xmlrpc', 2 )['count'] );
$rows_json = (string) json_encode( $GLOBALS['wpdb']->tables['wp_abss_rate_limits'] );
check( 'rate-limit rows store hashed keys, never raw IP', false === strpos( $rows_json, '203.0.113.10' ) && 1 === preg_match( '/[a-f0-9]{64}/', $rows_json ) );

$now += 61;
check( 'rate-limit window rolls over', 1 === ( new WafRateLimit( $clock, $web_context ) )->check( '203.0.113.10', 'login', 2 )['count'] );
$now -= 61;

// Concurrency simulation: a competing first request wins
// the insert (count 5); our retry must atomically add one.
reset_rate_table();
$GLOBALS['wpdb']->simulate_rate_insert_race = true;
$race = $limiter->check( '203.0.113.10', 'login', 10 );
check( 'insert race retries atomic update (5 + 1 = 6)', 6 === $race['count'] && 'database' === $race['storage'] );

// Bounded cleanup of expired buckets.
reset_rate_table();
for ( $i = 0; $i < 1005; $i++ ) {
	$GLOBALS['wpdb']->insert(
		'wp_abss_rate_limits',
		array(
			'bucket_key'     => hash( 'sha256', 'expired-' . $i ),
			'endpoint_group' => 'login',
			'window_start'   => $now - 3600,
			'hit_count'      => 1,
			'expires_at'     => $now - 60,
			'updated_at'     => $now - 3600,
		)
	);
}
$GLOBALS['wpdb']->insert(
	'wp_abss_rate_limits',
	array(
		'bucket_key'     => hash( 'sha256', 'fresh' ),
		'endpoint_group' => 'login',
		'window_start'   => $now,
		'hit_count'      => 1,
		'expires_at'     => $now + 3600,
		'updated_at'     => $now,
	)
);
check( 'cleanup deletes one bounded batch', 1000 === $limiter->cleanup_expired() );
check( 'cleanup keeps unexpired and remaining expired rows', 6 === count( $GLOBALS['wpdb']->tables['wp_abss_rate_limits'] ) );
check( 'cleanup second run drains the rest', 5 === $limiter->cleanup_expired() && 1 === count( $GLOBALS['wpdb']->tables['wp_abss_rate_limits'] ) );

// Transient fallback when the database is unavailable.
$saved_wpdb       = $GLOBALS['wpdb'];
$GLOBALS['wpdb']  = null;
$fallback         = $limiter->check( '203.0.113.10', 'login', 5 );
$fallback_second  = $limiter->check( '203.0.113.10', 'login', 5 );
$GLOBALS['wpdb']  = $saved_wpdb;
check( 'database failure falls back to transient counter', 'transient_fallback' === $fallback['storage'] && 1 === $fallback['count'] && 2 === $fallback_second['count'] );

// Cleanup cron sync.
reset_settings();
$GLOBALS['abss_test_cron'] = array();
( new WafRateLimit( $clock ) )->register();
check( 'rate-limit cleanup cron scheduled hourly', false !== wp_next_scheduled( WafRateLimit::CLEANUP_CRON_HOOK ) && 'hourly' === $GLOBALS['abss_test_schedules'][ WafRateLimit::CLEANUP_CRON_HOOK ] );
reset_settings(
	array(
		'waf_rate_limit_enabled'     => false,
		'waf_coverage_stats_enabled' => false,
	)
);
( new WafRateLimit( $clock ) )->register();
check( 'cleanup cron cleared when rate limiting and coverage off', false === wp_next_scheduled( WafRateLimit::CLEANUP_CRON_HOOK ) );
reset_settings();

// Local-recovery exemption (QA issue 3): CLI exempt for every
// group; loopback HTTP exempt for general only, granted by
// REMOTE_ADDR alone (never forwarded headers) and only when
// the resolved visitor is loopback too.
reset_rate_table();
$cli_limiter = new WafRateLimit( $clock, array( 'sapi' => 'cli', 'wp_cli' => false, 'remote_addr' => '' ) );
foreach ( array( 'login', 'xmlrpc', 'rest', 'general' ) as $group ) {
	$last = null;
	for ( $i = 0; $i < 4; $i++ ) {
		$last = $cli_limiter->check( '203.0.113.10', $group, 2 );
	}
	check( "CLI exempt from {$group} rate limit", true === $last['allowed'] && true === $last['exempt'] && 0 === $last['count'] );
}
$wp_cli_limiter = new WafRateLimit( $clock, array( 'sapi' => 'fpm-fcgi', 'wp_cli' => true, 'remote_addr' => '203.0.113.10' ) );
check( 'WP_CLI constant exempt from login rate limit', true === $wp_cli_limiter->check( '203.0.113.10', 'login', 1 )['exempt'] );
foreach ( array( '127.0.0.1', '::1' ) as $loopback ) {
	$loopback_limiter = new WafRateLimit(
		$clock,
		array( 'sapi' => 'fpm-fcgi', 'wp_cli' => false, 'remote_addr' => $loopback )
	);
	$last = null;
	for ( $i = 0; $i < 4; $i++ ) {
		$last = $loopback_limiter->check( $loopback, 'general', 2 );
	}
	check( "loopback {$loopback} exempt for general", true === $last['allowed'] && true === $last['exempt'] );
	foreach ( array( 'login', 'xmlrpc', 'rest' ) as $group ) {
		$last = null;
		for ( $i = 0; $i < 3; $i++ ) {
			$last = $loopback_limiter->check( $loopback, $group, 2 );
		}
		check( "loopback {$loopback} still counted for {$group}", false === $last['allowed'] && false === $last['exempt'] );
	}
}
// Spoofed X-Forwarded-For: 127.0.0.1 from a remote address:
// resolved IP claims loopback, REMOTE_ADDR does not.
$spoof_limiter = new WafRateLimit(
	$clock,
	array( 'sapi' => 'fpm-fcgi', 'wp_cli' => false, 'remote_addr' => '198.51.100.30' )
);
$last = null;
for ( $i = 0; $i < 3; $i++ ) {
	$last = $spoof_limiter->check( '127.0.0.1', 'general', 2 );
}
check( 'spoofed loopback header from remote not exempt', false === $last['allowed'] && false === $last['exempt'] );
// Local reverse proxy forwarding a public visitor.
$proxy_limiter = new WafRateLimit(
	$clock,
	array( 'sapi' => 'fpm-fcgi', 'wp_cli' => false, 'remote_addr' => '127.0.0.1' )
);
$last = null;
for ( $i = 0; $i < 3; $i++ ) {
	$last = $proxy_limiter->check( '198.51.100.31', 'general', 2 );
}
check( 'proxied public visitor via loopback not exempt', false === $last['allowed'] && false === $last['exempt'] );
$near_loopback_limiter = new WafRateLimit(
	$clock,
	array( 'sapi' => 'fpm-fcgi', 'wp_cli' => false, 'remote_addr' => '127.0.0.2' )
);
check( '127.0.0.2 is not exempt loopback', false === $near_loopback_limiter->check( '127.0.0.2', 'general', 1 )['exempt'] );

// Through inspect() in block mode with a low general limit:
// loopback/CLI recovery never 429s, remote spoofing does.
reset_settings(
	array(
		'waf_mode'                    => 'block',
		'waf_rate_limit_per_minute'   => 1,
	)
);
reset_rate_table();
$loopback_request = waf_request( array( 'ip' => '127.0.0.1', 'remote_addr' => '127.0.0.1' ) );
check(
	'block mode loopback general never 429',
	null === $waf->inspect( $loopback_request ) && null === $waf->inspect( $loopback_request )
);
$cli_login = waf_request(
	array(
		'uri'         => '/wp-login.php',
		'method'      => 'POST',
		'ip'          => '198.51.100.32',
		'remote_addr' => '',
		'sapi'        => 'cli',
		'post'        => array( 'log' => 'someone' ),
	)
);
check(
	'block mode CLI login never 429',
	null === $waf->inspect( $cli_login ) && null === $waf->inspect( $cli_login )
);
$spoof_request = waf_request( array( 'ip' => '127.0.0.1', 'remote_addr' => '198.51.100.33' ) );
$waf->inspect( $spoof_request );
$spoof_blocked = false;
try {
	$waf->inspect( $spoof_request );
} catch ( ABSS_Test_WP_Die $e ) {
	$spoof_blocked = true;
}
check( 'block mode spoofed loopback still 429', $spoof_blocked );
reset_settings();
reset_rate_table();

// ------------------------------------------------------------------
// Oversized-body policy + coverage classification.
// ------------------------------------------------------------------
reset_settings( array( 'waf_max_body_kb' => 8 ) );
$big_body = str_repeat( 'a', 9000 );

Settings::update( array( 'waf_oversized_action' => 'monitor' ) );
$hit = $waf->evaluate( waf_request( array( 'uri' => '/wp-login.php', 'method' => 'POST', 'raw_body' => $big_body, 'content_type' => 'text/plain' ) ) );
check( 'oversized monitor policy never block-action', null !== $hit && 'waf_oversized' === $hit['rule'] && 'monitor' === $hit['action'] );

Settings::update( array( 'waf_oversized_action' => 'block_sensitive' ) );
$hit = $waf->evaluate( waf_request( array( 'uri' => '/submit/', 'method' => 'POST', 'raw_body' => $big_body, 'content_type' => 'text/plain' ) ) );
check( 'oversized block_sensitive logs general endpoint', null !== $hit && 'monitor' === $hit['action'] );
check( 'oversized marks coverage partial + oversized', 'partial' === $waf->last_coverage()['kind'] && true === $waf->last_coverage()['oversized'] );
foreach ( array( '/wp-login.php', '/xmlrpc.php', '/wp-json/wp/v2/users/me', '/wp-json/wp/v2/settings' ) as $sensitive_uri ) {
	$hit = $waf->evaluate( waf_request( array( 'uri' => $sensitive_uri, 'method' => 'POST', 'raw_body' => $big_body, 'content_type' => 'text/plain', 'logged_in' => true ) ) );
	check( 'oversized block_sensitive blocks ' . $sensitive_uri, null !== $hit && 'block' === $hit['action'] );
}

Settings::update( array( 'waf_oversized_action' => 'block_all' ) );
$hit = $waf->evaluate( waf_request( array( 'uri' => '/submit/', 'method' => 'POST', 'raw_body' => $big_body, 'content_type' => 'text/plain' ) ) );
check( 'oversized block_all blocks general endpoint', null !== $hit && 'block' === $hit['action'] );
Settings::update( array( 'waf_oversized_action' => 'block_sensitive' ) );

// Large legitimate media upload (POST multipart, parts
// inspected individually) is not flagged for total size.
$hit = $waf->evaluate(
	waf_request(
		array(
			'uri'            => '/wp-admin/async-upload.php',
			'method'         => 'POST',
			'content_type'   => 'multipart/form-data; boundary=BOUNDARY',
			'content_length' => 5000000,
			'logged_in'      => true,
			'files'          => array(
				array(
					'name'    => 'photo.jpg',
					'type'    => 'image/jpeg',
					'content' => 'clean-image-bytes',
					'size'    => 5000000,
					'error'   => 0,
				),
			),
		)
	)
);
check( 'large multipart media upload not oversized-flagged', null === $hit && 'inspected' === $waf->last_coverage()['kind'] );

// Multipart to a sensitive non-upload endpoint over the
// limit is oversized.
$multipart_clean = "--BOUNDARY\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nclean\r\n--BOUNDARY--\r\n";
$hit             = $waf->evaluate(
	waf_request(
		array(
			'uri'            => '/wp-admin/options.php',
			'method'         => 'PUT',
			'content_type'   => 'multipart/form-data; boundary=BOUNDARY',
			'raw_body'       => $multipart_clean,
			'content_length' => 9000,
			'logged_in'      => true,
		)
	)
);
check( 'multipart oversized on sensitive non-upload endpoint blocks', null !== $hit && 'waf_oversized' === $hit['rule'] && 'block' === $hit['action'] );

// Coverage counters through inspect().
reset_settings( array( 'waf_max_body_kb' => 8 ) );
reset_rate_table();
delete_option( Waf::STATS_OPTION );
$waf->inspect( waf_request( array( 'uri' => '/?q=clean', 'get' => array( 'q' => 'clean' ) ) ) );
$waf->inspect( waf_request( array( 'uri' => '/wp-admin/', 'logged_in' => true, 'can_manage_options' => true ) ) );
Settings::update( array( 'login_allowlist' => array( '203.0.113.10' ) ) );
$waf->inspect( waf_request( array( 'uri' => '/?q=clean', 'get' => array( 'q' => 'clean' ) ) ) );
Settings::update( array( 'login_allowlist' => array() ) );
$waf->inspect( waf_request( array( 'uri' => '/submit/', 'method' => 'POST', 'raw_body' => $big_body, 'content_type' => 'text/plain' ) ) );
$coverage = $waf->coverage_counts( 1 );
check( 'coverage counts inspected', 1 === $coverage['inspected'] );
check( 'coverage counts skipped (admin + allowlist)', 2 === $coverage['skipped'] );
check( 'coverage counts partial + oversized', 1 === $coverage['partial'] && 1 === $coverage['oversized'] );
$today = $waf->today_counts();
check( 'today_counts merges coverage with monitored/blocked', isset( $today['monitored'], $today['blocked'], $today['inspected'], $today['partial'], $today['skipped'], $today['oversized'] ) );
Settings::update( array( 'waf_coverage_stats_enabled' => false ) );
$waf->inspect( waf_request( array( 'uri' => '/?q=clean', 'get' => array( 'q' => 'clean' ) ) ) );
check( 'coverage opt-out records nothing', 1 === $waf->coverage_counts( 1 )['inspected'] );
reset_settings();

// Audit item 9: coverage aggregation. Before, every
// frontend hit wrote the daily bucket row (50 hits = 50
// database writes). Now ordinary hits only increment
// object-cache pending counters; one throttled flush
// writes the accumulated delta.
function coverage_bucket_write_queries() {
	$writes = 0;
	foreach ( $GLOBALS['wpdb']->queries as $query ) {
		if ( 1 === preg_match( '/^(UPDATE|INSERT INTO|DELETE FROM) `wp_abss_rate_limits`/', $query ) ) {
			++$writes;
		}
	}
	return $writes;
}
reset_settings();
reset_rate_table();
delete_option( Waf::STATS_OPTION );
$GLOBALS['wpdb']->queries = array();
for ( $i = 0; $i < 50; $i++ ) {
	$waf->inspect( waf_request( array( 'uri' => '/?q=clean' . $i, 'get' => array( 'q' => 'clean' ) ) ) );
}
check( 'perf: 50 ordinary hits do zero coverage DB writes', 0 === coverage_bucket_write_queries()
	&& 0 === count( $GLOBALS['wpdb']->tables['wp_abss_rate_limits'] ) );
check( 'pending coverage counts are visible before flush', 50 === $waf->coverage_counts( 1 )['inspected'] );
$GLOBALS['wpdb']->queries = array();
$flushed                  = $waf->flush_coverage();
check( 'flush writes the accumulated delta once', 50 === $flushed
	&& 1 === count( $GLOBALS['wpdb']->tables['wp_abss_rate_limits'] )
	&& coverage_bucket_write_queries() <= 1 );
check( 'flushed coverage is not double-counted', 50 === $waf->coverage_counts( 1 )['inspected'] );
$GLOBALS['wpdb']->queries = array();
check( 'second flush with nothing pending writes nothing', 0 === $waf->flush_coverage()
	&& 0 === coverage_bucket_write_queries() );
for ( $i = 0; $i < 10; $i++ ) {
	$waf->inspect( waf_request( array( 'uri' => '/?q=clean', 'get' => array( 'q' => 'clean' ) ) ) );
}
check( 'hits after flush aggregate again with zero DB writes', 0 === coverage_bucket_write_queries()
	&& 60 === $waf->coverage_counts( 1 )['inspected'] );
check( 'hourly cleanup cron is a coverage flush backstop', isset( $GLOBALS['abss_test_hooks'][ WafRateLimit::CLEANUP_CRON_HOOK ] ) );
do_action( WafRateLimit::CLEANUP_CRON_HOOK );
check( 'cron backstop flushes pending coverage', 60 === $waf->coverage_counts( 1 )['inspected']
	&& 60 === (int) $GLOBALS['wpdb']->tables['wp_abss_rate_limits'][0]->hit_count );

// Cache eviction before a flush loses only the pending
// counts (documented approximate loss), never corrupts
// flushed totals.
for ( $i = 0; $i < 5; $i++ ) {
	$waf->inspect( waf_request( array( 'uri' => '/?q=clean', 'get' => array( 'q' => 'clean' ) ) ) );
}
wp_cache_delete( 'pending_' . wp_date( 'Y-m-d', $now ) . '_inspected', Waf::COVERAGE_CACHE_GROUP );
check( 'evicted pending counts are lost, flushed totals intact', 0 === $waf->flush_coverage()
	&& 60 === $waf->coverage_counts( 1 )['inspected'] );

// Atomic delta add survives the insert race (competing
// bucket at 5, our delta 7 lands on top).
reset_rate_table();
$GLOBALS['wpdb']->simulate_rate_insert_race = true;
check( 'atomic delta add survives insert race', WafRateLimit::atomic_add_bucket(
	hash( 'sha256', 'coverage-delta-race' ),
	'coverage',
	$now,
	$now + DAY_IN_SECONDS,
	$now,
	7
) && 12 === (int) $GLOBALS['wpdb']->tables['wp_abss_rate_limits'][0]->hit_count );

// Bucket reads chunk past 64 keys (31 days x 4 kinds).
reset_rate_table();
$many_keys = array();
for ( $i = 0; $i < 124; $i++ ) {
	$many_keys[] = hash( 'sha256', 'bucket-' . $i );
	$GLOBALS['wpdb']->insert(
		'wp_abss_rate_limits',
		array(
			'bucket_key'     => $many_keys[ $i ],
			'endpoint_group' => 'coverage',
			'window_start'   => $now,
			'hit_count'      => 1,
			'expires_at'     => $now + DAY_IN_SECONDS,
			'updated_at'     => $now,
		)
	);
}
check( 'bucket_counts reads all 124 coverage keys', 124 === count( WafRateLimit::bucket_counts( $many_keys ) ) );

// Without a persistent object cache: no per-hit DB
// write either; counts buffer in-process and only the
// lock+interval-throttled flush-window request records.
reset_settings();
reset_rate_table();
$GLOBALS['abss_test_ext_object_cache'] = false;
$GLOBALS['wpdb']->queries              = array();
$local_waf                             = new Waf( $clock );
$local_waf->inspect( waf_request( array( 'uri' => '/?q=clean', 'get' => array( 'q' => 'clean' ) ) ) );
check( 'no-cache hit does zero coverage DB writes', 0 === coverage_bucket_write_queries()
	&& 0 === count( $GLOBALS['wpdb']->tables['wp_abss_rate_limits'] ) );
check( 'no-cache pending count visible in-process', 1 === $local_waf->coverage_counts( 1 )['inspected'] );
check( 'no-cache flush-window request records its count', 1 === $local_waf->flush_coverage()
	&& 1 === $local_waf->coverage_counts( 1 )['inspected'] );
$local_waf2 = new Waf( $clock );
$local_waf2->inspect( waf_request( array( 'uri' => '/?q=clean', 'get' => array( 'q' => 'clean' ) ) ) );
check( 'no-cache hits inside the flush interval are dropped, not written', 0 === $local_waf2->flush_coverage()
	&& 1 === ( new Waf( $clock ) )->coverage_counts( 1 )['inspected'] );
delete_option( Waf::COVERAGE_LAST_FLUSH_OPTION );
update_option( Waf::COVERAGE_FLUSH_LOCK_OPTION, $now, false );
$local_waf3 = new Waf( $clock );
$local_waf3->inspect( waf_request( array( 'uri' => '/?q=clean', 'get' => array( 'q' => 'clean' ) ) ) );
check( 'no-cache flush lock contention drops counts without writing', 0 === $local_waf3->flush_coverage() );
delete_option( Waf::COVERAGE_FLUSH_LOCK_OPTION );
$now += Waf::COVERAGE_FLUSH_INTERVAL + 1;
$local_waf4 = new Waf( $clock );
$local_waf4->inspect( waf_request( array( 'uri' => '/?q=clean', 'get' => array( 'q' => 'clean' ) ) ) );
check( 'no-cache flush records again after the interval', 1 === $local_waf4->flush_coverage() );
$now -= Waf::COVERAGE_FLUSH_INTERVAL + 1;
$GLOBALS['abss_test_ext_object_cache'] = true;
reset_rate_table();
reset_settings();

// ------------------------------------------------------------------
// Multipart full inspection (raw, non-POST).
// ------------------------------------------------------------------
function multipart_body( $parts ) {
	$body = '';
	foreach ( $parts as $part ) {
		$body .= "--BOUNDARY\r\n" . $part['headers'] . "\r\n\r\n" . $part['content'] . "\r\n";
	}
	return $body . "--BOUNDARY--\r\n";
}
function multipart_request( $body ) {
	return waf_request(
		array(
			'uri'          => '/api/upload',
			'method'       => 'PUT',
			'content_type' => 'multipart/form-data; boundary=BOUNDARY',
			'raw_body'     => $body,
		)
	);
}

$hit = $waf->evaluate( multipart_request( multipart_body( array( array( 'headers' => 'Content-Disposition: form-data; name="q"', 'content' => '<script>alert(1)</script>' ) ) ) ) );
check( 'multipart text field attack detected', null !== $hit && 'multipart' === $hit['source'] && 'xss' === $hit['category'] );

$hit = $waf->evaluate( multipart_request( multipart_body( array( array( 'headers' => "Content-Disposition: form-data; name=\"f\"; filename=\"evil.php\"\r\nContent-Type: application/x-php", 'content' => 'clean' ) ) ) ) );
check( 'multipart dangerous filename detected', null !== $hit && 'upload' === $hit['category'] );

$hit = $waf->evaluate( multipart_request( multipart_body( array( array( 'headers' => "Content-Disposition: form-data; name=\"f\"; filename=\"photo.jpg\"\r\nContent-Type: text/html", 'content' => 'clean' ) ) ) ) );
check( 'multipart dangerous content-type detected', null !== $hit && 'waf_upload_mime_mismatch' === $hit['rule'] );

$hit = $waf->evaluate( multipart_request( multipart_body( array( array( 'headers' => "Content-Disposition: form-data; name=\"f\"; filename=\"photo.jpg\"\r\nContent-Type: image/jpeg", 'content' => 'bytes <?php evil(); ?>' ) ) ) ) );
check( 'multipart PHP tag in image content detected', null !== $hit && 'waf_upload_php_content' === $hit['rule'] );

$hit = $waf->evaluate(
	multipart_request(
		multipart_body(
			array(
				array( 'headers' => 'Content-Disposition: form-data; name="q"', 'content' => 'hello world' ),
				array( 'headers' => "Content-Disposition: form-data; name=\"f\"; filename=\"photo.jpg\"\r\nContent-Type: image/jpeg", 'content' => 'clean-image-bytes' ),
			)
		)
	)
);
check( 'clean multipart passes fully inspected', null === $hit && 'inspected' === $waf->last_coverage()['kind'] );

$many_parts = array();
for ( $i = 0; $i < 55; $i++ ) {
	$many_parts[] = array(
		'headers' => 'Content-Disposition: form-data; name="f' . $i . '"',
		'content' => 'clean',
	);
}
$hit = $waf->evaluate( multipart_request( multipart_body( $many_parts ) ) );
check( 'excess multipart parts mark coverage partial', 'partial' === $waf->last_coverage()['kind'] && null !== $hit && 'waf_oversized' === $hit['rule'] );

// ------------------------------------------------------------------
// Sensitive admin endpoint policy.
// ------------------------------------------------------------------
reset_settings();
$admin_attack = waf_request(
	array(
		'uri'                => '/wp-admin/options.php',
		'method'             => 'POST',
		'logged_in'          => true,
		'can_manage_options' => true,
		'post'               => array( 'q' => '<script>alert(1)</script>' ),
	)
);
check( 'admin exempt on sensitive endpoint by default', null === $waf->evaluate( $admin_attack ) && 'skipped' === $waf->last_coverage()['kind'] );

Settings::update( array( 'waf_admin_sensitive_policy' => 'monitor' ) );
$hit = $waf->evaluate( $admin_attack );
check( 'admin monitor policy inspects but never blocks', null !== $hit && 'monitor' === $hit['action'] );

Settings::update( array( 'waf_admin_sensitive_policy' => 'inspect' ) );
$hit = $waf->evaluate( $admin_attack );
check( 'admin inspect policy applies normal action', null !== $hit && ( ! isset( $hit['action'] ) || 'monitor' !== $hit['action'] ) );

$admin_nonsensitive = $admin_attack;
$admin_nonsensitive['uri'] = '/wp-admin/index.php';
check( 'admin still exempt on non-sensitive screen under inspect policy', null === $waf->evaluate( $admin_nonsensitive ) );

// Monitor policy rate limit logs instead of 429 in block mode.
reset_settings(
	array(
		'waf_mode'                    => 'block',
		'waf_admin_sensitive_policy'  => 'monitor',
		'waf_rate_limit_per_minute'   => 1,
	)
);
reset_rate_table();
$admin_clean = waf_request(
	array(
		'uri'                => '/wp-admin/options.php',
		'method'             => 'POST',
		'logged_in'          => true,
		'can_manage_options' => true,
		'post'               => array( 'q' => 'clean' ),
	)
);
check( 'admin monitor policy first request allowed', null === $waf->inspect( $admin_clean ) );
$hit = $waf->inspect( $admin_clean );
check( 'admin monitor policy rate limit is monitor, not 429', null !== $hit && 'waf_rate_limit' === $hit['rule'] && 'monitor' === $hit['action'] );
reset_settings();

// ------------------------------------------------------------------
// Normalization depth.
// ------------------------------------------------------------------
$payloads = array(
	'unicode escape'        => '\\u003cscript\\u003ealert(1)',
	'hex escape'            => '\\x3cscript\\x3ealert(1)',
	'%u encoding'           => '%u003cscript%u003ealert(1)',
	'triple URL encoding'   => '%25253Cscript%25253Ealert(1)',
	'mixed entity + URL'    => '%26%23x3c%3Bscript%26%23x3e%3Balert(1)',
	'entity exposes escape' => '&#x5c;u003cscript&#x5c;u003ealert(1)',
	'fullwidth'             => '＜ｓｃｒｉｐｔ＞alert(1)',
);
foreach ( $payloads as $label => $payload ) {
	$hit = $waf->evaluate( waf_request( array( 'get' => array( 'q' => $payload ) ) ) );
	check( 'normalization catches ' . $label, null !== $hit && 'xss' === $hit['category'] );
}

// ------------------------------------------------------------------
// Authenticated REST depth + relief preservation.
// ------------------------------------------------------------------
$nested = '{"x":"<script>alert(1)</script>"}';
for ( $i = 0; $i < 12; $i++ ) {
	$nested = '{"a":' . $nested . '}';
}
$hit = $waf->evaluate(
	waf_request(
		array(
			'uri'          => '/wp-json/wp/v2/posts',
			'method'       => 'POST',
			'logged_in'    => true,
			'content_type' => 'application/json',
			'raw_body'     => $nested,
		)
	)
);
check( 'authenticated REST deep nesting caught', null !== $hit && 'xss' === $hit['category'] );

$hit = $waf->evaluate(
	waf_request(
		array(
			'uri'            => '/wp-json/wp/v2/posts',
			'method'         => 'POST',
			'logged_in'      => true,
			'can_edit_posts' => true,
			'content_type'   => 'application/json',
			'raw_body'       => '{"content":"<script>alert(1)</script>"}',
		)
	)
);
check( 'Gutenberg content relief preserved for editors', null === $hit );

$hit = $waf->evaluate(
	waf_request(
		array(
			'uri'       => '/?wc-ajax=checkout',
			'method'    => 'POST',
			'logged_in' => true,
			'post'      => array( 'order_comments' => '<script>gift wrap</script>' ),
		)
	)
);
check( 'WooCommerce checkout relief preserved', null === $hit );

// ------------------------------------------------------------------
// Parameter pollution.
// ------------------------------------------------------------------
reset_settings();
$hit = $waf->evaluate( waf_request( array( 'uri' => '/?q=one&q=two', 'get' => array( 'q' => 'two' ) ) ) );
check( 'query duplicate differing values flagged', null !== $hit && 'waf_param_pollution' === $hit['rule'] && 'q' === $hit['param'] );
check( 'query duplicate identical values pass', null === $waf->evaluate( waf_request( array( 'uri' => '/?q=one&q=one', 'get' => array( 'q' => 'one' ) ) ) ) );
check( 'array parameter duplicates pass', null === $waf->evaluate( waf_request( array( 'uri' => '/?item[]=one&item[]=two', 'get' => array( 'item' => array( 'one', 'two' ) ) ) ) ) );
check( 'tracking parameter duplicates pass', null === $waf->evaluate( waf_request( array( 'uri' => '/?utm_source=a&utm_source=b&gclid=x&gclid=y', 'get' => array( 'utm_source' => 'b' ) ) ) ) );

$hit = $waf->evaluate(
	waf_request(
		array(
			'uri'          => '/submit/',
			'method'       => 'POST',
			'content_type' => 'application/x-www-form-urlencoded',
			'raw_body'     => 'agree=0&agree=1',
			'post'         => array( 'agree' => '1' ),
		)
	)
);
check( 'hidden-field + checkbox pattern passes', null === $hit );

$hit = $waf->evaluate(
	waf_request(
		array(
			'uri'          => '/submit/',
			'method'       => 'POST',
			'content_type' => 'application/x-www-form-urlencoded',
			'raw_body'     => 'role=subscriber&role=administrator',
			'post'         => array( 'role' => 'administrator' ),
		)
	)
);
check( 'body sensitive duplicate flagged', null !== $hit && 'waf_param_pollution' === $hit['rule'] && 'role' === $hit['param'] );

$hit = $waf->evaluate(
	waf_request(
		array(
			'uri'          => '/?role=subscriber',
			'method'       => 'POST',
			'get'          => array( 'role' => 'subscriber' ),
			'content_type' => 'application/x-www-form-urlencoded',
			'raw_body'     => 'role=administrator',
			'post'         => array( 'role' => 'administrator' ),
		)
	)
);
check( 'cross-source sensitive disagreement flagged', null !== $hit && 'waf_param_pollution' === $hit['rule'] );

$hit = $waf->evaluate( waf_request( array( 'uri' => '/?role=administrator&role[]=subscriber', 'get' => array( 'role' => array( 'subscriber' ) ) ) ) );
check( 'scalar + array type confusion flagged', null !== $hit && 'waf_param_pollution' === $hit['rule'] );

$hit = $waf->evaluate(
	waf_request(
		array(
			'uri'          => '/wp-json/wp/v2/users',
			'method'       => 'POST',
			'logged_in'    => true,
			'content_type' => 'application/json',
			'raw_body'     => '{"role":"subscriber","role":"administrator"}',
		)
	)
);
check( 'JSON duplicate sensitive key flagged', null !== $hit && 'waf_param_pollution' === $hit['rule'] );

check( 'pollution exclusion can be added', Waf::add_exclusion( array( 'path' => '/', 'param' => 'q', 'rule' => 'waf_param_pollution' ) ) );
check( 'pollution exclusion applies by rule + param', null === $waf->evaluate( waf_request( array( 'uri' => '/?q=one&q=two', 'get' => array( 'q' => 'two' ) ) ) ) );
Settings::update( array( 'waf_exclusions' => array() ) );

// Narrow GET exclusion (QA issue 2): exact path+param+rule
// passes in the query string, neighbouring variants hit.
reset_settings(
	array(
		'waf_exclusions' => array(
			array( 'path' => '/find/*', 'param' => 'q', 'rule' => 'sqli_union_select' ),
		),
	)
);
$sqli_value = '1 union select user_pass from wp_users';
check(
	'GET narrow exclusion exact match passes',
	null === $waf->evaluate( waf_request( array(
		'uri' => '/find/?q=1+union+select+user_pass+from+wp_users',
		'get' => array( 'q' => $sqli_value ),
	) ) )
);
$hit = $waf->evaluate( waf_request( array(
	'uri' => '/find/?q=1+union+select+user_pass+from+wp_users&other=1+union+select+user_pass+from+wp_users',
	'get' => array( 'q' => $sqli_value, 'other' => $sqli_value ),
) ) );
check( 'GET narrow exclusion neighbouring param hits', null !== $hit && 'sqli_union_select' === $hit['rule'] );
$hit = $waf->evaluate( waf_request( array(
	'uri' => '/find/?other=1+union+select+user_pass+from+wp_users',
	'get' => array( 'other' => $sqli_value ),
) ) );
check( 'GET narrow exclusion absent param does not relieve neighbour', null !== $hit && 'sqli_union_select' === $hit['rule'] );
$hit = $waf->evaluate( waf_request( array(
	'uri' => '/find/?q=1+union+select+user_pass+from+wp_users+%3Cscript%3Ex%3C%2Fscript%3E',
	'get' => array( 'q' => $sqli_value . ' <script>x</script>' ),
) ) );
check(
	'GET narrow exclusion neighbouring rule in same param hits',
	null !== $hit && 'xss_script_tag' === $hit['rule'] && 'q' === $hit['param']
);
$hit = $waf->evaluate( waf_request( array(
	'uri' => '/elsewhere/?q=1+union+select+user_pass+from+wp_users',
	'get' => array( 'q' => $sqli_value ),
) ) );
check( 'GET narrow exclusion neighbouring path hits', null !== $hit && 'sqli_union_select' === $hit['rule'] );
$hit = $waf->evaluate( waf_request( array(
	'uri' => '/find/union%20select/?q=1+union+select+user_pass+from+wp_users',
	'get' => array( 'q' => $sqli_value ),
) ) );
check( 'GET narrow exclusion does not relieve path payload', null !== $hit && 'sqli_union_select' === $hit['rule'] );
// Custom rules get the same narrow GET relief, no wider.
reset_settings(
	array(
		'waf_custom_rules' => array(
			array( 'pattern' => 'evilbot', 'action' => 'block', 'label' => 'bot' ),
		),
		'waf_exclusions'   => array(
			array( 'path' => '/find/', 'param' => 'q', 'rule' => 'custom_1' ),
		),
	)
);
check(
	'GET custom-rule narrow exclusion exact match passes',
	null === $waf->evaluate( waf_request( array(
		'uri' => '/find/?q=evilbot',
		'get' => array( 'q' => 'evilbot' ),
	) ) )
);
$hit = $waf->evaluate( waf_request( array(
	'uri' => '/find/?q=evilbot&other=evilbot',
	'get' => array( 'q' => 'evilbot', 'other' => 'evilbot' ),
) ) );
check( 'GET custom-rule exclusion neighbouring param hits', null !== $hit && 'custom_1' === $hit['rule'] );
// A custom pattern spanning the excluded pair and a
// neighbour is not attributable to the excluded param alone.
reset_settings(
	array(
		'waf_custom_rules' => array(
			array( 'pattern' => 'foo.*bar', 'action' => 'block', 'label' => 'span' ),
		),
		'waf_exclusions'   => array(
			array( 'path' => '/find/', 'param' => 'q', 'rule' => 'custom_1' ),
		),
	)
);
$hit = $waf->evaluate( waf_request( array(
	'uri' => '/find/?q=foo&other=bar',
	'get' => array( 'q' => 'foo', 'other' => 'bar' ),
) ) );
check( 'GET custom-rule exclusion spanning pairs still hits', null !== $hit && 'custom_1' === $hit['rule'] );
reset_settings();

Settings::update( array( 'waf_param_pollution_enabled' => false ) );
check( 'pollution toggle off disables detection', null === $waf->evaluate( waf_request( array( 'uri' => '/?q=one&q=two', 'get' => array( 'q' => 'two' ) ) ) ) );
reset_settings();

// ------------------------------------------------------------------
// SVG + upload content sniffing.
// ------------------------------------------------------------------
$clean_svg = '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10" fill="#fff"/></svg>';
check( 'clean SVG passes', null === Waf::svg_content_hit( $clean_svg ) );

$dangerous_svgs = array(
	'script element'    => '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
	'event handler'     => '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>',
	'javascript href'   => '<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><text>x</text></a></svg>',
	'external href'     => '<svg xmlns="http://www.w3.org/2000/svg"><image href="https://evil.example/x.png"/></svg>',
	'protocol-relative' => '<svg xmlns="http://www.w3.org/2000/svg"><image href="//evil.example/x.png"/></svg>',
	'@import'           => '<svg xmlns="http://www.w3.org/2000/svg"><style>@import "https://evil.example/x.css";</style></svg>',
	'ENTITY'            => '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg"></svg>',
	'foreignObject'     => '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><body>hi</body></foreignObject></svg>',
	'animate href'      => '<svg xmlns="http://www.w3.org/2000/svg"><animate href="https://evil.example/x"/></svg>',
);
foreach ( $dangerous_svgs as $label => $svg ) {
	$hit = Waf::svg_content_hit( $svg );
	check( 'dangerous SVG flagged: ' . $label, null !== $hit && 'waf_svg_dangerous' === $hit['rule'] );
}

$dirty_svg = '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(2)</script><image href="https://evil.example/x.png"/><rect width="10" height="10"/></svg>';
$sanitised = Waf::sanitize_svg( $dirty_svg );
check( 'SVG sanitiser removes dangerous constructs', is_string( $sanitised ) && null === Waf::svg_content_hit( $sanitised ) && false === strpos( $sanitised, '<script' ) && false === strpos( $sanitised, 'onload' ) && false === strpos( $sanitised, 'evil.example' ) );
check( 'oversized SVG cannot be sanitised', null === Waf::sanitize_svg( '<svg>' . str_repeat( 'a', Waf::MAX_SVG_BYTES + 1 ) . '</svg>' ) );
check( 'non-SVG cannot be sanitised into SVG', null === Waf::sanitize_svg( '<script>alert(1)</script>' ) );

$hit = $waf->evaluate(
	waf_request(
		array(
			'method' => 'POST',
			'files'  => array(
				array(
					'name'    => 'photo.jpg',
					'type'    => 'image/jpeg',
					'content' => 'bytes <?php evil(); ?>',
					'error'   => 0,
				),
			),
		)
	)
);
check( 'PHP tag in JPG flagged', null !== $hit && 'waf_upload_php_content' === $hit['rule'] );

$hit = $waf->evaluate(
	waf_request(
		array(
			'method' => 'POST',
			'files'  => array(
				array(
					'name'    => 'notes.txt',
					'type'    => 'text/plain',
					'content' => '<?php echo "code sample";',
					'error'   => 0,
				),
			),
		)
	)
);
check( 'PHP tag in TXT code sample exempt', null === $hit );

$hit = $waf->evaluate(
	waf_request(
		array(
			'method' => 'POST',
			'files'  => array(
				array(
					'name'    => 'photo.jpg',
					'type'    => 'image/jpeg',
					'content' => $dangerous_svgs['script element'],
					'error'   => 0,
				),
			),
		)
	)
);
check( 'dangerous SVG disguised as JPG flagged', null !== $hit && 'waf_svg_dangerous' === $hit['rule'] );

// Upload prefilter behaviour.
$GLOBALS['abss_test_can'] = false;
$upload_files            = array();
function make_upload( $name, $type, $content ) {
	global $upload_files;
	$tmp = tempnam( sys_get_temp_dir(), 'abss-upload-' );
	file_put_contents( $tmp, $content );
	$upload_files[] = $tmp;
	return array(
		'name'     => $name,
		'type'     => $type,
		'tmp_name' => $tmp,
		'size'     => strlen( $content ),
		'error'    => 0,
	);
}

reset_settings( array( 'waf_mode' => 'block', 'waf_svg_action' => 'block' ) );
$result = $waf->inspect_upload( make_upload( 'clean.svg', 'image/svg+xml', $clean_svg ) );
check( 'clean SVG upload allowed in block mode', empty( $result['error'] ) );
$result = $waf->inspect_upload( make_upload( 'dirty.svg', 'image/svg+xml', $dirty_svg ) );
check( 'dangerous SVG rejected in block mode (block setting)', ! empty( $result['error'] ) );

reset_settings( array( 'waf_mode' => 'monitor', 'waf_svg_action' => 'block' ) );
$result = $waf->inspect_upload( make_upload( 'dirty.svg', 'image/svg+xml', $dirty_svg ) );
check( 'dangerous SVG logged but allowed in monitor mode (block setting)', empty( $result['error'] ) );

reset_settings( array( 'waf_mode' => 'monitor', 'waf_svg_action' => 'sanitize' ) );
$upload = make_upload( 'dirty.svg', 'image/svg+xml', $dirty_svg );
$result = $waf->inspect_upload( $upload );
$rewritten = file_get_contents( $upload['tmp_name'] );
check( 'sanitize setting rewrites dangerous SVG upload', empty( $result['error'] ) && false === strpos( $rewritten, '<script' ) && null === Waf::svg_content_hit( $rewritten ) && $result['size'] === strlen( $rewritten ) );

$upload = make_upload( 'huge.svg', 'image/svg+xml', '<svg>' . str_repeat( 'a', Waf::MAX_SVG_BYTES + 100 ) . '</svg>' );
$result = $waf->inspect_upload( $upload );
check( 'unsanitisable oversized SVG rejected in sanitize mode', ! empty( $result['error'] ) );

foreach ( $upload_files as $tmp ) {
	if ( is_file( $tmp ) ) {
		unlink( $tmp );
	}
}
$GLOBALS['abss_test_can'] = true;
reset_settings();

// ------------------------------------------------------------------
// Signed rule feed: SSRF validation.
// ------------------------------------------------------------------
$syntax_cases = array(
	'http rejected'              => 'http://feeds.example.com/rules.json',
	'localhost rejected'         => 'https://localhost/rules.json',
	'loopback IP rejected'       => 'https://127.0.0.1/rules.json',
	'private IP rejected'        => 'https://10.0.0.1/rules.json',
	'link-local IP rejected'     => 'https://169.254.1.1/rules.json',
	'IPv6 loopback rejected'     => 'https://[::1]/rules.json',
	'mapped private rejected'    => 'https://[::ffff:10.0.0.1]/rules.json',
	'credentials rejected'       => 'https://user:pass@feeds.example.com/rules.json',
	'non-443 port rejected'      => 'https://feeds.example.com:8443/rules.json',
	'single-label rejected'      => 'https://intranet/rules.json',
	'internal suffix rejected'   => 'https://feeds.internal/rules.json',
	'local suffix rejected'      => 'https://feeds.local/rules.json',
);
foreach ( $syntax_cases as $label => $url ) {
	check( 'feed SSRF syntax: ' . $label, null !== WafRuleFeed::validate_url_syntax( $url ) );
}
check( 'feed SSRF syntax: public HTTPS accepted', null === WafRuleFeed::validate_url_syntax( 'https://feeds.example.com/rules.json' ) );
check( 'feed SSRF syntax: public IP accepted', null === WafRuleFeed::validate_url_syntax( 'https://8.8.8.8/rules.json' ) );
check( 'feed SSRF syntax: explicit 443 accepted', null === WafRuleFeed::validate_url_syntax( 'https://feeds.example.com:443/rules.json' ) );

$public_resolver  = static function () {
	return array( '8.8.8.8' );
};
$private_resolver = static function () {
	return array( '10.0.0.1' );
};
$mixed_resolver   = static function () {
	return array( '8.8.8.8', '192.168.1.1' );
};
$empty_resolver   = static function () {
	return array();
};
check( 'feed DNS public accepted', null === ( new WafRuleFeed( $clock, $public_resolver ) )->validate_url( 'https://feeds.example.com/rules.json' ) );
check( 'feed DNS private rejected', 'private_host' === ( new WafRuleFeed( $clock, $private_resolver ) )->validate_url( 'https://feeds.example.com/rules.json' ) );
check( 'feed DNS mixed public+private rejected', 'private_host' === ( new WafRuleFeed( $clock, $mixed_resolver ) )->validate_url( 'https://feeds.example.com/rules.json' ) );
check( 'feed DNS failure fails closed', 'dns_failed' === ( new WafRuleFeed( $clock, $empty_resolver ) )->validate_url( 'https://feeds.example.com/rules.json' ) );

// Audit item 8: explicit SSRF deny list. PHP's private/
// reserved filter alone passes CGNAT, documentation,
// benchmarking, multicast and NAT64-embedded metadata.
$public_ips = array(
	'8.8.8.8',
	'1.1.1.1',
	'93.184.216.34',
	'100.63.255.255',   // Just below CGNAT.
	'100.128.0.1',      // Just above CGNAT.
	'172.32.0.1',       // Just above private /12.
	'198.20.0.1',       // Just above benchmarking /15.
	'223.255.255.255',  // Just below multicast.
	'2001:4860:4860::8888',
	'2606:4700:4700::1111',
	'64:ff9b::808:808', // NAT64 embedding public 8.8.8.8.
	'2002:808:808::1',  // 6to4 embedding public 8.8.8.8.
);
foreach ( $public_ips as $ip ) {
	check( 'SSRF public allowed: ' . $ip, WafRuleFeed::is_public_ip( $ip ) );
}
$blocked_ips = array(
	'0.0.0.0',
	'0.1.2.3',            // 0.0.0.0/8.
	'10.0.0.1',
	'100.64.0.1',         // CGNAT.
	'100.100.100.200',    // CGNAT (also a metadata address).
	'100.127.255.255',
	'127.0.0.1',
	'169.254.169.254',    // Link-local metadata.
	'172.16.0.1',
	'172.31.255.255',
	'192.0.0.1',          // IETF protocol assignments.
	'192.0.2.1',          // Documentation.
	'192.88.99.1',        // Deprecated 6to4 relay.
	'192.168.1.1',
	'198.18.0.1',         // Benchmarking.
	'198.19.255.255',
	'198.51.100.1',       // Documentation.
	'203.0.113.1',        // Documentation.
	'224.0.0.1',          // Multicast.
	'239.255.255.255',
	'240.0.0.1',          // Reserved.
	'255.255.255.255',
	'::',
	'::1',
	'::ffff:8.8.8.8',     // Mapped form, even public.
	'::ffff:10.0.0.1',
	'::ffff:169.254.169.254',
	'::10.0.0.1',         // Compatible form.
	'::808:808',
	'64:ff9b::a9fe:a9fe', // NAT64 metadata.
	'64:ff9b::a00:1',     // NAT64 private.
	'64:ff9b::6440:1',    // NAT64 CGNAT.
	'64:ff9b:1::a9fe:a9fe', // Local-use NAT64.
	'100::1',             // Discard-only.
	'2001::1',            // Teredo.
	'2001:2::1',          // Benchmarking.
	'2001:db8::1',        // Documentation.
	'2001:10::1',         // ORCHID.
	'2001:20::1',         // ORCHIDv2.
	'2002:a9fe:a9fe::1',  // 6to4 metadata.
	'2002:a00:1::1',      // 6to4 private.
	'3fff::1',            // Documentation.
	'5f00::1',            // SRv6 SIDs.
	'fc00::1',            // Unique-local.
	'fd00:ec2::254',      // AWS IPv6 metadata.
	'fe80::1',            // Link-local.
	'fec0::1',            // Site-local.
	'ff02::1',            // Multicast.
	'not-an-ip',
	'',
);
foreach ( $blocked_ips as $ip ) {
	check( 'SSRF blocked: ' . ( '' === $ip ? '(empty)' : $ip ), ! WafRuleFeed::is_public_ip( $ip ) );
}
$cgnat_resolver = static function () {
	return array( '100.64.0.1' );
};
$nat64_resolver = static function () {
	return array( '64:ff9b::a9fe:a9fe' );
};
check( 'feed DNS CGNAT rejected', 'private_host' === ( new WafRuleFeed( $clock, $cgnat_resolver ) )->validate_url( 'https://feeds.example.com/rules.json' ) );
check( 'feed DNS NAT64 metadata rejected', 'private_host' === ( new WafRuleFeed( $clock, $nat64_resolver ) )->validate_url( 'https://feeds.example.com/rules.json' ) );
foreach ( array( 'https://100.64.0.1/rules.json', 'https://[64:ff9b::a9fe:a9fe]/rules.json', 'https://2852039166/rules.json', 'https://0xa9fea9fe/rules.json', 'https://metadata.google/rules.json' ) as $url ) {
	check( 'feed SSRF syntax blocked: ' . $url, null !== WafRuleFeed::validate_url_syntax( $url ) );
}

// Private-sites toggle: genuinely private staging stays
// allowed, metadata/CGNAT/special ranges never are.
$always_blocked = array(
	'169.254.169.254',
	'100.64.0.1',
	'100.100.100.200',
	'64:ff9b::a9fe:a9fe',
	'::ffff:169.254.169.254',
	'192.0.2.1',
	'198.18.0.1',
	'224.0.0.1',
	'240.0.0.1',
	'0.0.0.0',
	'fd00:ec2::254',
	'ff02::1',
	'2001:db8::1',
	'2002:a9fe:a9fe::1',
);
foreach ( $always_blocked as $ip ) {
	check( 'always blocked even with toggle: ' . $ip, WafRuleFeed::is_always_blocked_ip( $ip ) );
}
$staging_ips = array( '10.0.0.5', '172.16.0.5', '192.168.1.5', '127.0.0.1', '169.254.10.20', '::1', 'fd00::5', 'fe80::5', '8.8.8.8' );
foreach ( $staging_ips as $ip ) {
	check( 'staging allowed with toggle: ' . $ip, ! WafRuleFeed::is_always_blocked_ip( $ip ) );
}
foreach ( array( 'metadata.google.internal', 'metadata.google.internal.', 'metadata.google', '2852039166', '0xa9fea9fe', '0251.0376.0251.0376', '169.254.169.254.' ) as $host ) {
	check( 'always blocked host: ' . $host, WafRuleFeed::is_always_blocked_host( $host ) );
}
foreach ( array( 'localhost', 'staging.local', 'client.example.com', '192.168.1.5' ) as $host ) {
	check( 'staging host allowed: ' . $host, ! WafRuleFeed::is_always_blocked_host( $host ) );
}
$central = new ABSecurityShield\CentralManagement( $clock, $public_resolver );
check( 'hub toggle: private staging allowed', null === $central->validate_site_url( 'http://192.168.1.5:8080/site', true ) );
check( 'hub toggle: loopback staging allowed', null === $central->validate_site_url( 'http://[::1]:8080/site', true ) );
check( 'hub toggle: metadata refused', 'private_host' === $central->validate_site_url( 'http://169.254.169.254', true ) );
check( 'hub toggle: CGNAT refused', 'private_host' === $central->validate_site_url( 'http://100.64.0.1', true ) );
check( 'hub toggle: NAT64 metadata refused', 'private_host' === $central->validate_site_url( 'http://[64:ff9b::a9fe:a9fe]', true ) );
check( 'hub toggle: mapped metadata refused', 'private_host' === $central->validate_site_url( 'http://[::ffff:169.254.169.254]', true ) );
check( 'hub toggle: numeric metadata refused', 'private_host' === $central->validate_site_url( 'http://2852039166', true ) );
check( 'hub public: CGNAT refused', 'private_host' === $central->validate_site_url( 'https://100.64.0.1', false ) );

// ------------------------------------------------------------------
// Signed rule feed: update lifecycle with stubbed HTTP.
// ------------------------------------------------------------------
$feed_secret = 'valid-secret-1234567890';
function signed_feed_body( $version, $rules, $secret ) {
	$payload = array(
		'version' => $version,
		'rules'   => $rules,
	);
	return (string) json_encode(
		array(
			'payload'   => $payload,
			'signature' => hash_hmac( 'sha256', WafRuleFeed::canonical_json( $payload ), $secret ),
		)
	);
}

reset_settings();
delete_option( WafRuleFeed::STATE_OPTION );
$GLOBALS['abss_test_remote_calls'] = array();
$GLOBALS['abss_test_remote']       = array( 'code' => 200, 'body' => signed_feed_body( 1, array(), $feed_secret ) );
$result                            = ( new WafRuleFeed( $clock, $public_resolver ) )->update_now();
check( 'unconfigured feed makes no HTTP request', ! $result['ok'] && 'not_configured' === $result['status'] && 0 === count( $GLOBALS['abss_test_remote_calls'] ) );

reset_settings(
	array(
		'waf_rule_feed_enabled' => true,
		'waf_rule_feed_url'     => 'https://feeds.example.com/rules.json',
		'waf_rule_feed_secret'  => $feed_secret,
	)
);
delete_option( WafRuleFeed::STATE_OPTION );
$feed       = new WafRuleFeed( $clock, $public_resolver );
$rules_v1   = array(
	array(
		'id'      => 'evil-bot',
		'pattern' => 'evilbot',
		'action'  => 'block',
		'label'   => 'Known bad bot',
	),
	array(
		'id'      => 'other-bot',
		'pattern' => 'otherbot',
		'action'  => 'monitor',
		'label'   => 'Other bot',
	),
);
$GLOBALS['abss_test_remote_calls'] = array();
$GLOBALS['abss_test_remote']       = array( 'code' => 200, 'body' => signed_feed_body( 1, $rules_v1, $feed_secret ) );
$result                            = $feed->update_now();
check( 'valid signed feed applies', $result['ok'] && 'updated' === $result['status'] && 1 === $result['version'] && 2 === $result['rule_count'] );
$fetch_args = $GLOBALS['abss_test_remote_calls'][0][1];
check( 'feed fetch is SSRF-hardened', 0 === $fetch_args['redirection'] && true === $fetch_args['sslverify'] && true === $fetch_args['reject_unsafe_urls'] && WafRuleFeed::FETCH_TIMEOUT === $fetch_args['timeout'] && WafRuleFeed::MAX_FEED_BYTES + 1 === $fetch_args['limit_response_size'] );
$hit = $waf->evaluate( waf_request( array( 'get' => array( 'q' => 'evilbot' ) ) ) );
check( 'feed rule matches in WAF with feed_ id', null !== $hit && 'feed_evil-bot' === $hit['rule'] );

// Bad signature: previous rules remain.
$bad_body                          = (string) json_encode(
	array(
		'payload'   => array(
			'version' => 2,
			'rules'   => array(
				array(
					'id'      => 'new-bot',
					'pattern' => 'newbot',
					'action'  => 'block',
					'label'   => 'New bot',
				),
			),
		),
		'signature' => str_repeat( '0', 64 ),
	)
);
$GLOBALS['abss_test_remote'] = array( 'code' => 200, 'body' => $bad_body );
$result                      = $feed->update_now();
check( 'bad signature rejected, previous rules remain', ! $result['ok'] && 'signature_failed' === $result['status'] && 1 === $feed->state()['version'] );
check( 'bad signature rule not applied', null === $waf->evaluate( waf_request( array( 'get' => array( 'q' => 'newbot' ) ) ) ) );

// Invalid rule / duplicate id / too many rules reject whole feed.
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => signed_feed_body(
		2,
		array(
			array(
				'id'      => 'bad-rule',
				'pattern' => '(a+)+',
				'action'  => 'block',
				'label'   => 'Bad',
			),
		),
		$feed_secret
	),
);
$result = $feed->update_now();
check( 'unsafe feed regex rejects whole feed', ! $result['ok'] && 'invalid_rule' === $result['status'] && 1 === $feed->state()['version'] );

$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => signed_feed_body(
		2,
		array(
			array(
				'id'      => 'dup',
				'pattern' => 'onebot',
				'action'  => 'block',
				'label'   => 'One',
			),
			array(
				'id'      => 'dup',
				'pattern' => 'twobot',
				'action'  => 'block',
				'label'   => 'Two',
			),
		),
		$feed_secret
	),
);
$result = $feed->update_now();
check( 'duplicate feed rule id rejects whole feed', ! $result['ok'] && 'invalid_rule' === $result['status'] );

$many_rules = array();
for ( $i = 0; $i < WafRuleFeed::MAX_FEED_RULES + 1; $i++ ) {
	$many_rules[] = array(
		'id'      => 'rule-' . $i,
		'pattern' => 'bot' . $i,
		'action'  => 'monitor',
		'label'   => 'Bot ' . $i,
	);
}
$GLOBALS['abss_test_remote'] = array( 'code' => 200, 'body' => signed_feed_body( 2, $many_rules, $feed_secret ) );
$result                      = $feed->update_now();
check( 'too many feed rules rejected', ! $result['ok'] && 'invalid_schema' === $result['status'] );

// Valid v2, equal version, downgrade, rollback swap.
$rules_v2                    = array(
	array(
		'id'      => 'new-bot',
		'pattern' => 'newbot',
		'action'  => 'block',
		'label'   => 'New bot',
	),
);
$GLOBALS['abss_test_remote'] = array( 'code' => 200, 'body' => signed_feed_body( 2, $rules_v2, $feed_secret ) );
$result                      = $feed->update_now();
check( 'feed v2 applies and keeps v1 for rollback', $result['ok'] && 2 === $feed->state()['version'] && 1 === $feed->state()['previous_version'] );
check( 'feed v2 rule matches, v1 rule gone', null !== $waf->evaluate( waf_request( array( 'get' => array( 'q' => 'newbot' ) ) ) ) && null === $waf->evaluate( waf_request( array( 'get' => array( 'q' => 'evilbot' ) ) ) ) );

$result = $feed->update_now();
check( 'equal feed version is up-to-date no-op', $result['ok'] && 'up_to_date' === $result['status'] && 2 === $feed->state()['version'] );

$GLOBALS['abss_test_remote'] = array( 'code' => 200, 'body' => signed_feed_body( 1, $rules_v1, $feed_secret ) );
$result                      = $feed->update_now();
check( 'feed downgrade rejected', ! $result['ok'] && 'downgrade_rejected' === $result['status'] && 2 === $feed->state()['version'] );

$result = $feed->rollback();
check( 'feed rollback reapplies previous rules', $result['ok'] && 'rolled_back' === $result['status'] && 1 === $feed->state()['version'] && null !== $waf->evaluate( waf_request( array( 'get' => array( 'q' => 'evilbot' ) ) ) ) );
$result = $feed->rollback();
check( 'feed rollback again undoes rollback', $result['ok'] && 2 === $feed->state()['version'] && null !== $waf->evaluate( waf_request( array( 'get' => array( 'q' => 'newbot' ) ) ) ) );

// HTTP failures keep previous rules.
foreach (
	array(
		'redirect not followed' => array( 'code' => 302, 'body' => '' ),
		'HTTP 500'              => array( 'code' => 500, 'body' => 'error' ),
	) as $label => $response
) {
	$GLOBALS['abss_test_remote'] = $response;
	$result                      = $feed->update_now();
	check( 'feed ' . $label . ' rejected', ! $result['ok'] && 'http_error' === $result['status'] && 2 === $feed->state()['version'] );
}
$GLOBALS['abss_test_remote'] = array( 'code' => 200, 'body' => str_repeat( 'a', WafRuleFeed::MAX_FEED_BYTES + 1 ) );
$result                      = $feed->update_now();
check( 'oversized feed body rejected', ! $result['ok'] && 'invalid_body' === $result['status'] );
$GLOBALS['abss_test_remote'] = new WP_Error( 'http_request_failed', 'boom' );
$result                      = $feed->update_now();
check( 'feed fetch error rejected', ! $result['ok'] && 'fetch_failed' === $result['status'] );

// Disabling the feed stops its rules without deleting state.
Settings::update( array( 'waf_rule_feed_enabled' => false ) );
check( 'disabled feed rules stop applying', null === $waf->evaluate( waf_request( array( 'get' => array( 'q' => 'newbot' ) ) ) ) && 2 === $feed->state()['version'] );
Settings::update( array( 'waf_rule_feed_enabled' => true ) );

// Secret never exported/imported; URL/enabled are.
$transfer = new SettingsTransfer( $clock );
$export   = $transfer->build_export();
check( 'feed secret absent from export', ! isset( $export['settings']['waf_rule_feed_secret'] ) && false === strpos( (string) json_encode( $export ), $feed_secret ) );
check( 'feed URL/enabled present in export', 'https://feeds.example.com/rules.json' === $export['settings']['waf_rule_feed_url'] && true === $export['settings']['waf_rule_feed_enabled'] );
$import = $transfer->validate_import( $transfer->export_json() );
check( 'export imports with current feed secret preserved', $import['ok'] && $feed_secret === $import['settings']['waf_rule_feed_secret'] );
$tampered                                       = $export;
$tampered['settings']['waf_rule_feed_secret']   = 'imported-secret-123456';
$tampered['signature']                          = SettingsTransfer::sign_payload( $tampered );
$import                                         = $transfer->validate_import( (string) json_encode( $tampered ) );
check( 'import containing feed secret rejected', ! $import['ok'] && false !== strpos( implode( ' ', $import['errors'] ), 'waf_rule_feed_secret' ) );

// Settings-page masked secret handling.
foreach ( $GLOBALS['abss_test_hooks']['admin_init'] as $callback ) {
	call_user_func( $callback );
}
check( 'new settings fields registered', isset( $GLOBALS['abss_test_fields']['abss_field_waf_rule_feed_secret'], $GLOBALS['abss_test_fields']['abss_field_waf_admin_sensitive_policy'], $GLOBALS['abss_test_fields']['abss_field_activity_log_chain_verify_enabled'] ) );
$page        = new SettingsPage();
$field_html  = capture(
	static function () use ( $page ) {
		$page->render_field( $GLOBALS['abss_test_fields']['abss_field_waf_rule_feed_secret']['args'] );
	}
);
check( 'feed secret field is masked with clear checkbox', false !== strpos( $field_html, 'type="password"' ) && false !== strpos( $field_html, 'clear_waf_rule_feed_secret' ) && false === strpos( $field_html, $feed_secret ) );
$clean = $page->sanitize_settings(
	array(
		'_abss_form'           => '1',
		'_abss_scope'          => 'tab-alerts',
		'_abss_sentinel'       => '1',
		'waf_rule_feed_url'    => 'https://feeds.example.com/rules.json',
		'waf_rule_feed_secret' => '',
	)
);
check( 'blank feed secret field keeps saved secret', $feed_secret === $clean['waf_rule_feed_secret'] );
$clean = $page->sanitize_settings(
	array(
		'_abss_form'           => '1',
		'_abss_scope'          => 'tab-alerts',
		'_abss_sentinel'       => '1',
		'waf_rule_feed_url'    => 'https://127.0.0.1/rules.json',
		'waf_rule_feed_secret' => 'bad secret!',
	)
);
check( 'invalid feed URL/secret keep previous values', 'https://feeds.example.com/rules.json' === $clean['waf_rule_feed_url'] && $feed_secret === $clean['waf_rule_feed_secret'] );
$clean = $page->sanitize_settings(
	array(
		'_abss_form'                 => '1',
		'_abss_scope'                => 'tab-alerts',
		'_abss_sentinel'             => '1',
		'waf_rule_feed_url'          => 'https://feeds.example.com/rules.json',
		'waf_rule_feed_secret'       => '',
		'clear_waf_rule_feed_secret' => '1',
	)
);
check( 'clear checkbox removes feed secret', '' === $clean['waf_rule_feed_secret'] );
reset_settings();
delete_option( WafRuleFeed::STATE_OPTION );

// ------------------------------------------------------------------
// Activity-log scheduled chain verification.
// ------------------------------------------------------------------
reset_settings();
$GLOBALS['wpdb']->tables['wp_abss_activity_log'] = array();
delete_option( ActivityLog::CHAIN_STATE_OPTION );
$GLOBALS['abss_test_cron'] = array();
$log                       = new ActivityLog( $clock );
$log->register();
check( 'chain verification cron scheduled daily', false !== wp_next_scheduled( ActivityLog::CHAIN_VERIFY_CRON_HOOK ) && 'daily' === $GLOBALS['abss_test_schedules'][ ActivityLog::CHAIN_VERIFY_CRON_HOOK ] );
Settings::update( array( 'activity_log_chain_verify_enabled' => false ) );
( new ActivityLog( $clock ) )->register();
check( 'chain verification cron cleared when disabled', false === wp_next_scheduled( ActivityLog::CHAIN_VERIFY_CRON_HOOK ) );
Settings::update( array( 'activity_log_chain_verify_enabled' => true ) );

check( 'new event types are known', ActivityLog::is_known_event_type( 'activity_log_chain_broken' ) && ActivityLog::is_known_event_type( 'waf_param_pollution' ) && ActivityLog::is_known_event_type( 'waf_rule_feed_updated' ) && ActivityLog::is_known_event_type( 'waf_svg_sanitized' ) );
Settings::update( array( 'waf_rule_feed_secret' => $feed_secret ) );
check( 'feed secret redacted from log text', false === strpos( ActivityLog::redact_secrets( 'secret is ' . $feed_secret ), $feed_secret ) );
Settings::update( array( 'waf_rule_feed_secret' => '' ) );

$log->log( 'admin_login', 'Administrator admin logged in.' );
$log->log( 'settings_changed', 'Settings changed: waf_mode.' );
$result = $log->verify_chain_scheduled();
$state  = $log->chain_state();
check( 'clean chain verifies and stores state', $result['ok'] && $state['ok'] && $state['last_verified_at'] === $now && $state['checked'] >= 2 );
check( 'clean chain raises no tamper alert', 0 === $log->count_events( 'activity_log_chain_broken' ) );

$rows             = $GLOBALS['wpdb']->tables['wp_abss_activity_log'];
$tampered_id      = (int) $rows[0]->id;
$original_desc    = $rows[0]->description;
$rows[0]->description = 'Tampered description.';
$result           = $log->verify_chain_scheduled();
$state            = $log->chain_state();
check( 'tampered chain break detected with row id', ! $result['ok'] && ! $state['ok'] && $tampered_id === $state['broken_at_id'] );
check( 'tamper alert event logged once', 1 === $log->count_events( 'activity_log_chain_broken' ) );
$result = $log->verify_chain_scheduled();
check( 'same break does not re-alert next run', ! $result['ok'] && 1 === $log->count_events( 'activity_log_chain_broken' ) );

$rows[0]->description = $original_desc;
$result               = $log->verify_chain_scheduled();
check( 'recovered chain verifies and logs recovery', $result['ok'] && $log->chain_state()['ok'] && 1 === $log->count_events( 'activity_log_chain_verified' ) );

$alertable = ( new ReflectionClass( EmailAlerts::class ) )->getConstant( 'ALERTABLE' );
check( 'chain break is email-alertable', is_array( $alertable ) && in_array( 'activity_log_chain_broken', $alertable, true ) );
reset_settings(
	array(
		'alerts_enabled' => true,
		'alerts_email'   => 'owner@example.com',
	)
);
delete_option( 'abss_alerts_state' );
$GLOBALS['abss_test_mail'] = array();
$sent                      = ( new EmailAlerts( $clock ) )->handle_event(
	'activity_log_chain_broken',
	array(
		'user_login'  => '',
		'ip_address'  => '',
		'description' => 'Activity log hash chain verification FAILED at row #1.',
	)
);
check( 'chain break sends alert email to activity log', $sent && 1 === count( $GLOBALS['abss_test_mail'] ) && false !== strpos( $GLOBALS['abss_test_mail'][0][1], 'tampering suspected' ) && false !== strpos( $GLOBALS['abss_test_mail'][0][2], 'ab-security-shield-activity-log' ) );
reset_settings();

// ------------------------------------------------------------------
// Quarantine directory hardening + traversal.
// ------------------------------------------------------------------
function remove_tree( $dir ) {
	if ( is_link( $dir ) || is_file( $dir ) ) {
		unlink( $dir );
		return;
	}
	if ( ! is_dir( $dir ) ) {
		return;
	}
	foreach ( scandir( $dir ) as $entry ) {
		if ( '.' !== $entry && '..' !== $entry ) {
			remove_tree( $dir . '/' . $entry );
		}
	}
	rmdir( $dir );
}

$base       = sys_get_temp_dir() . '/abss-hardening-' . getmypid() . '/';
$site       = $base . 'site/';
$quarantine_dir = $site . 'wp-content/abss-quarantine/';
remove_tree( rtrim( $base, '/' ) );
mkdir( $site . 'wp-content/uploads', 0777, true );
file_put_contents( $base . 'secret.php', "<?php // outside\n" );
file_put_contents( $site . 'wp-content/uploads/evil.php', "<?php // inert\n" );
delete_option( Quarantine::ITEMS_OPTION );
$quarantine = new Quarantine( $clock, $site, $quarantine_dir );

$status = $quarantine->protection_status();
check( 'protection status before creation is read-only', ! $status['exists'] && ! $status['protected'] && ! is_dir( $quarantine_dir ) );
check( 'nginx snippet denies quarantine path', false !== strpos( Quarantine::nginx_snippet(), 'location ^~ /wp-content/abss-quarantine/' ) && false !== strpos( Quarantine::nginx_snippet(), 'deny all;' ) && false !== strpos( Quarantine::nginx_snippet(), 'return 403;' ) );

$traversals = array(
	'parent traversal'        => '../secret.php',
	'backslash traversal'     => 'wp-content\\..\\..\\secret.php',
	'absolute outside'        => $base . 'secret.php',
	'UNC path'                => '//server/share/evil.php',
	'drive path'              => 'C:/secret.php',
	'null byte'               => "wp-content/uploads/evil.php\0.php",
	'URL-encoded traversal'   => '%2e%2e%2fsecret.php',
);
foreach ( $traversals as $label => $path ) {
	check( 'quarantine refuses ' . $label, ! $quarantine->quarantine_file( $path, 'test' )['ok'] );
}
check( 'outside file untouched by traversal attempts', file_exists( $base . 'secret.php' ) && file_exists( $site . 'wp-content/uploads/evil.php' ) );

symlink( $site . 'wp-content/uploads/evil.php', $site . 'wp-content/uploads/link.php' );
check( 'quarantine refuses symlink source', ! $quarantine->quarantine_file( 'wp-content/uploads/link.php', 'test' )['ok'] );
unlink( $site . 'wp-content/uploads/link.php' );

$result = $quarantine->quarantine_file( 'wp-content/uploads/evil.php', 'test finding' );
check( 'quarantine succeeds with random hex item dir', $result['ok'] && 1 === preg_match( '/^[a-f0-9]{32}$/', $result['id'] ) );
$stored = $quarantine_dir . $result['id'] . '/file.quarantined';
check( 'stored file uses non-executable name', file_exists( $stored ) && 'quarantined' === pathinfo( $stored, PATHINFO_EXTENSION ) );
$status = $quarantine->protection_status();
check( 'protection status protected after quarantine', $status['protected'] && $status['index_correct'] && $status['htaccess_correct'] && $status['web_config_correct'] && $status['non_executable'] );
check( 'quarantine dir permissions owner-only', 0700 === $status['permissions'] );
check( 'deny files contain deny rules', false !== strpos( (string) file_get_contents( $quarantine_dir . '.htaccess' ), 'Require all denied' ) && false !== strpos( (string) file_get_contents( $quarantine_dir . 'web.config' ), '<deny users="*" />' ) && false !== strpos( (string) file_get_contents( $quarantine_dir . 'index.php' ), 'Silence is golden' ) );

// Tampered deny file is reported, then repaired on next quarantine.
file_put_contents( $quarantine_dir . '.htaccess', '' );
$status = $quarantine->protection_status();
check( 'emptied deny file reported unprotected', ! $status['protected'] && $status['htaccess_present'] && ! $status['htaccess_correct'] );
file_put_contents( $site . 'wp-content/uploads/evil2.php', "<?php // inert2\n" );
$result2 = $quarantine->quarantine_file( 'wp-content/uploads/evil2.php', 'test' );
check( 'next quarantine repairs deny file', $result2['ok'] && $quarantine->protection_status()['htaccess_correct'] );

// Symlinked protection file is refused, target untouched.
$outside_target = $base . 'outside-web.config';
file_put_contents( $outside_target, 'do-not-touch' );
unlink( $quarantine_dir . 'web.config' );
symlink( $outside_target, $quarantine_dir . 'web.config' );
file_put_contents( $site . 'wp-content/uploads/evil3.php', "<?php // inert3\n" );
$result3 = $quarantine->quarantine_file( 'wp-content/uploads/evil3.php', 'test' );
check( 'symlinked protection file refuses quarantine', ! $result3['ok'] && 'do-not-touch' === file_get_contents( $outside_target ) && file_exists( $site . 'wp-content/uploads/evil3.php' ) );
unlink( $quarantine_dir . 'web.config' );
$result3 = $quarantine->quarantine_file( 'wp-content/uploads/evil3.php', 'test' );
check( 'missing protection file recreated on quarantine', $result3['ok'] && $quarantine->protection_status()['web_config_correct'] );

// Symlinked quarantine directory is refused.
$link_target = $base . 'link-target/';
mkdir( $link_target, 0777, true );
symlink( rtrim( $link_target, '/' ), $base . 'quarantine-link' );
file_put_contents( $site . 'wp-content/uploads/evil4.php', "<?php // inert4\n" );
$linked_quarantine = new Quarantine( $clock, $site, $base . 'quarantine-link/' );
check( 'symlinked quarantine dir refused', ! $linked_quarantine->quarantine_file( 'wp-content/uploads/evil4.php', 'test' )['ok'] && file_exists( $site . 'wp-content/uploads/evil4.php' ) );

// Tampered metadata cannot traverse on restore/delete.
$items = get_option( Quarantine::ITEMS_OPTION );
foreach ( array( '../../escape.php', '..\\..\\escape.php' ) as $index => $escape_path ) {
	$escape_id = bin2hex( random_bytes( 16 ) );
	mkdir( $quarantine_dir . $escape_id, 0777, true );
	file_put_contents( $quarantine_dir . $escape_id . '/file.quarantined', 'payload' . $index );
	$items[ $escape_id ] = array(
		'id'             => $escape_id,
		'original_path'  => $escape_path,
		'hash'           => hash( 'sha256', 'payload' . $index ),
		'size'           => 8,
		'quarantined_at' => $now,
		'admin_id'       => 1,
		'finding'        => 'test',
		'status'         => 'quarantined',
		'restored_at'    => 0,
		'deleted_at'     => 0,
	);
}
$victim_dir = $base . 'victim/';
mkdir( $victim_dir, 0777, true );
file_put_contents( $victim_dir . 'keep.txt', 'keep' );
$items['../victim'] = array(
	'id'             => '../victim',
	'original_path'  => 'wp-content/uploads/evil.php',
	'hash'           => hash( 'sha256', 'keep' ),
	'size'           => 4,
	'quarantined_at' => $now,
	'admin_id'       => 1,
	'finding'        => 'test',
	'status'         => 'quarantined',
	'restored_at'    => 0,
	'deleted_at'     => 0,
);
update_option( Quarantine::ITEMS_OPTION, $items );
foreach ( array_keys( $items ) as $item_id ) {
	if ( isset( $items[ $item_id ]['original_path'] ) && false !== strpos( (string) $items[ $item_id ]['original_path'], 'escape.php' ) ) {
		check( 'metadata traversal restore refused: ' . $items[ $item_id ]['original_path'], ! $quarantine->restore( $item_id )['ok'] );
	}
}
check( 'no escaped restore file written', ! file_exists( $base . 'escape.php' ) && ! file_exists( dirname( rtrim( $site, '/' ) ) . '/escape.php' ) );
check( 'traversal item id delete refused, victim untouched', ! $quarantine->delete_permanently( '../victim', true )['ok'] && file_exists( $victim_dir . 'keep.txt' ) );
check( 'traversal item id restore refused', ! $quarantine->restore( '../../victim' )['ok'] );

// Admin displays: dashboard coverage + quarantine nginx snippet.
reset_settings();
$GLOBALS['abss_test_can'] = true;
$dashboard_html          = capture(
	static function () {
		( new DashboardPage() )->render();
	}
);
check( 'dashboard shows WAF coverage counters', false !== strpos( $dashboard_html, 'Coverage today (aggregated, approximate):' ) && false !== strpos( $dashboard_html, 'inspected' ) && false !== strpos( $dashboard_html, 'oversized' ) );
$malware_html = capture(
	static function () {
		( new MalwareScanPage() )->render_quarantine_tab();
	}
);
check( 'quarantine tab shows protection + nginx snippet', false !== strpos( $malware_html, 'Quarantine directory' ) && false !== strpos( $malware_html, 'location ^~ /wp-content/abss-quarantine/' ) && false !== strpos( $malware_html, 'deny all;' ) );

remove_tree( rtrim( $base, '/' ) );
delete_option( Quarantine::ITEMS_OPTION );
reset_settings();

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll WAF hardening tests passed.\n";
exit( $failures ? 1 : 0 );
