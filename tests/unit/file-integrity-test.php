<?php
/**
 * Standalone test: Phase 5 core file integrity.
 * Run: php tests/unit/file-integrity-test.php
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
function capture( $callback ) {
	ob_start();
	call_user_func( $callback );
	return ob_get_clean();
}

require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\FileIntegrity;
use ABSecurityShield\Admin\FileIntegrityPage;

Settings::ensure_defaults();

// Schedule sync on register.
check( 'scan cron scheduled daily', 'daily' === wp_get_schedule( FileIntegrity::CRON_HOOK ) );
Settings::update( array( 'file_integrity_schedule' => 'weekly' ) );
( new FileIntegrity() )->register();
check( 'schedule change resyncs cron', 'weekly' === wp_get_schedule( FileIntegrity::CRON_HOOK ) );
Settings::update( array( 'file_integrity_enabled' => false ) );
( new FileIntegrity() )->register();
check( 'disabling unschedules cron', false === wp_get_schedule( FileIntegrity::CRON_HOOK ) );
Settings::update(
	array(
		'file_integrity_enabled'  => true,
		'file_integrity_schedule' => 'daily',
	)
);
( new FileIntegrity() )->register();

// Pure comparison logic.
$hash = md5( 'core file' );
check( 'evaluate ok', 'ok' === FileIntegrity::evaluate( $hash, $hash, true ) );
check( 'evaluate modified', 'modified' === FileIntegrity::evaluate( $hash, md5( 'tampered' ), true ) );
check( 'evaluate missing', 'missing' === FileIntegrity::evaluate( $hash, null, false ) );
check( 'evaluate bad expected hash unverifiable', 'unverifiable' === FileIntegrity::evaluate( false, $hash, true ) );
check( 'evaluate unreadable unverifiable', 'unverifiable' === FileIntegrity::evaluate( $hash, null, true ) );

$filtered = FileIntegrity::filter_checksums(
	array(
		'index.php'                              => $hash,
		'wp-content/themes/x/style.css'          => $hash,
		'wp-includes/version.php'                => $hash,
		'../escape.php'                          => $hash,
	)
);
check( 'wp-content and traversal paths filtered', 2 === count( $filtered ) && isset( $filtered['index.php'] ) );

$unexpected = FileIntegrity::find_unexpected(
	array( 'index.php', 'wp-includes/version.php' ),
	array( 'index.php', 'wp-config.php', 'evil.php', 'wp-includes/version.php', 'wp-admin/backdoor.php' )
);
check( 'unexpected excludes wp-config', array( 'evil.php', 'wp-admin/backdoor.php' ) === $unexpected );

// Fake WordPress install on disk.
$base = sys_get_temp_dir() . '/abss-fi-' . getmypid() . '/';
foreach ( array( 'wp-admin', 'wp-includes', 'wp-content/uploads' ) as $dir ) {
	mkdir( $base . $dir, 0777, true );
}
file_put_contents( $base . 'index.php', 'front controller' );
file_put_contents( $base . 'wp-config.php', 'secrets here' );
file_put_contents( $base . 'wp-includes/version.php', 'version file' );
file_put_contents( $base . 'wp-admin/admin.php', 'tampered admin' );
file_put_contents( $base . 'wp-admin/evil.php', 'backdoor' );
file_put_contents( $base . 'wp-content/uploads/photo.php', 'upload php ignored' );

$checksums = array(
	'index.php'               => md5( 'front controller' ),
	'wp-includes/version.php' => md5( 'version file' ),
	'wp-admin/admin.php'      => md5( 'original admin' ),
	'wp-includes/missing.php' => md5( 'gone' ),
	'wp-includes/nohash.php'  => false,
	'wp-content/index.php'    => md5( 'silence' ),
);

$now     = strtotime( '2026-12-12 12:00:00 UTC' );
$fetcher = static function () use ( $checksums ) {
	return $checksums;
};
$integrity = new FileIntegrity(
	static function () use ( &$now ) {
		return $now;
	},
	$fetcher,
	$base
);

// Batched scan: 2 files, pauses, continuation scheduled.
$state = $integrity->scan( 2 );
check( 'batched scan pauses as running', 'running' === $state['status'] && 2 === $state['checked'] );
check( 'continuation scheduled', false !== wp_next_scheduled( FileIntegrity::CONTINUE_HOOK ) );

// Resume to completion.
$state = $integrity->scan();
check( 'scan completes', 'complete' === $state['status'] );
check( 'checked count excludes wp-content', 5 === $state['checked'] );
check( 'modified detected', 1 === $state['counts']['modified'] && 'wp-admin/admin.php' === $state['findings']['modified'][0] );
check( 'missing detected', 1 === $state['counts']['missing'] );
check( 'unverifiable kept separate', 1 === $state['counts']['unverifiable'] );
check( 'unexpected php detected', array( 'wp-admin/evil.php' ) === $state['findings']['unexpected'] );
check( 'wp-config never flagged', false === strpos( json_encode( $state['findings'] ), 'wp-config' ) );
check( 'state persisted', 'complete' === $integrity->get_state()['status'] );

// Activity log recorded the issues.
$log_rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'file_integrity_issues'" );
check( 'issues logged to activity log', 1 === count( $log_rows ) );

// Clean scan logs completion.
file_put_contents( $base . 'wp-admin/admin.php', 'original admin' );
file_put_contents( $base . 'wp-includes/missing.php', 'gone' );
unlink( $base . 'wp-admin/evil.php' );
$clean_checksums = $checksums;
unset( $clean_checksums['wp-includes/nohash.php'] );
$clean = new FileIntegrity(
	static function () use ( &$now ) {
		return $now;
	},
	static function () use ( $clean_checksums ) {
		return $clean_checksums;
	},
	$base
);
$state = $clean->scan();
check( 'clean scan zero issues', 0 === $state['counts']['modified'] + $state['counts']['missing'] + $state['counts']['unexpected'] );

// API failure: error state, previous findings preserved, never "clean".
$broken = new FileIntegrity(
	static function () use ( &$now ) {
		return $now;
	},
	static function () {
		return false;
	},
	$base
);
$state = $broken->scan();
check( 'api failure is error not clean', 'error' === $state['status'] && '' !== $state['error'] );
check( 'previous result preserved on error', $state['finished_at'] > 0 );

// Real fetcher: endpoint, validation, caching.
$real = new FileIntegrity(
	static function () use ( &$now ) {
		return $now;
	},
	null,
	$base
);
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => json_encode( array( 'checksums' => array( 'index.php' => $hash ) ) ),
);
$fetched = $real->fetch_checksums( '6.8.1', 'en_US' );
check( 'fetcher parses checksums map', isset( $fetched['index.php'] ) );
$call = $GLOBALS['abss_test_remote_calls'][ count( $GLOBALS['abss_test_remote_calls'] ) - 1 ];
check( 'fetcher hits official endpoint with version+locale', false !== strpos( $call[0], 'https://api.wordpress.org/core/checksums/1.0/?version=6.8.1&locale=en_US' ) );
check( 'fetcher sends neutral user agent', false !== strpos( $call[1]['user-agent'], 'AB Security Shield' ) );
$calls_before = count( $GLOBALS['abss_test_remote_calls'] );
$real->fetch_checksums( '6.8.1', 'en_US' );
check( 'checksums cached in transient', count( $GLOBALS['abss_test_remote_calls'] ) === $calls_before );

$GLOBALS['abss_test_remote'] = array(
	'code' => 500,
	'body' => 'nope',
);
check( 'http error returns false', false === $real->fetch_checksums( '9.9.9', 'en_US' ) );
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"unexpected":true}',
);
check( 'malformed body returns false', false === $real->fetch_checksums( '9.9.8', 'en_US' ) );

// Admin page rendering from stored state.
update_option(
	FileIntegrity::STATE_OPTION,
	array(
		'status'      => 'complete',
		'version'     => '6.8.1',
		'locale'      => 'en_US',
		'finished_at' => $now,
		'checked'     => 1500,
		'counts'      => array(
			'modified'     => 1,
			'missing'      => 0,
			'unexpected'   => 1,
			'unverifiable' => 0,
		),
		'findings'    => array(
			'modified'     => array( 'wp-admin/<script>.php' ),
			'missing'      => array(),
			'unexpected'   => array( 'evil.php' ),
			'unverifiable' => array(),
		),
	)
);
$html = capture( array( new FileIntegrityPage(), 'render' ) );
check( 'page shows issues guidance', false !== strpos( $html, 'Issues found' ) );
check( 'page escapes finding paths', false === strpos( $html, '<script>.php' ) && false !== strpos( $html, '&lt;script&gt;' ) );
check( 'page has run scan form with nonce', false !== strpos( $html, 'abss_run_file_scan' ) );

$GLOBALS['abss_test_can'] = false;
$denied = false;
try {
	capture( array( new FileIntegrityPage(), 'render' ) );
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'page denies non-admins', $denied );
$GLOBALS['abss_test_can'] = true;

// Cleanup fake install.
foreach ( array( 'index.php', 'wp-config.php', 'wp-includes/version.php', 'wp-includes/missing.php', 'wp-admin/admin.php', 'wp-content/uploads/photo.php' ) as $file ) {
	if ( file_exists( $base . $file ) ) {
		unlink( $base . $file );
	}
}
foreach ( array( 'wp-content/uploads', 'wp-content', 'wp-admin', 'wp-includes', '' ) as $dir ) {
	if ( is_dir( $base . $dir ) ) {
		rmdir( $base . $dir );
	}
}

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll file integrity tests passed.\n";
exit( $failures ? 1 : 0 );
