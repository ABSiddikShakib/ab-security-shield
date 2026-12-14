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
use ABSecurityShield\IntegrityBaseline;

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


// --- Batch B: plugin/theme integrity baseline ---
$bl_base = sys_get_temp_dir() . '/abss-baseline-' . getmypid() . '/';
foreach ( array( 'wp-content/plugins/my-plugin/lib', 'wp-content/themes/my-theme' ) as $dir ) {
	mkdir( $bl_base . $dir, 0777, true );
}
file_put_contents( $bl_base . 'wp-content/plugins/my-plugin/my-plugin.php', "<?php // v1\n" );
file_put_contents( $bl_base . 'wp-content/plugins/my-plugin/lib/helper.php', "<?php // helper\n" );
file_put_contents( $bl_base . 'wp-content/themes/my-theme/functions.php', "<?php // theme\n" );
file_put_contents( $bl_base . 'wp-content/themes/my-theme/style.css', "/* theme */\n" );

$bl_inventory = static function () use ( $bl_base ) {
	return array(
		array( 'type' => 'plugin', 'slug' => 'my-plugin', 'version' => '1.0', 'dir' => $bl_base . 'wp-content/plugins/my-plugin/' ),
		array( 'type' => 'theme', 'slug' => 'my-theme', 'version' => '2.0', 'dir' => $bl_base . 'wp-content/themes/my-theme/' ),
	);
};
$baseline = new IntegrityBaseline(
	static function () use ( &$now ) { return $now; },
	$bl_inventory,
	$bl_base . 'wp-content'
);
delete_option( IntegrityBaseline::OPTION_NAME );
check( 'no baseline initially', ! $baseline->exists() && null === $baseline->compare() );

$summary = $baseline->create();
check( 'baseline created with file count', 4 === $summary['total_files'] && $baseline->exists() );
check( 'baseline metadata has creator and versions', $summary['created_at'] === $now && '1.0' === $summary['components'][0]['version'] );
$stored_baseline = get_option( IntegrityBaseline::OPTION_NAME );
check( 'baseline manifest stores sha256:size:perms', 1 === preg_match( '/^[a-f0-9]{64}:\d+:[0-7]{4}$/', $stored_baseline['components']['plugin:my-plugin']['files']['my-plugin.php'] ) );

$clean_compare = $baseline->compare();
check( 'baseline compare clean when unchanged', 0 === $clean_compare['counts']['changed'] + $clean_compare['counts']['new'] + $clean_compare['counts']['missing'] );

file_put_contents( $bl_base . 'wp-content/themes/my-theme/functions.php', "<?php // tampered\n" );
file_put_contents( $bl_base . 'wp-content/plugins/my-plugin/evil.php', "<?php // new\n" );
unlink( $bl_base . 'wp-content/plugins/my-plugin/lib/helper.php' );
$dirty_compare = $baseline->compare();
check( 'baseline detects changed file', 1 === $dirty_compare['counts']['changed'] && in_array( 'my-theme/functions.php', $dirty_compare['findings']['changed'], true ) );
check( 'baseline detects new file', 1 === $dirty_compare['counts']['new'] && in_array( 'my-plugin/evil.php', $dirty_compare['findings']['new'], true ) );
check( 'baseline detects missing file', 1 === $dirty_compare['counts']['missing'] && in_array( 'my-plugin/lib/helper.php', $dirty_compare['findings']['missing'], true ) );
$bl_rows = array_column( $dirty_compare['components'], null, 'slug' );
check( 'baseline per-component rows', 1 === $bl_rows['my-theme']['changed'] && 1 === $bl_rows['my-plugin']['new'] );

// Pure manifest comparison incl. whole-component removal.
$pure = IntegrityBaseline::compare_manifests(
	array( 'plugin:a' => array( 'type' => 'plugin', 'slug' => 'a', 'version' => '1', 'files' => array( 'a.php' => 'h1:1' ) ) ),
	array()
);
check( 'removed component counts missing', 1 === $pure['counts']['missing'] );

// Scheduled/manual integrity scan includes baseline compare.
$bl_integrity = new FileIntegrity(
	static function () use ( &$now ) { return $now; },
	static function () use ( $clean_checksums ) { return $clean_checksums; },
	$base,
	$baseline
);
$bl_state = $bl_integrity->scan();
check( 'integrity scan attaches baseline compare', isset( $bl_state['baseline'] ) && 1 === $bl_state['baseline']['counts']['changed'] );
$recorded = $bl_integrity->record_baseline_compare();
check( 'manual baseline compare recorded', null !== $recorded && 1 === $recorded['counts']['new'] );

// Baseline UI wording + forms.
$html = capture( array( new FileIntegrityPage(), 'render' ) );
check( 'baseline UI says not proof of cleanliness', false !== strpos( $html, 'NOT proof of cleanliness' ) );
check( 'baseline UI has create/compare/delete nonce forms', false !== strpos( $html, 'abss_baseline_create' ) && false !== strpos( $html, 'abss_baseline_compare' ) && false !== strpos( $html, 'abss_baseline_delete' ) );
check( 'baseline UI confirm prompts present', false !== strpos( $html, 'confirm(' ) );

// Activity log events for baseline lifecycle.
$bl_log = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'baseline_created'" );
check( 'baseline creation logged', count( $bl_log ) >= 1 );
$bl_log = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'baseline_changes'" );
check( 'baseline changes logged', count( $bl_log ) >= 1 );

check( 'baseline delete works', true === $baseline->delete() && ! $baseline->exists() );
check( 'baseline delete when absent is false', false === $baseline->delete() );


// --- v2.2.1 Batch B: HMAC, permissions, custom paths, guidance ---
check( 'restoration guidance says never download/auto-restore', false !== strpos( FileIntegrity::restoration_guidance(), 'never downloads' ) && false !== strpos( FileIntegrity::restoration_guidance(), 'quarantine' ) );

// Restore fixture content, recreate a clean signed baseline.
file_put_contents( $bl_base . 'wp-content/themes/my-theme/functions.php', "<?php // theme\n" );
file_put_contents( $bl_base . 'wp-content/plugins/my-plugin/lib/helper.php', "<?php // helper\n" );
if ( file_exists( $bl_base . 'wp-content/plugins/my-plugin/evil.php' ) ) {
	unlink( $bl_base . 'wp-content/plugins/my-plugin/evil.php' );
}
$baseline->create();
$stored_signed = get_option( IntegrityBaseline::OPTION_NAME );
check( 'baseline is HMAC signed', ! empty( $stored_signed['hmac'] ) && 'valid' === $baseline->hmac_status( $stored_signed ) );
check( 'summary reports hmac valid', 'valid' === $baseline->summary()['hmac_status'] );

// Permission change reported separately from content change.
$helper = $bl_base . 'wp-content/plugins/my-plugin/lib/helper.php';
$perms_before = fileperms( $helper ) & 07777;
chmod( $helper, 0777 );
$perm_compare = $baseline->compare();
check( 'permission change detected', 1 === $perm_compare['counts']['permission_changed'] && 0 === $perm_compare['counts']['changed'] );
check( 'permission finding shows old -> new', false !== strpos( $perm_compare['findings']['permission_changed'][0], '0777' ) );
chmod( $helper, $perms_before );
$perm_clean = $baseline->compare();
check( 'permission restored compares clean', 0 === $perm_clean['counts']['permission_changed'] );

// Pure perms comparison incl. legacy entries without perms.
$pure_perms = IntegrityBaseline::compare_manifests(
	array( 'plugin:a' => array( 'type' => 'plugin', 'slug' => 'a', 'version' => '1', 'files' => array( 'a.php' => 'h:1:0644', 'b.php' => 'h:1' ) ) ),
	array( 'plugin:a' => array( 'type' => 'plugin', 'slug' => 'a', 'version' => '1', 'files' => array( 'a.php' => 'h:1:0777', 'b.php' => 'h:1:0777' ) ) )
);
check( 'pure perms change counted once, legacy skipped', 1 === $pure_perms['counts']['permission_changed'] && 0 === $pure_perms['counts']['changed'] );

// Tampered manifest: compare refused, alert event fired.
$tampered = $stored_signed;
$tampered['components']['plugin:my-plugin']['files']['my-plugin.php'] = hash( 'sha256', 'forged' ) . ':6:0644';
update_option( IntegrityBaseline::OPTION_NAME, $tampered );
$tamper_result = $baseline->compare();
check( 'tampered baseline compare refused', ! empty( $tamper_result['tampered'] ) && 'invalid' === $tamper_result['hmac_status'] && '' !== $tamper_result['error'] );
check( 'tampered baseline counts zeroed not clean-claimed', 0 === $tamper_result['counts']['changed'] && array() === $tamper_result['components'] );
$fired_types = array_map( static function ( $fired ) { return $fired[1][0]; }, $GLOBALS['abss_test_actions_fired'] );
check( 'tamper fires abss_security_event', in_array( 'baseline_tampered', $fired_types, true ) );

// Unsigned legacy baseline: compared but flagged.
$legacy = $stored_signed;
unset( $legacy['hmac'] );
update_option( IntegrityBaseline::OPTION_NAME, $legacy );
$legacy_result = $baseline->compare();
check( 'unsigned legacy compared with flag', 'unsigned-legacy' === $legacy_result['hmac_status'] && empty( $legacy_result['tampered'] ) );
update_option( IntegrityBaseline::OPTION_NAME, $stored_signed );

// Custom monitored paths.
mkdir( $bl_base . 'custom-dir', 0777, true );
file_put_contents( $bl_base . 'custom-dir/watched.txt', "watched v1\n" );
file_put_contents( $bl_base . 'custom-file.txt', "single v1\n" );
file_put_contents( $bl_base . 'wp-config.php', "secrets\n" );
$custom_baseline = new IntegrityBaseline(
	static function () use ( &$now ) { return $now; },
	$bl_inventory,
	$bl_base . 'wp-content',
	$bl_base,
	static function () {
		return array( 'custom-dir', 'custom-file.txt', '../outside.txt', 'wp-config.php', '/etc/passwd', 'missing-dir' );
	}
);
$validated = $custom_baseline->validate_custom_paths( array( 'custom-dir', '../x', 'wp-config.php' ) );
check( 'custom path validation accepts inside, rejects traversal/wp-config', 1 === count( $validated['valid'] ) && 2 === count( $validated['rejected'] ) );
$custom_summary = $custom_baseline->create();
check( 'custom paths baselined, rejected reported', $custom_summary['total_files'] >= 6 && count( $custom_summary['custom_rejected'] ) >= 4 );
file_put_contents( $bl_base . 'custom-dir/watched.txt', "watched v2 tampered\n" );
$custom_compare = $custom_baseline->compare();
check( 'custom dir change detected', in_array( 'custom-dir/watched.txt', $custom_compare['findings']['changed'], true ) );
check( 'custom rejected still reported on compare', count( $custom_compare['custom_rejected'] ) >= 4 );
$custom_baseline->delete();
unlink( $bl_base . 'custom-dir/watched.txt' );
rmdir( $bl_base . 'custom-dir' );
unlink( $bl_base . 'custom-file.txt' );
unlink( $bl_base . 'wp-config.php' );

// Restore fixture files and clean baseline tree.
$bl_iterator = new RecursiveIteratorIterator(
	new RecursiveDirectoryIterator( rtrim( $bl_base, '/' ), FilesystemIterator::SKIP_DOTS ),
	RecursiveIteratorIterator::CHILD_FIRST
);
foreach ( $bl_iterator as $item ) {
	$item->isDir() ? rmdir( $item->getPathname() ) : unlink( $item->getPathname() );
}
rmdir( rtrim( $bl_base, '/' ) );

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
