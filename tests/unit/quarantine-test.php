<?php
/**
 * Standalone test: manual file quarantine.
 * Run: php tests/unit/quarantine-test.php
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

use ABSecurityShield\Quarantine;
use ABSecurityShield\Settings;

Settings::ensure_defaults();

// Fake site tree.
$base = sys_get_temp_dir() . '/abss-quarantine-' . getmypid() . '/';
foreach ( array( 'wp-content/uploads', 'wp-content/plugins/p1', 'wp-includes' ) as $dir ) {
	mkdir( $base . $dir, 0777, true );
}
$evil_content = "<?php\n// inert test payload, never executed\neval(base64_decode(\$_POST['x']));\n";
file_put_contents( $base . 'wp-content/uploads/evil.php', $evil_content );
file_put_contents( $base . 'wp-config.php', "<?php // secrets\n" );
file_put_contents( $base . 'index.php', "<?php // front controller\n" );
file_put_contents( $base . 'wp-includes/version.php', "<?php \$wp_version = '6.8';\n" );

$now        = strtotime( '2026-12-14 12:00:00 UTC' );
$quarantine = new Quarantine(
	static function () use ( &$now ) {
		return $now;
	},
	$base
);
delete_option( Quarantine::ITEMS_OPTION );

// Handler registration (integration calls register()).
$quarantine->register();
foreach ( array( 'abss_quarantine_file', 'abss_quarantine_restore', 'abss_quarantine_delete', 'abss_quarantine_reconcile' ) as $action ) {
	check( 'handler registered: ' . $action, isset( $GLOBALS['abss_test_hooks'][ 'admin_post_' . $action ] ) );
}

// Refusals: wp-config, core-critical, traversal, outside, missing, symlink.
$refused = $quarantine->quarantine_file( 'wp-config.php', 'test' );
check( 'wp-config refused with guidance', ! $refused['ok'] && false !== strpos( $refused['guidance'], 'never quarantined' ) );
check( 'wp-config untouched', file_exists( $base . 'wp-config.php' ) );
check( 'root index.php refused', ! $quarantine->quarantine_file( 'index.php' )['ok'] );
check( 'wp-includes/version.php refused', ! $quarantine->quarantine_file( 'wp-includes/version.php' )['ok'] );
check( 'traversal refused', ! $quarantine->quarantine_file( '../outside.php' )['ok'] );
check( 'traversal via subdir refused', ! $quarantine->quarantine_file( 'wp-content/../../etc/passwd' )['ok'] );
check( 'absolute outside refused', ! $quarantine->quarantine_file( '/etc/passwd' )['ok'] );
check( 'missing file refused', ! $quarantine->quarantine_file( 'wp-content/uploads/nope.php' )['ok'] );
check( 'directory refused', ! $quarantine->quarantine_file( 'wp-content/uploads' )['ok'] );
symlink( $base . 'wp-content/uploads/evil.php', $base . 'wp-content/uploads/link.php' );
check( 'symlink refused', ! $quarantine->quarantine_file( 'wp-content/uploads/link.php' )['ok'] );
unlink( $base . 'wp-content/uploads/link.php' );

// Quarantine cycle.
$result = $quarantine->quarantine_file( 'wp-content/uploads/evil.php', 'uploads_php wp-content/uploads/evil.php' );
check( 'quarantine ok', $result['ok'] && 32 === strlen( $result['id'] ) );
$id   = $result['id'];
$item = $quarantine->get_item( $id );
check( 'original moved away', ! file_exists( $base . 'wp-content/uploads/evil.php' ) );
$stored = $base . 'wp-content/abss-quarantine/' . $id . '/file.quarantined';
check( 'stored as file.quarantined in random dir', file_exists( $stored ) );
check( 'metadata recorded', 'wp-content/uploads/evil.php' === $item['original_path']
	&& hash( 'sha256', $evil_content ) === $item['hash']
	&& strlen( $evil_content ) === $item['size']
	&& $now === $item['quarantined_at']
	&& 'quarantined' === $item['status'] );
foreach ( array( 'index.php', '.htaccess', 'web.config' ) as $protection ) {
	check( 'quarantine dir protected: ' . $protection, file_exists( $base . 'wp-content/abss-quarantine/' . $protection ) );
}
check( '.htaccess denies all', false !== strpos( file_get_contents( $base . 'wp-content/abss-quarantine/.htaccess' ), 'denied' ) );
check( 'already-quarantined file refused', ! $quarantine->quarantine_file( 'wp-content/abss-quarantine/' . $id . '/file.quarantined' )['ok'] );

// Restore: hash-verified round trip.
$restored = $quarantine->restore( $id );
check( 'restore ok', $restored['ok'] );
check( 'restored content identical', $evil_content === file_get_contents( $base . 'wp-content/uploads/evil.php' ) );
check( 'item tombstone kept as restored', 'restored' === $quarantine->get_item( $id )['status'] );
check( 'double restore refused', ! $quarantine->restore( $id )['ok'] );

// Overwrite protection + confirmed overwrite backs up existing.
$result2 = $quarantine->quarantine_file( 'wp-content/uploads/evil.php', 'again' );
$id2     = $result2['id'];
file_put_contents( $base . 'wp-content/uploads/evil.php', "<?php // replacement\n" );
check( 'restore overwrite refused without confirm', ! $quarantine->restore( $id2 )['ok'] );
check( 'replacement untouched after refusal', "<?php // replacement\n" === file_get_contents( $base . 'wp-content/uploads/evil.php' ) );
$restored2 = $quarantine->restore( $id2, true );
check( 'restore with confirm ok', $restored2['ok'] && '' !== $restored2['backup_id'] );
check( 'original content back after confirmed restore', $evil_content === file_get_contents( $base . 'wp-content/uploads/evil.php' ) );
$backup = $quarantine->get_item( $restored2['backup_id'] );
check( 'existing file backed up to quarantine', null !== $backup && 'quarantined' === $backup['status'] );

// Permanent delete requires explicit confirm.
check( 'delete without confirm refused', ! $quarantine->delete_permanently( $restored2['backup_id'] )['ok'] );
check( 'delete with confirm ok', $quarantine->delete_permanently( $restored2['backup_id'], true )['ok'] );
check( 'deleted tombstone kept', 'deleted' === $quarantine->get_item( $restored2['backup_id'] )['status'] );

// Tampered stored copy: restore refused.
$result3 = $quarantine->quarantine_file( 'wp-content/uploads/evil.php', 'third' );
$id3     = $result3['id'];
file_put_contents( $base . 'wp-content/abss-quarantine/' . $id3 . '/file.quarantined', 'tampered' );
check( 'tampered stored copy restore refused', ! $quarantine->restore( $id3 )['ok'] );
$report = $quarantine->reconcile();
check( 'reconcile reports hash mismatch', in_array( $id3, $report['hash_mismatch'], true ) );
check( 'delete tampered with confirm ok', $quarantine->delete_permanently( $id3, true )['ok'] );

// Reconcile: orphan file, metadata without file, interrupted ops.
$orphan_id = bin2hex( random_bytes( 16 ) );
mkdir( $base . 'wp-content/abss-quarantine/' . $orphan_id, 0777, true );
file_put_contents( $base . 'wp-content/abss-quarantine/' . $orphan_id . '/file.quarantined', 'orphan' );

$items              = get_option( Quarantine::ITEMS_OPTION );
$ghost_id           = bin2hex( random_bytes( 16 ) );
$items[ $ghost_id ] = array(
	'id'             => $ghost_id,
	'original_path'  => 'wp-content/uploads/ghost.php',
	'hash'           => hash( 'sha256', 'ghost' ),
	'size'           => 5,
	'quarantined_at' => $now,
	'admin_id'       => 1,
	'finding'        => 'test',
	'status'         => 'quarantined',
	'restored_at'    => 0,
	'deleted_at'     => 0,
);
$pending_id           = bin2hex( random_bytes( 16 ) );
file_put_contents( $base . 'wp-content/plugins/p1/pending.php', "<?php // pending\n" );
$items[ $pending_id ] = array(
	'id'             => $pending_id,
	'original_path'  => 'wp-content/plugins/p1/pending.php',
	'hash'           => hash( 'sha256', "<?php // pending\n" ),
	'size'           => 16,
	'quarantined_at' => $now,
	'admin_id'       => 1,
	'finding'        => 'test',
	'status'         => 'pending',
	'restored_at'    => 0,
	'deleted_at'     => 0,
);
update_option( Quarantine::ITEMS_OPTION, $items );

$report = $quarantine->reconcile();
check( 'reconcile orphan file reported', in_array( $orphan_id, $report['file_without_metadata'], true ) );
check( 'reconcile metadata without file reported', in_array( $ghost_id, $report['metadata_without_file'], true ) );
check( 'reconcile interrupted-before-move reported', in_array( $pending_id, $report['interrupted_before_move'], true ) );
check( 'reconcile does not delete orphan', file_exists( $base . 'wp-content/abss-quarantine/' . $orphan_id . '/file.quarantined' ) );

$report = $quarantine->reconcile( true );
check( 'reconcile repair drops stale pending metadata', null === $quarantine->get_item( $pending_id ) && file_exists( $base . 'wp-content/plugins/p1/pending.php' ) );
check( 'reconcile repair keeps orphan + ghost reported', in_array( $orphan_id, $report['file_without_metadata'], true ) && in_array( $ghost_id, $report['metadata_without_file'], true ) );

// Interrupted after move: pending status but stored file present.
$result4 = $quarantine->quarantine_file( 'wp-content/plugins/p1/pending.php', 'fourth' );
$items   = get_option( Quarantine::ITEMS_OPTION );
$items[ $result4['id'] ]['status'] = 'pending';
update_option( Quarantine::ITEMS_OPTION, $items );
$report = $quarantine->reconcile( true );
check( 'interrupted-after-move adopted as quarantined', in_array( $result4['id'], $report['interrupted_after_move'], true )
	&& 'quarantined' === $quarantine->get_item( $result4['id'] )['status'] );
check( 'adopted item restores', $quarantine->restore( $result4['id'] )['ok'] );

// Traversal in stored metadata cannot escape on restore.
$evil_id           = bin2hex( random_bytes( 16 ) );
mkdir( $base . 'wp-content/abss-quarantine/' . $evil_id, 0777, true );
file_put_contents( $base . 'wp-content/abss-quarantine/' . $evil_id . '/file.quarantined', 'payload' );
$items             = get_option( Quarantine::ITEMS_OPTION );
$items[ $evil_id ] = array(
	'id'             => $evil_id,
	'original_path'  => '../../tmp/escape.php',
	'hash'           => hash( 'sha256', 'payload' ),
	'size'           => 7,
	'quarantined_at' => $now,
	'admin_id'       => 1,
	'finding'        => 'test',
	'status'         => 'quarantined',
	'restored_at'    => 0,
	'deleted_at'     => 0,
);
update_option( Quarantine::ITEMS_OPTION, $items );
check( 'metadata traversal restore refused', ! $quarantine->restore( $evil_id )['ok'] );
check( 'no escaped file written', ! file_exists( dirname( rtrim( $base, '/' ) ) . '/tmp/escape.php' ) );

// Activity events fired for the lifecycle.
$fired_types = array_map(
	static function ( $fired ) {
		return $fired[1][0];
	},
	$GLOBALS['abss_test_actions_fired']
);
foreach ( array( 'quarantine_file', 'quarantine_restored', 'quarantine_deleted', 'quarantine_reconcile_issue' ) as $event ) {
	check( 'event fired: ' . $event, in_array( $event, $fired_types, true ) );
}

// Handler capability gate (nonce stub always passes; capability must not).
$GLOBALS['abss_test_can'] = false;
$_POST                   = array( 'path' => 'wp-config.php' );
$denied                  = false;
try {
	$quarantine->handle_quarantine_request();
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'handler denies non-admins', $denied );
$GLOBALS['abss_test_can'] = true;
$_POST                   = array();

// No weak random in quarantine.
$source = file_get_contents( dirname( __DIR__, 2 ) . '/includes/class-quarantine.php' );
check( 'no weak random in quarantine', 1 !== preg_match( '/\b(?:uniqid|mt_rand|rand|srand|mt_srand|array_rand)\s*\(/', $source ) );
check( 'quarantine uses random_bytes', false !== strpos( $source, 'random_bytes' ) );

// Cleanup.
$iterator = new RecursiveIteratorIterator(
	new RecursiveDirectoryIterator( rtrim( $base, '/' ), FilesystemIterator::SKIP_DOTS ),
	RecursiveIteratorIterator::CHILD_FIRST
);
foreach ( $iterator as $item ) {
	$item->isDir() ? rmdir( $item->getPathname() ) : unlink( $item->getPathname() );
}
rmdir( rtrim( $base, '/' ) );

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll quarantine tests passed.\n";
exit( $failures ? 1 : 0 );
