<?php
/**
 * Standalone test: Phase 11 database check + cleanup.
 * Run: php tests/unit/database-check-test.php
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
use ABSecurityShield\DatabaseCheck;
use ABSecurityShield\Admin\DatabasePage;
use ABSecurityShield\SettingsTransfer;

Settings::ensure_defaults();

$now = 1700000000;
$db  = new DatabaseCheck(
	static function () use ( $now ) {
		return $now;
	}
);
$wpdb = $GLOBALS['wpdb'];

// --- Seed core tables -------------------------------------------------------
$wpdb->tables['wp_options'] = array(
	(object) array( 'option_name' => 'big_autoload', 'option_value' => str_repeat( 'x', 900000 ), 'autoload' => 'yes' ),
	(object) array( 'option_name' => 'small_autoload', 'option_value' => 'abc', 'autoload' => 'on' ),
	(object) array( 'option_name' => 'big_not_autoload', 'option_value' => str_repeat( 'y', 900000 ), 'autoload' => 'off' ),
	(object) array( 'option_name' => '_transient_old', 'option_value' => 'v', 'autoload' => 'no' ),
	(object) array( 'option_name' => '_transient_timeout_old', 'option_value' => (string) ( $now - 100 ), 'autoload' => 'no' ),
	(object) array( 'option_name' => '_transient_fresh', 'option_value' => 'v', 'autoload' => 'no' ),
	(object) array( 'option_name' => '_transient_timeout_fresh', 'option_value' => (string) ( $now + 3600 ), 'autoload' => 'no' ),
	(object) array( 'option_name' => '_site_transient_oldsite', 'option_value' => 'v', 'autoload' => 'no' ),
	(object) array( 'option_name' => '_site_transient_timeout_oldsite', 'option_value' => (string) ( $now - 50 ), 'autoload' => 'no' ),
);
$wpdb->tables['wp_posts'] = array(
	(object) array( 'ID' => 1, 'post_type' => 'post', 'post_status' => 'publish', 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', $now - DAY_IN_SECONDS ) ),
	(object) array( 'ID' => 2, 'post_type' => 'revision', 'post_status' => 'inherit', 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', $now - DAY_IN_SECONDS ) ),
	(object) array( 'ID' => 3, 'post_type' => 'revision', 'post_status' => 'inherit', 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', $now - DAY_IN_SECONDS ) ),
	(object) array( 'ID' => 4, 'post_type' => 'revision', 'post_status' => 'inherit', 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', $now - DAY_IN_SECONDS ) ),
	(object) array( 'ID' => 5, 'post_type' => 'post', 'post_status' => 'auto-draft', 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', $now - ( 30 * DAY_IN_SECONDS ) ) ),
	(object) array( 'ID' => 6, 'post_type' => 'post', 'post_status' => 'auto-draft', 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', $now - DAY_IN_SECONDS ) ),
	(object) array( 'ID' => 7, 'post_type' => 'post', 'post_status' => 'trash', 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', $now - DAY_IN_SECONDS ) ),
);
$wpdb->tables['wp_comments'] = array(
	(object) array( 'comment_ID' => 1, 'comment_approved' => '1' ),
	(object) array( 'comment_ID' => 2, 'comment_approved' => 'spam' ),
	(object) array( 'comment_ID' => 3, 'comment_approved' => 'spam' ),
	(object) array( 'comment_ID' => 4, 'comment_approved' => 'trash' ),
);
$wpdb->tables['wp_postmeta'] = array(
	(object) array( 'meta_id' => 1, 'post_id' => 1, 'meta_key' => 'keep_me' ),
	(object) array( 'meta_id' => 2, 'post_id' => 999, 'meta_key' => 'orphan_a' ),
	(object) array( 'meta_id' => 3, 'post_id' => 998, 'meta_key' => 'orphan_b' ),
	(object) array( 'meta_id' => 4, 'post_id' => 1, 'meta_key' => '_oembed_abc' ),
	(object) array( 'meta_id' => 5, 'post_id' => 1, 'meta_key' => '_oembed_time_abc' ),
	(object) array( 'meta_id' => 6, 'post_id' => 1, 'meta_key' => 'not_oembed_cache' ),
);
$wpdb->tables['wp_commentmeta'] = array(
	(object) array( 'meta_id' => 1, 'comment_id' => 1, 'meta_key' => 'keep' ),
	(object) array( 'meta_id' => 2, 'comment_id' => 999, 'meta_key' => 'orphan' ),
);
$wpdb->tables['wp_users']    = array( (object) array( 'ID' => 1 ) );
$wpdb->tables['wp_usermeta'] = array(
	(object) array( 'umeta_id' => 1, 'user_id' => 1, 'meta_key' => 'keep' ),
	(object) array( 'umeta_id' => 2, 'user_id' => 999, 'meta_key' => 'orphan' ),
);
$wpdb->tables['wp_term_relationships'] = array(
	(object) array( 'object_id' => 1, 'term_taxonomy_id' => 1 ),
	(object) array( 'object_id' => 999, 'term_taxonomy_id' => 1 ),
);

// --- Checks -----------------------------------------------------------------
$checks = $db->run_checks();

check( 'default prefix warns', 'warning' === $checks['prefix']['status'] && 'wp_' === $checks['prefix']['display'] );
check( 'prefix has no cleanup', '' === $checks['prefix']['cleanup'] );
check( 'autoload total excludes non-autoloaded', 900003 === $checks['autoload']['count'] );
check( 'autoload over threshold warns', 'warning' === $checks['autoload']['status'] );
check( 'autoload names largest without values', false !== strpos( $checks['autoload']['explanation'], 'big_autoload' ) && false === strpos( $checks['autoload']['explanation'], str_repeat( 'x', 100 ) ) );
check( 'expired transients counted (incl. site)', 2 === $checks['expired_transients']['count'] );
check( 'revisions counted', 3 === $checks['revisions']['count'] );
check( 'only old auto-drafts counted', 1 === $checks['auto_drafts']['count'] );
check( 'trashed posts counted, report only', 1 === $checks['trashed_posts']['count'] && '' === $checks['trashed_posts']['cleanup'] );
check( 'spam counted', 2 === $checks['spam_comments']['count'] );
check( 'trashed comments counted', 1 === $checks['trashed_comments']['count'] );
check( 'orphaned postmeta counted and warns', 2 === $checks['orphaned_postmeta']['count'] && 'warning' === $checks['orphaned_postmeta']['status'] );
check( 'orphaned commentmeta counted', 1 === $checks['orphaned_commentmeta']['count'] );
check( 'orphaned usermeta counted', 1 === $checks['orphaned_usermeta']['count'] );
check( 'orphaned term relationships report only', 1 === $checks['orphaned_term_relationships']['count'] && '' === $checks['orphaned_term_relationships']['cleanup'] );
check( 'oembed cache counted precisely', 2 === $checks['oembed_cache']['count'] );
check( 'db size honest when unavailable', null === $checks['db_size']['count'] && 'Could not determine' === $checks['db_size']['display'] );
check( 'summary stored', null !== DatabaseCheck::last_summary() && DatabaseCheck::last_summary()['warnings'] >= 3 );
check( 'queries prepared with prefixed tables', false !== strpos( implode( "\n", $wpdb->queries ), '`wp_postmeta`' ) );
check( 'format_bytes', '500 B' === DatabaseCheck::format_bytes( 500 ) && '1.0 KB' === DatabaseCheck::format_bytes( 1024 ) );

// DB size when information_schema answers.
$wpdb->info_schema_rows = array(
	(object) array( 'name' => 'wp_posts', 'size_bytes' => 1048576 ),
	(object) array( 'name' => 'wp_options', 'size_bytes' => 524288 ),
);
$checks = $db->run_checks();
check( 'db size summed when available', 1572864 === $checks['db_size']['count'] && false !== strpos( $checks['db_size']['explanation'], 'wp_posts' ) );
$wpdb->info_schema_rows = array(
	(object) array( 'name' => 'wp_posts', 'size_bytes' => 0 ),
);
$checks = $db->run_checks();
check( 'zero-size information_schema is undetermined', null === $checks['db_size']['count'] );
$wpdb->info_schema_rows = null;

// --- Cleanup safety -----------------------------------------------------------
check( 'unknown category refused', null === $db->cleanup( 'users' ) );
check( 'prefix change not a category', null === $db->cleanup( 'prefix' ) );
check( 'options purge not a category', null === $db->cleanup( 'autoload' ) );

// Expired transients: pairs deleted, fresh kept.
$result = $db->cleanup( 'expired_transients' );
$names  = array_column( $wpdb->tables['wp_options'], 'option_name' );
check( 'expired transient pairs deleted', 2 === $result['deleted'] && 0 === $result['remaining'] );
check( 'fresh transient kept', in_array( '_transient_fresh', $names, true ) && in_array( '_transient_timeout_fresh', $names, true ) );
check( 'expired value rows gone too', ! in_array( '_transient_old', $names, true ) && ! in_array( '_site_transient_oldsite', $names, true ) );
check( 'non-transient options untouched', in_array( 'big_autoload', $names, true ) );

// Revisions: batch limit respected via core API.
$result = $db->cleanup( 'revisions', 2 );
check( 'revision batch limit respected', 2 === $result['deleted'] && 1 === $result['remaining'] );
check( 'revisions deleted via core API', 2 === count( $GLOBALS['abss_test_deleted_revisions'] ) );
$result = $db->cleanup( 'revisions' );
check( 'remaining revision deleted', 1 === $result['deleted'] && 0 === $result['remaining'] );

// Auto-drafts: old only, force delete.
$result = $db->cleanup( 'auto_drafts' );
$post_ids = array_column( $wpdb->tables['wp_posts'], 'ID' );
check( 'old auto-draft deleted, recent kept', 1 === $result['deleted'] && in_array( 6, $post_ids, true ) && ! in_array( 5, $post_ids, true ) );
check( 'published and trashed posts untouched', in_array( 1, $post_ids, true ) && in_array( 7, $post_ids, true ) );

// Comments via core API.
$result = $db->cleanup( 'spam_comments' );
check( 'spam deleted via core API', 2 === $result['deleted'] && 0 === $result['remaining'] );
$result = $db->cleanup( 'trashed_comments' );
check( 'trashed comments deleted, approved kept', 1 === $result['deleted'] && 1 === count( $wpdb->tables['wp_comments'] ) );

// Orphans: batch limit + valid rows kept.
$result = $db->cleanup( 'orphaned_postmeta', 1 );
check( 'orphan batch limit respected', 1 === $result['deleted'] && 1 === $result['remaining'] );
$result = $db->cleanup( 'orphaned_postmeta', 99999 );
$meta_ids = array_column( $wpdb->tables['wp_postmeta'], 'meta_id' );
check( 'orphans deleted, valid meta kept', 1 === $result['deleted'] && in_array( 1, $meta_ids, true ) );
check( 'oversized limit clamped in query', false !== strpos( implode( "\n", $wpdb->queries ), 'LIMIT 1000' ) );

$result = $db->cleanup( 'orphaned_commentmeta' );
check( 'orphaned commentmeta deleted', 1 === $result['deleted'] && 1 === count( $wpdb->tables['wp_commentmeta'] ) );
$result = $db->cleanup( 'orphaned_usermeta' );
check( 'orphaned usermeta deleted, user kept', 1 === $result['deleted'] && 1 === count( $wpdb->tables['wp_users'] ) && 1 === count( $wpdb->tables['wp_usermeta'] ) );

// oEmbed cache only.
$result   = $db->cleanup( 'oembed_cache' );
$meta_ids = array_column( $wpdb->tables['wp_postmeta'], 'meta_id' );
check( 'oembed cache deleted, other meta kept', 2 === $result['deleted'] && in_array( 6, $meta_ids, true ) );

// Activity log recorded cleanups without data values.
$log_rows = isset( $wpdb->tables['wp_abss_activity_log'] ) ? $wpdb->tables['wp_abss_activity_log'] : array();
$cleanup_events = array_filter(
	$log_rows,
	static function ( $row ) {
		return 'database_cleanup' === $row->event_type;
	}
);
check( 'cleanups logged to activity log', count( $cleanup_events ) >= 8 );
check( 'log has category and counts only', false !== strpos( reset( $cleanup_events )->description, 'deleted' ) );

// --- Admin handler guardrails ---------------------------------------------------
$page = new DatabasePage();
$GLOBALS['abss_test_can'] = false;
$threw = false;
try {
	$page->handle_cleanup();
} catch ( ABSS_Test_WP_Die $e ) {
	$threw = true;
}
check( 'cleanup handler requires capability', $threw );
$GLOBALS['abss_test_can'] = true;

$_POST['abss_category'] = 'users';
$threw = false;
try {
	$page->handle_cleanup();
} catch ( ABSS_Test_WP_Die $e ) {
	$threw = true;
}
check( 'cleanup handler rejects unknown category', $threw );
check( 'nonce verified in handler', 'abss_database_cleanup' === $GLOBALS['abss_test_nonce_verified'] );

// Page renders with backup warning and confirm buttons only where junk exists.
ob_start();
$page->render();
$html = ob_get_clean();
check( 'database page renders checks', false !== strpos( $html, 'Table prefix' ) && false !== strpos( $html, 'Autoloaded options' ) );
check( 'backup warning prominent', false !== strpos( $html, 'Back up your database before any cleanup' ) );
check( 'never-offered list shown', false !== strpos( $html, 'changing the table prefix' ) );

// Custom prefix: checks use it and prefix status is ok.
foreach ( array_keys( $wpdb->tables ) as $table ) {
	$wpdb->tables[ str_replace( 'wp_', 'site_', $table ) ] = $wpdb->tables[ $table ];
	unset( $wpdb->tables[ $table ] );
}
$wpdb->prefix = 'site_';
$checks       = $db->run_checks();
check( 'custom prefix ok and used in queries', 'ok' === $checks['prefix']['status'] && false !== strpos( implode( "\n", $wpdb->queries ), '`site_postmeta`' ) );


// --- M5 regressions (2.0.1) -------------------------------------------------
// HPOS order meta in postmeta is never counted/deleted as orphaned,
// sibling installs are excluded from DB size, custom-type
// auto-drafts are excluded. (Prefix is site_ at this point.)
$wpdb->tables['site_postmeta'][] = (object) array( 'meta_id' => 900, 'post_id' => 777, 'meta_key' => '_billing_email' );
$wpdb->tables['site_postmeta'][] = (object) array( 'meta_id' => 901, 'post_id' => 777, 'meta_key' => '_order_total' );
$wpdb->tables['site_postmeta'][] = (object) array( 'meta_id' => 902, 'post_id' => 777, 'meta_key' => 'genuine_orphan' );
$checks = $db->run_checks();
check(
	'HPOS order meta excluded from orphan count',
	1 === $checks['orphaned_postmeta']['count']
);
$result     = $db->cleanup( 'orphaned_postmeta' );
$meta_keys  = array_map(
	static function ( $row ) {
		return $row->meta_key;
	},
	$wpdb->tables['site_postmeta']
);
check(
	'orphan cleanup keeps HPOS order meta',
	1 === $result['deleted']
		&& in_array( '_billing_email', $meta_keys, true )
		&& in_array( '_order_total', $meta_keys, true )
		&& ! in_array( 'genuine_orphan', $meta_keys, true )
);
$wpdb->tables['site_posts'][] = (object) array( 'ID' => 950, 'post_type' => 'custom_thing', 'post_status' => 'auto-draft', 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', time() - ( 30 * DAY_IN_SECONDS ) ) );
$checks = $db->run_checks();
check(
	'custom post type auto-drafts excluded',
	0 === $checks['auto_drafts']['count']
);
$wpdb->info_schema_rows = array(
	(object) array( 'name' => 'site_posts', 'size_bytes' => 1000 ),
	(object) array( 'name' => 'site_2_posts', 'size_bytes' => 999999 ),
	(object) array( 'name' => 'site_shop_orders', 'size_bytes' => 888888 ),
	(object) array( 'name' => 'site_wc_orders', 'size_bytes' => 500 ),
);
$checks = $db->run_checks();
check(
	'db size excludes sibling installs, includes WooCommerce',
	1500 === $checks['db_size']['count']
);
$wpdb->info_schema_rows = null;

// --- Batch C: stronger checks (prefix is site_ here) ------------------------
// Duplicate emails (case-insensitive), administrators, serialized objects.
$wpdb->tables['site_users'][] = (object) array( 'ID' => 2, 'user_login' => 'boss', 'user_email' => 'dup@example.com' );
$wpdb->tables['site_users'][] = (object) array( 'ID' => 3, 'user_login' => 'second', 'user_email' => 'DUP@example.com' );
$wpdb->tables['site_users'][] = (object) array( 'ID' => 4, 'user_login' => 'helper', 'user_email' => 'helper@example.com' );
$wpdb->tables['site_usermeta'][] = (object) array( 'umeta_id' => 10, 'user_id' => 2, 'meta_key' => 'site_capabilities', 'meta_value' => 'a:1:{s:13:"administrator";b:1;}' );
$wpdb->tables['site_usermeta'][] = (object) array( 'umeta_id' => 11, 'user_id' => 4, 'meta_key' => 'site_capabilities', 'meta_value' => 'a:1:{s:6:"editor";b:1;}' );
$wpdb->tables['site_options'][] = (object) array( 'option_name' => 'mystery_object_option', 'option_value' => 'O:8:"stdClass":1:{s:3:"foo";s:6:"SECRET";}', 'autoload' => 'no' );
$wpdb->tables['site_options'][] = (object) array( 'option_name' => '_transient_cached_object', 'option_value' => 'O:8:"stdClass":0:{}', 'autoload' => 'no' );
$wpdb->tables['site_options'][] = (object) array( 'option_name' => 'plain_text_option', 'option_value' => 'Ratio O: not an object', 'autoload' => 'no' );

update_option(
	'cron',
	array(
		$now + 3600 => array(
			'wp_update_plugins'  => array( 'k1' => array( 'schedule' => 'twicedaily', 'args' => array() ) ),
			'abss_malware_scan'  => array( 'k2' => array( 'schedule' => 'weekly', 'args' => array() ) ),
			'mystery_hook_xyz'   => array( 'k3' => array( 'schedule' => 'daily', 'args' => array() ) ),
		),
		'version'   => 2,
	)
);
add_action( 'registered_plugin_hook', static function () {} );
$cron_option = get_option( 'cron' );
$cron_option[ $now + 7200 ] = array( 'registered_plugin_hook' => array( 'k4' => array( 'schedule' => 'daily', 'args' => array() ) ) );
update_option( 'cron', $cron_option );

$wpdb->info_schema_pk_rows = array(
	(object) array( 'name' => 'site_posts', 'pk' => 'PRIMARY' ),
	(object) array( 'name' => 'site_options', 'pk' => null ),
	(object) array( 'name' => 'site_2_posts', 'pk' => null ),
	(object) array( 'name' => 'site_wc_orders', 'pk' => 'PRIMARY' ),
);

$checks = $db->run_checks();
check( 'duplicate user emails counted case-insensitively', 1 === $checks['duplicate_user_emails']['count'] && 'warning' === $checks['duplicate_user_emails']['status'] );
check( 'duplicate emails never listed', false === strpos( $checks['duplicate_user_emails']['explanation'], 'dup@example.com' ) );
check( 'administrators counted with usernames', 1 === $checks['administrators']['count'] && false !== strpos( $checks['administrators']['explanation'], 'boss' ) );
check( 'non-admin not listed as administrator', false === strpos( $checks['administrators']['explanation'], 'helper' ) );
check( 'serialized object options counted, transients excluded', 1 === $checks['serialized_objects']['count'] );
check( 'serialized option named, value never shown', false !== strpos( $checks['serialized_objects']['explanation'], 'mystery_object_option' ) && false === strpos( $checks['serialized_objects']['explanation'], 'SECRET' ) );
check( 'unknown cron hooks counted', 1 === $checks['unknown_cron_hooks']['count'] && false !== strpos( $checks['unknown_cron_hooks']['explanation'], 'mystery_hook_xyz' ) );
check( 'known/registered cron hooks not flagged', false === strpos( $checks['unknown_cron_hooks']['explanation'], 'wp_update_plugins' ) && false === strpos( $checks['unknown_cron_hooks']['explanation'], 'registered_plugin_hook' ) );
check( 'tables without PK counted, siblings excluded', 1 === $checks['tables_without_pk']['count'] && false !== strpos( $checks['tables_without_pk']['explanation'], 'site_options' ) && false === strpos( $checks['tables_without_pk']['explanation'], 'site_2_posts' ) );

$wpdb->info_schema_pk_rows = null;
$checks = $db->run_checks();
check( 'tables without PK honest when undetermined', null === $checks['tables_without_pk']['count'] && 'Could not determine' === $checks['tables_without_pk']['display'] );

check( 'serialized object detector hit', DatabaseCheck::contains_serialized_object( 'a:1:{s:1:"x";O:8:"stdClass":0:{}}' ) );
check( 'serialized object detector miss on plain text', ! DatabaseCheck::contains_serialized_object( 'Ratio O: not an object' ) );
check( 'unknown cron helper dedupes and sorts', array( 'a_hook', 'z_hook' ) === DatabaseCheck::unknown_cron_hooks( array( 'z_hook', 'known', 'a_hook', 'z_hook' ), array( 'known' ) ) );

// --- Batch C: settings export/import ----------------------------------------
Settings::update(
	array(
		'login_max_attempts'    => 9,
		'vulnerability_api_key' => 'EXPORT-MUST-NOT-CONTAIN-THIS',
	)
);
$transfer = new SettingsTransfer(
	static function () use ( $now ) {
		return $now;
	}
);
$export_json = $transfer->export_json();
$export      = json_decode( $export_json, true );
check( 'export format identified', SettingsTransfer::FORMAT === $export['format'] );
check( 'export contains settings', 9 === $export['settings']['login_max_attempts'] );
check( 'export never contains api key value', false === strpos( $export_json, 'EXPORT-MUST-NOT-CONTAIN-THIS' ) );
check( 'export omits api key setting entirely', ! array_key_exists( 'vulnerability_api_key', $export['settings'] ) );
check( 'export includes scan state summary', isset( $export['scan_state']['file_integrity'], $export['scan_state']['malware_scan'] ) && array_key_exists( 'baseline', $export['scan_state'] ) );

// Round-trip: change a setting, import restores it, API key preserved.
Settings::update( array( 'login_max_attempts' => 5 ) );
$validated = $transfer->validate_import( $export_json );
check( 'import validates', $validated['ok'] );
check( 'import preview lists the change', isset( $validated['changes']['login_max_attempts'] ) && 9 === $validated['changes']['login_max_attempts']['to'] );
$applied = $transfer->apply_import( $export_json );
check( 'import applies', $applied['ok'] && 9 === Settings::get( 'login_max_attempts' ) );
check( 'import preserves current api key', 'EXPORT-MUST-NOT-CONTAIN-THIS' === Settings::get( 'vulnerability_api_key' ) );
$log_rows      = isset( $wpdb->tables['site_abss_activity_log'] ) ? $wpdb->tables['site_abss_activity_log'] : array();
$import_events = array_filter(
	$log_rows,
	static function ( $row ) {
		return 'settings_imported' === $row->event_type;
	}
);
check( 'import logged to activity log', count( $import_events ) >= 1 );

// Strict rejection cases: nothing applied.
$bad = $export;
$bad['settings']['evil_key'] = true;
check( 'import rejects unknown keys', ! $transfer->validate_import( json_encode( $bad ) )['ok'] );
$bad = $export;
$bad['settings']['vulnerability_api_key'] = 'smuggled';
check( 'import rejects api key', ! $transfer->validate_import( json_encode( $bad ) )['ok'] );
$bad = $export;
$bad['settings']['login_max_attempts'] = 'nine';
check( 'import rejects wrong type', ! $transfer->validate_import( json_encode( $bad ) )['ok'] );
$bad = $export;
$bad['settings']['hardening_csp_mode'] = 'enforce-everything';
check( 'import rejects invalid enum', ! $transfer->validate_import( json_encode( $bad ) )['ok'] );
check( 'import rejects non-JSON', ! $transfer->validate_import( 'not json' )['ok'] );
check( 'import rejects wrong format', ! $transfer->validate_import( '{"format":"other","format_version":1,"settings":{}}' )['ok'] );
check( 'import rejects oversized payload', ! $transfer->validate_import( str_repeat( 'x', SettingsTransfer::MAX_IMPORT_BYTES + 1 ) )['ok'] );
check( 'rejected imports changed nothing', 9 === Settings::get( 'login_max_attempts' ) );

// Import preview screen + handler guardrails.
Settings::update( array( 'login_max_attempts' => 6 ) );
ob_start();
$page->render_import_preview( $export_json, $transfer->validate_import( $export_json ) );
$preview_html = ob_get_clean();
check( 'import preview shows change and confirm', false !== strpos( $preview_html, 'login_max_attempts' ) && false !== strpos( $preview_html, 'Confirm import' ) );
check( 'import preview never shows api key', false === strpos( $preview_html, 'EXPORT-MUST-NOT-CONTAIN-THIS' ) );

$_POST = array(
	'abss_import_json' => $export_json,
	'abss_import_step' => 'preview',
);
ob_start();
$page->handle_import();
$handler_html = ob_get_clean();
check( 'import handler preview step renders, applies nothing', false !== strpos( $handler_html, 'Confirm import' ) && 6 === Settings::get( 'login_max_attempts' ) );
check( 'import nonce verified in handler', 'abss_import_settings' === $GLOBALS['abss_test_nonce_verified'] );
$_POST = array();

$GLOBALS['abss_test_can'] = false;
$threw = false;
try {
	$page->handle_export();
} catch ( ABSS_Test_WP_Die $e ) {
	$threw = true;
}
check( 'export handler requires capability', $threw );
$threw = false;
try {
	$page->handle_import();
} catch ( ABSS_Test_WP_Die $e ) {
	$threw = true;
}
check( 'import handler requires capability', $threw );
$GLOBALS['abss_test_can'] = true;
Settings::update( array( 'vulnerability_api_key' => '' ) );

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll database check tests passed.\n";
exit( $failures ? 1 : 0 );
