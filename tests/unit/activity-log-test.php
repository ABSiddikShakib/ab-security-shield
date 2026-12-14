<?php
/**
 * Standalone test: Phase 4 activity log.
 * Run: php tests/unit/activity-log-test.php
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
use ABSecurityShield\ActivityLog;
use ABSecurityShield\Admin\ActivityLogPage;

Settings::ensure_defaults();
Settings::update( array( 'vulnerability_api_key' => 'SECRET-KEY-12345' ) );

check( 'activity table created', false !== strpos( implode( ' ', $GLOBALS['abss_test_dbdelta'] ), 'wp_abss_activity_log' ) );
check( 'db version upgraded to 3 (hash chain)', 3 === (int) get_option( 'abss_db_version' ) );
check( 'daily prune cron scheduled', false !== wp_next_scheduled( ActivityLog::CRON_HOOK ) );
check( 'event hooks registered', isset( $GLOBALS['abss_test_hooks']['user_register'] ) && isset( $GLOBALS['abss_test_hooks']['upgrader_process_complete'] ) );

$now = strtotime( '2026-12-12 12:00:00 UTC' );
$log = new ActivityLog(
	static function () use ( &$now ) {
		return $now;
	}
);

// Basic recording + context.
check( 'event recorded', $log->log( 'admin_login', 'Administrator admin logged in.' ) );
check( 'unknown event type rejected', ! $log->log( 'made_up_event', 'nope' ) );
$events = $log->get_events( 1, 20 );
check( 'event readable back', 1 === count( $events ) && 'admin_login' === $events[0]->event_type );
check( 'IP recorded from REMOTE_ADDR', '203.0.113.10' === $events[0]->ip_address );
check( 'UTC time recorded', '2026-12-12 12:00:00' === $events[0]->created_at );

// Secret redaction safety net.
check(
	'api key value redacted',
	false === strpos( ActivityLog::redact_secrets( 'key is SECRET-KEY-12345 ok' ), 'SECRET-KEY-12345' )
);
check(
	'password pattern redacted',
	false === strpos( ActivityLog::redact_secrets( 'login password=hunter2 done' ), 'hunter2' )
);
$log->log( 'settings_changed', 'Changed with token=abc123secret inside' );
$events = $log->get_events( 1, 20, 'settings_changed' );
check( 'stored description has no secret', false === strpos( $events[0]->description, 'abc123secret' ) );

// Login events.
$admin = (object) array(
	'ID'         => 1,
	'user_login' => 'admin',
	'roles'      => array( 'administrator' ),
);
$subscriber = (object) array(
	'ID'         => 2,
	'user_login' => 'reader',
	'roles'      => array( 'subscriber' ),
);
$before = $log->count_events( 'admin_login' );
$log->log_admin_login( 'admin', $admin );
$log->log_admin_login( 'reader', $subscriber );
check( 'only admin logins logged', $before + 1 === $log->count_events( 'admin_login' ) );

$log->log_failed_login( 'Admin@Example.com', new WP_Error( 'incorrect_password', 'nope' ) );
$failed = $log->get_events( 1, 20, 'failed_login' );
check( 'failed login logged with attempted username', 1 === count( $failed ) );
$log->log_failed_login( 'admin', new WP_Error( 'abss_login_locked', 'locked' ) );
check( 'blocked attempts during lockout not logged', 1 === $log->count_events( 'failed_login' ) );

// Lockout events via actions.
do_action( 'abss_lockout_created', '198.51.100.9', 'victim', 5 );
check( 'lockout created logged via action', 1 === $log->count_events( 'lockout_created' ) );
do_action( 'abss_lockout_unlocked', '198.51.100.9', 'victim' );
check( 'lockout unlocked logged via action', 1 === $log->count_events( 'lockout_unlocked' ) );

// User events.
$GLOBALS['abss_test_users'][] = (object) array(
	'ID'         => 7,
	'user_login' => 'neweditor',
	'user_email' => 'ed@example.com',
	'roles'      => array( 'editor' ),
);
$log->log_user_created( 7 );
$created = $log->get_events( 1, 20, 'user_created' );
check( 'user creation logged with role', false !== strpos( $created[0]->description, 'editor' ) );

$log->log_role_changed( 7, 'administrator', array( 'editor' ) );
$role = $log->get_events( 1, 20, 'user_role_changed' );
check( 'role change logged old to new', false !== strpos( $role[0]->description, 'editor' ) && false !== strpos( $role[0]->description, 'administrator' ) );

$log->log_user_deleted( 7, 0, (object) array( 'user_login' => 'neweditor' ) );
check( 'user deletion logged', 1 === $log->count_events( 'user_deleted' ) );

// Plugin/theme/core events.
$log->log_plugin_activated( 'akismet/akismet.php' );
$log->log_plugin_deactivated( 'akismet/akismet.php' );
$log->log_plugin_deleted( 'hello.php', true );
$log->log_plugin_deleted( 'hello.php', false );
check( 'plugin lifecycle logged once each', 1 === $log->count_events( 'plugin_activated' ) && 1 === $log->count_events( 'plugin_deleted' ) );

$log->log_upgrader_complete( null, array( 'type' => 'plugin', 'action' => 'update', 'plugins' => array( 'a/a.php', 'b/b.php' ) ) );
check( 'bulk plugin updates logged per plugin', 2 === $log->count_events( 'plugin_updated' ) );
$log->log_upgrader_complete( null, array( 'type' => 'theme', 'action' => 'install', 'theme' => 'twentytwentyfive' ) );
check( 'theme install logged', 1 === $log->count_events( 'theme_installed' ) );
$log->log_upgrader_complete( null, array( 'type' => 'core', 'action' => 'update', 'version' => '6.9' ) );
$core = $log->get_events( 1, 20, 'core_updated' );
check( 'core update logged with version', false !== strpos( $core[0]->description, '6.9' ) );

// Settings changes logged by key name only, never values.
$old = Settings::all();
$new = $old;
$new['login_max_attempts']      = 8;
$new['vulnerability_api_key']   = 'BRAND-NEW-SECRET';
$log->log_settings_changed( $old, $new );
$changed = $log->get_events( 1, 20, 'settings_changed' );
$latest  = $changed[0]->description;
check( 'changed keys named', false !== strpos( $latest, 'login_max_attempts' ) && false !== strpos( $latest, 'vulnerability_api_key' ) );
check( 'new api key value never logged', false === strpos( $latest, 'BRAND-NEW-SECRET' ) );

$log->log_settings_changed( $new, Settings::defaults() );
check( 'reset detected and logged as reset', 1 === $log->count_events( 'settings_reset' ) );

$before = $log->count_events( 'settings_changed' );
$log->log_settings_changed( $old, $old );
check( 'no-change save not logged', $before === $log->count_events( 'settings_changed' ) );

// Filtering + pagination.
for ( $i = 0; $i < 25; $i++ ) {
	$now += 60;
	$log->log( 'failed_login', 'Failed login attempt number ' . $i . '.' );
}
$page1 = $log->get_events( 1, 20, 'failed_login' );
$page2 = $log->get_events( 2, 20, 'failed_login' );
check( 'pagination page sizes', 20 === count( $page1 ) && 6 === count( $page2 ) );
check( 'newest first ordering', false !== strpos( $page1[0]->description, 'number 24' ) );
check( 'filtered count correct', 26 === $log->count_events( 'failed_login' ) );
check( 'invalid filter falls back to all', $log->count_events( 'bogus' ) === $log->count_events() );

// Admin page rendering.
$_GET = array( 'abss_event' => 'failed_login', 'paged' => '2' );
$html = capture( array( new ActivityLogPage(), 'render' ) );
check( 'log page shows filter and rows', false !== strpos( $html, 'Failed login' ) && false !== strpos( $html, 'number 0' ) );
check( 'log page pagination text', false !== strpos( $html, 'Page 2 of 2' ) );
check( 'log page never prints api key', false === strpos( $html, 'SECRET-KEY-12345' ) );
$_GET = array();

// Retention pruning.
$GLOBALS['wpdb']->insert(
	'wp_abss_activity_log',
	array(
		'event_type'  => 'admin_login',
		'user_id'     => 1,
		'user_login'  => 'oldadmin',
		'ip_address'  => '192.0.2.5',
		'description' => 'Ancient event.',
		'created_at'  => gmdate( 'Y-m-d H:i:s', $now - ( 90 * DAY_IN_SECONDS ) ),
	)
);
$before = $log->count_events();
$log->prune_expired();
check( 'expired entries pruned', $before - 1 === $log->count_events() );

// Disabled logging records nothing and unschedules cron on register.
Settings::update( array( 'activity_log_enabled' => false ) );
$before = $log->count_events();
check( 'disabled log records nothing', ! $log->log( 'admin_login', 'should not store' ) && $before === $log->count_events() );
( new ActivityLog() )->register();
check( 'prune cron unscheduled when disabled', false === wp_next_scheduled( ActivityLog::CRON_HOOK ) );
Settings::update( array( 'activity_log_enabled' => true ) );
( new ActivityLog() )->register();
check( 'prune cron rescheduled when enabled', false !== wp_next_scheduled( ActivityLog::CRON_HOOK ) );

// Logging failure cannot throw: break wpdb insert via a throwing fake.
$real_wpdb = $GLOBALS['wpdb'];
$GLOBALS['wpdb'] = new class extends ABSS_Fake_WPDB {
	public function insert( $table, $data, $formats = null ) {
		throw new RuntimeException( 'database gone' );
	}
};
check( 'log write failure swallowed', false === $log->log( 'admin_login', 'boom' ) );
$GLOBALS['wpdb'] = $real_wpdb;

// Non-admin denial.
$GLOBALS['abss_test_can'] = false;
$denied = false;
try {
	capture( array( new ActivityLogPage(), 'render' ) );
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'log page denies non-admins', $denied );
$GLOBALS['abss_test_can'] = true;


// --- M2 regressions (2.0.1): failed-login sampling + prune gate -----------
$_SERVER['REMOTE_ADDR'] = '203.0.113.55';
$before_failed          = $log->count_events( 'failed_login' );
$log->log_failed_login( 'admin', new WP_Error( 'incorrect_password', 'nope' ) );
$log->log_failed_login( 'admin', new WP_Error( 'incorrect_password', 'nope' ) );
$log->log_failed_login( 'other', new WP_Error( 'incorrect_password', 'nope' ) );
check(
	'failed logins sampled per IP (flood cannot fill log)',
	$before_failed + 1 === $log->count_events( 'failed_login' )
);
$_SERVER['REMOTE_ADDR'] = '203.0.113.56';
$log->log_failed_login( 'admin', new WP_Error( 'incorrect_password', 'nope' ) );
check(
	'different IP failed login still logged',
	$before_failed + 2 === $log->count_events( 'failed_login' )
);

// --- Batch C: suspicious-activity correlation -------------------------------
$now += 2 * DAY_IN_SECONDS;
$GLOBALS['abss_test_transient_store'] = array();
$suspicious = static function () use ( $log ) {
	return $log->count_events( 'suspicious_activity' );
};
$seed = static function ( $type, $description, $ip, $user = '' ) use ( $log ) {
	return $log->log(
		$type,
		$description,
		array(
			'user_id'    => 0,
			'user_login' => $user,
			'ip_address' => $ip,
		)
	);
};

// (a) Hit: 3 failed + WAF + lockout, same IP, within 1h.
$before = $suspicious();
for ( $i = 0; $i < 3; $i++ ) {
	$seed( 'failed_login', 'Failed login attempt for username admin.', '198.51.100.77', 'admin' );
}
$seed( 'waf_blocked', 'WAF blocked request (sqli).', '198.51.100.77' );
check( 'correlation (a) no hit before lockout completes pattern', $before === $suspicious() );
$seed( 'lockout_created', 'Login locked for username admin from IP 198.51.100.77 after 5 failed attempts.', '198.51.100.77', 'admin' );
check( 'correlation (a) ip attack burst fires', $before + 1 === $suspicious() );
$seed( 'failed_login', 'Failed login attempt for username admin.', '198.51.100.77', 'admin' );
$seed( 'lockout_created', 'Login locked again.', '198.51.100.77', 'admin' );
check( 'correlation (a) deduped per rule+IP in window', $before + 1 === $suspicious() );

// (a) Miss: no WAF hit.
$before = $suspicious();
for ( $i = 0; $i < 3; $i++ ) {
	$seed( 'failed_login', 'Failed login attempt for username admin78.', '198.51.100.78', 'admin78' );
}
$seed( 'lockout_created', 'Login locked.', '198.51.100.78', 'admin78' );
check( 'correlation (a) miss without WAF hit', $before === $suspicious() );

// (b) Hit: admin login after 2 lockouts, different IP.
$now   += 2 * HOUR_IN_SECONDS;
$before = $suspicious();
$seed( 'lockout_created', 'Login locked for username boss.', '198.51.100.79', 'boss' );
$seed( 'lockout_created', 'Login locked for username boss again.', '198.51.100.79', 'boss' );
$seed( 'admin_login', 'Administrator boss logged in.', '198.51.100.80', 'boss' );
check( 'correlation (b) admin login after lockouts fires', $before + 1 === $suspicious() );

// (b) Miss: admin login with no recent lockouts.
$now   += 2 * HOUR_IN_SECONDS;
$before = $suspicious();
$seed( 'admin_login', 'Administrator boss logged in.', '198.51.100.80', 'boss' );
check( 'correlation (b) miss without recent lockouts', $before === $suspicious() );

// (c) Hit: plugin activation + new administrator, same IP, 10 minutes.
$before = $suspicious();
$seed( 'plugin_activated', 'Plugin evil/evil.php activated.', '198.51.100.81', 'boss' );
$now += 300;
$seed( 'user_created', 'User newadmin2 created with role administrator.', '198.51.100.81', 'newadmin2' );
check( 'correlation (c) plugin + new admin fires', $before + 1 === $suspicious() );

// (c) Miss: plugin activation + editor creation.
$now   += HOUR_IN_SECONDS;
$before = $suspicious();
$seed( 'plugin_activated', 'Plugin akismet/akismet.php activated.', '198.51.100.82', 'boss' );
$seed( 'user_created', 'User neweditor2 created with role editor.', '198.51.100.82', 'neweditor2' );
check( 'correlation (c) miss for non-admin user', $before === $suspicious() );

// (c) Role elevation variant.
$now   += HOUR_IN_SECONDS;
$before = $suspicious();
$seed( 'plugin_installed', 'Plugin x/x.php installed.', '198.51.100.83', 'boss' );
$seed( 'user_role_changed', 'Role for user promoted1 changed from editor to administrator.', '198.51.100.83', 'promoted1' );
check( 'correlation (c) plugin + role elevation fires', $before + 1 === $suspicious() );

// (d) Hit: settings change + new administrator within 30 minutes.
$now   += HOUR_IN_SECONDS;
$before = $suspicious();
$seed( 'settings_changed', 'Security Shield settings changed: waf_mode.', '198.51.100.84', 'boss' );
$now += 600;
$seed( 'user_created', 'User newadmin3 created with role administrator.', '198.51.100.84', 'newadmin3' );
check( 'correlation (d) settings + new admin fires', $before + 1 === $suspicious() );

// (d) Miss: new administrator alone, no settings change nearby.
$now   += 2 * HOUR_IN_SECONDS;
$before = $suspicious();
$seed( 'user_created', 'User newadmin4 created with role administrator.', '198.51.100.85', 'newadmin4' );
check( 'correlation (d) miss without settings change', $before === $suspicious() );

// Toggle off: pattern completes but nothing fires.
Settings::update( array( 'activity_correlation_enabled' => false ) );
$before = $suspicious();
for ( $i = 0; $i < 3; $i++ ) {
	$seed( 'failed_login', 'Failed login attempt for username admin.', '198.51.100.86', 'admin' );
}
$seed( 'waf_blocked', 'WAF blocked request (xss).', '198.51.100.86' );
$seed( 'lockout_created', 'Login locked.', '198.51.100.86', 'admin' );
check( 'correlation toggle off silences rules', $before === $suspicious() );
Settings::update( array( 'activity_correlation_enabled' => true ) );
check( 'correlation on by default in defaults', true === Settings::defaults()['activity_correlation_enabled'] );
check( 'suspicious_activity is a known event type', ActivityLog::is_known_event_type( 'suspicious_activity' ) );

// --- Batch C: correlation rules (e) and (f) --------------------------------
$GLOBALS['abss_test_transient_store'] = array();
$now += 2 * DAY_IN_SECONDS;
$before = $suspicious();
$seed( 'two_factor_disabled', 'Two-factor authentication changed for user boss2.', '198.51.100.87', 'boss2' );
$seed( 'admin_login', 'Administrator boss2 logged in.', '198.51.100.87', 'boss2' );
check( 'correlation (e) 2FA disabled + admin login fires', $before + 1 === $suspicious() );
$now += 2 * HOUR_IN_SECONDS;
$before = $suspicious();
$seed( 'two_factor_disabled', 'Two-factor authentication changed for user other2.', '198.51.100.88', 'other2' );
$seed( 'admin_login', 'Administrator boss2 logged in.', '198.51.100.88', 'boss2' );
check( 'correlation (e) miss for different user', $before === $suspicious() );
$now += 2 * HOUR_IN_SECONDS;
$before = $suspicious();
$seed( 'lockout_created', 'Login locked for username multi1.', '198.51.100.90', 'multi1' );
$seed( 'lockout_created', 'Login locked for username multi1.', '198.51.100.91', 'multi1' );
check( 'correlation (f) no hit at 2 lockouts', $before === $suspicious() );
$seed( 'lockout_created', 'Login locked for username multi1.', '198.51.100.90', 'multi1' );
check( 'correlation (f) multi-IP lockout burst fires', $before + 1 === $suspicious() );

// --- Batch C: hash chain + max rows -----------------------------------------
$chain = $log->verify_chain();
check( 'hash chain verifies over stored rows', $chain['ok'] && $chain['checked'] > 0 );
// Tamper: edit a chained row's description in place.
$tampered_id = 0;
foreach ( $GLOBALS['wpdb']->tables['wp_abss_activity_log'] as $row ) {
	if ( ! empty( $row->row_hash ) ) {
		$row->description = 'Edited after the fact.';
		$tampered_id      = (int) $row->id;
		break;
	}
}
$chain = $log->verify_chain();
check( 'hash chain detects edited row', ! $chain['ok'] && $tampered_id === $chain['broken_at_id'] );
// Legacy prefix: unhashed rows before the chain are unverifiable, not ok-washed.
$GLOBALS['wpdb']->tables['wp_abss_activity_log'] = array(
	(object) array(
		'id'          => 1,
		'event_type'  => 'admin_login',
		'user_id'     => 1,
		'user_login'  => 'legacyadmin',
		'ip_address'  => '192.0.2.9',
		'description' => 'Pre-chain event.',
		'created_at'  => gmdate( 'Y-m-d H:i:s', $now - DAY_IN_SECONDS ),
	),
);
$now += 60;
$log->log( 'admin_login', 'Administrator admin logged in.' );
$now += 60;
$log->log( 'settings_changed', 'Security Shield settings changed: waf_mode.' );
$chain = $log->verify_chain();
check( 'legacy rows reported as unverifiable prefix', $chain['ok'] && 1 === $chain['unverifiable_prefix'] && 2 === $chain['checked'] );
// Deleting a chained middle row breaks the next row's link.
// (Deleting the head is indistinguishable from pruning and
// is reported as unverifiable prefix, by design.)
$now += 60;
$log->log( 'plugin_activated', 'Plugin akismet/akismet.php activated.' );
$chain = $log->verify_chain();
check( 'chain still verifies with third chained row', $chain['ok'] && 3 === $chain['checked'] );
$GLOBALS['wpdb']->tables['wp_abss_activity_log'] = array_values( array_filter(
	$GLOBALS['wpdb']->tables['wp_abss_activity_log'],
	static function ( $row ) { return 'settings_changed' !== $row->event_type; }
) );
$chain = $log->verify_chain();
check( 'hash chain detects deleted middle row', ! $chain['ok'] );
// Concurrent-insert fork: a row linking to an earlier (not
// immediate) predecessor verifies, counted as a fork.
$GLOBALS['wpdb']->tables['wp_abss_activity_log'] = array(
	(object) array(
		'id' => 1, 'event_type' => 'admin_login', 'user_id' => 1, 'user_login' => 'admin',
		'ip_address' => '192.0.2.1', 'description' => 'First.', 'created_at' => '2026-12-12 12:00:00',
		'prev_hash' => '', 'row_hash' => '',
	),
);
$first = $GLOBALS['wpdb']->tables['wp_abss_activity_log'][0];
$first->row_hash = ActivityLog::row_hash( '', (array) $first );
$fork_fields = array(
	'event_type' => 'admin_login', 'user_id' => 1, 'user_login' => 'admin',
	'ip_address' => '192.0.2.1', 'description' => 'Forked concurrent insert.', 'created_at' => '2026-12-12 12:00:01',
);
$GLOBALS['wpdb']->insert( 'wp_abss_activity_log', array_merge( $fork_fields, array(
	'prev_hash' => $first->row_hash,
	'row_hash'  => ActivityLog::row_hash( $first->row_hash, $fork_fields ),
) ) );
$second_fields = array_merge( $fork_fields, array( 'description' => 'Normal successor.', 'created_at' => '2026-12-12 12:00:02' ) );
$GLOBALS['wpdb']->insert( 'wp_abss_activity_log', array_merge( $second_fields, array(
	'prev_hash' => $first->row_hash,
	'row_hash'  => ActivityLog::row_hash( $first->row_hash, $second_fields ),
) ) );
$chain = $log->verify_chain();
check( 'concurrent-insert fork tolerated and counted', $chain['ok'] && 1 === $chain['forks'] && 3 === $chain['checked'] );
// activity_log_max_rows setting is read with clamping.
$opts = get_option( Settings::OPTION_NAME );
$opts['activity_log_max_rows'] = 250;
update_option( Settings::OPTION_NAME, $opts );
check( 'activity_log_max_rows honoured', 250 === ActivityLog::max_rows() );
$opts['activity_log_max_rows'] = 5;
update_option( Settings::OPTION_NAME, $opts );
check( 'activity_log_max_rows clamped to minimum', 100 === ActivityLog::max_rows() );
unset( $opts['activity_log_max_rows'] );
update_option( Settings::OPTION_NAME, $opts );
check( 'activity_log_max_rows defaults to built-in cap', ActivityLog::MAX_ROWS === ActivityLog::max_rows() );


echo $failures ? "\n{$failures} failure(s)\n" : "\nAll activity log tests passed.\n";
exit( $failures ? 1 : 0 );
