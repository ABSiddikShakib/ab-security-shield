<?php
/**
 * Standalone test: Phase 13 weekly email security report.
 * Run: php tests/unit/weekly-report-test.php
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
use ABSecurityShield\ActivityLog;
use ABSecurityShield\WeeklyReport;

Settings::ensure_defaults();
update_option( 'admin_email', 'owner@example.com' );

// Monday 2026-12-14 12:00 UTC.
$now   = strtotime( '2026-12-14 12:00:00 UTC' );
$clock = static function () use ( &$now ) {
	return $now;
};
$report = new WeeklyReport( $clock );

// Settings defaults and sanitisation.
check( 'weekly report on by default', true === Settings::get( 'weekly_report_enabled' ) );
check( 'default day is Monday', 'mon' === Settings::get( 'weekly_report_day' ) );
$clean = Settings::sanitize( array( 'weekly_report_day' => 'funday', 'weekly_report_enabled' => 0 ) );
check( 'invalid day falls back to Monday', 'mon' === $clean['weekly_report_day'] );
check( 'enabled flag sanitised to bool', false === $clean['weekly_report_enabled'] );
$clean = Settings::sanitize( array( 'weekly_report_day' => 'WED' ) );
check( 'day enum normalised', 'wed' === $clean['weekly_report_day'] );

// Schedule sync: enable anchors next Monday 09:00 UTC.
unset( $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ] );
Settings::update( array( 'weekly_report_enabled' => true, 'weekly_report_day' => 'mon' ) );
$report->sync_schedule();
check( 'weekly cron scheduled', isset( $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ] ) );
check( 'core weekly recurrence used', 'weekly' === $GLOBALS['abss_test_schedules'][ WeeklyReport::CRON_HOOK ] );
check(
	'next run is Monday 2026-12-21 09:00 UTC',
	strtotime( '2026-12-21 09:00:00 UTC' ) === $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ]
);

// Same settings: existing event kept.
$report->sync_schedule();
check(
	'matching schedule kept',
	strtotime( '2026-12-21 09:00:00 UTC' ) === $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ]
);

// Day change reschedules.
Settings::update( array( 'weekly_report_day' => 'wed' ) );
$report->sync_schedule();
check(
	'day change reschedules to Wednesday 09:00',
	strtotime( '2026-12-16 09:00:00 UTC' ) === $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ]
);

// Site timezone honoured: Monday 09:00 Asia/Dhaka = 03:00 UTC.
update_option( 'timezone_string', 'Asia/Dhaka' );
Settings::update( array( 'weekly_report_day' => 'mon' ) );
check(
	'next run uses site timezone',
	strtotime( '2026-12-21 03:00:00 UTC' ) === $report->next_run_timestamp()
);
update_option( 'timezone_string', '' );

// Disable clears the schedule; scheduled wrapper stays silent.
Settings::update( array( 'weekly_report_enabled' => false ) );
$report->sync_schedule();
check( 'disable clears cron', ! isset( $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ] ) );
$GLOBALS['abss_test_mail'] = array();
check( 'scheduled run silent when disabled', ! $report->run_scheduled_report() && 0 === count( $GLOBALS['abss_test_mail'] ) );
Settings::update( array( 'weekly_report_enabled' => true ) );

// 2.3.7 regression: a due/overdue matching event must be
// kept for WP-Cron, not cleared and pushed a week out by
// sync_schedule() running on an ordinary request.
Settings::update( array( 'weekly_report_enabled' => true, 'weekly_report_day' => 'mon' ) );
$due = strtotime( '2026-12-14 09:00:00 UTC' ); // Today 09:00, now is 12:00.
$GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ]      = $due;
$GLOBALS['abss_test_schedules'][ WeeklyReport::CRON_HOOK ] = 'weekly';
$report->sync_schedule();
check( 'overdue matching weekly event kept', $due === $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ] );

// The due event fires: mail sent, next run a week out.
$GLOBALS['abss_test_mail'] = array();
check( 'due weekly report sends', $report->run_scheduled_report() && 1 === count( $GLOBALS['abss_test_mail'] ) );
check(
	'next weekly run scheduled after send',
	strtotime( '2026-12-21 09:00:00 UTC' ) === $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ]
);

// Not-due matching event untouched by sync.
$report->sync_schedule();
check(
	'future matching weekly event untouched',
	strtotime( '2026-12-21 09:00:00 UTC' ) === $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ]
);

// Settings change still reschedules (even from overdue).
$GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ] = $due;
Settings::update( array( 'weekly_report_day' => 'wed' ) );
$report->sync_schedule();
check(
	'day change from overdue reschedules to Wednesday',
	strtotime( '2026-12-16 09:00:00 UTC' ) === $GLOBALS['abss_test_cron'][ WeeklyReport::CRON_HOOK ]
);
Settings::update( array( 'weekly_report_day' => 'mon' ) );
$report->sync_schedule();

// Seed activity: recent rows count, old rows do not.
function seed_event( $type, $created_at ) {
	$GLOBALS['wpdb']->insert(
		'wp_abss_activity_log',
		array(
			'event_type'  => $type,
			'user_id'     => 0,
			'user_login'  => '',
			'ip_address'  => '198.51.100.9',
			'description' => 'seeded',
			'created_at'  => $created_at,
		)
	);
}
seed_event( 'failed_login', '2026-12-13 10:00:00' );
seed_event( 'failed_login', '2026-12-14 10:00:00' );
seed_event( 'failed_login', '2026-12-01 10:00:00' ); // Older than 7 days.
seed_event( 'lockout_created', '2026-12-13 10:05:00' );
seed_event( 'ip_blocked', '2026-12-13 11:00:00' );
seed_event( 'plugin_updated', '2026-12-12 09:00:00' );
seed_event( 'user_created', '2026-12-12 09:30:00' );
seed_event( 'settings_changed', '2026-12-12 10:00:00' );

$counts = ( new ActivityLog( $clock ) )->count_by_type_since(
	array( 'failed_login', 'lockout_created', 'not_a_real_type' ),
	$now - ( 7 * DAY_IN_SECONDS )
);
check( 'counts only last 7 days', 2 === $counts['failed_login'] && 1 === $counts['lockout_created'] );
check( 'unknown types ignored', ! isset( $counts['not_a_real_type'] ) );

// One currently locked pair, one expired.
$GLOBALS['wpdb']->insert(
	'wp_abss_login_attempts',
	array(
		'ip_address'      => '198.51.100.9',
		'username'        => 'victim',
		'attempts'        => 5,
		'locked_until'    => '2026-12-14 12:10:00',
		'last_attempt_at' => '2026-12-14 11:55:00',
	)
);
$GLOBALS['wpdb']->insert(
	'wp_abss_login_attempts',
	array(
		'ip_address'      => '198.51.100.10',
		'username'        => 'victim',
		'attempts'        => 5,
		'locked_until'    => '2026-12-14 11:00:00',
		'last_attempt_at' => '2026-12-14 10:45:00',
	)
);

// Two administrators, both enrolled; one subscriber ignored.
$GLOBALS['abss_test_users'] = array(
	(object) array( 'ID' => 1, 'user_login' => 'admin-one', 'user_email' => 'one@example.com', 'roles' => array( 'administrator' ) ),
	(object) array( 'ID' => 2, 'user_login' => 'admin-two', 'user_email' => 'two@example.com', 'roles' => array( 'administrator' ) ),
	(object) array( 'ID' => 3, 'user_login' => 'reader', 'user_email' => 'reader@example.com', 'roles' => array( 'subscriber' ) ),
);
foreach ( array( 1, 2 ) as $admin_id ) {
	update_user_meta( $admin_id, 'abss_2fa_enabled', 1 );
	update_user_meta( $admin_id, 'abss_2fa_secret', 'encrypted-blob' );
}
Settings::update( array( 'two_factor_enabled' => true ) );

// All-clear stored state.
update_option(
	'abss_file_integrity_state',
	array(
		'status'      => 'complete',
		'finished_at' => $now - 3600,
		'checked'     => 3538,
		'counts'      => array( 'modified' => 0, 'missing' => 0, 'unexpected' => 0, 'unverifiable' => 0 ),
	)
);
update_option( 'abss_database_check', array( 'checked_at' => $now - 7200, 'warnings' => 0 ) );
Settings::update( array( 'vulnerability_check_enabled' => false ) );

$body = $report->build_body();
check( 'report names site and period', false !== strpos( $body, 'Test Site' ) && false !== strpos( $body, 'Period covered:' ) );
check( 'failed login count in report', false !== strpos( $body, 'Failed logins: 2 (sampled:' ) );
check( 'lockout and blocked counts in report', false !== strpos( $body, 'Lockouts created: 1.' ) && false !== strpos( $body, 'blocked by IP/country rules: 1.' ) );
check( 'current lockouts in report', false !== strpos( $body, 'Currently locked out: 1' ) );
check( 'integrity clean wording', false !== strpos( $body, 'no issues in 3538 core files' ) );
check( 'vulnerability off stated plainly', false !== strpos( $body, 'Switched off, so plugins and themes are not being checked' ) );
check( 'database no warnings wording', false !== strpos( $body, 'found no warnings' ) );
check( '2FA count only, no usernames', false !== strpos( $body, '2 of 2 administrator(s)' ) && false === strpos( $body, 'admin-one' ) );
check( 'highlights counted', false !== strpos( $body, 'installs and updates: 1.' ) && false !== strpos( $body, 'Users created: 1.' ) );
check( 'all-clear action section', false !== strpos( $body, 'No action needed this week.' ) );
check( 'no invented score', false === stripos( $body, 'score' ) && false === stripos( $body, 'grade' ) );

// Issues stored state.
update_option(
	'abss_file_integrity_state',
	array(
		'status'      => 'complete',
		'finished_at' => $now - 3600,
		'checked'     => 3538,
		'counts'      => array( 'modified' => 1, 'missing' => 0, 'unexpected' => 1, 'unverifiable' => 2 ),
	)
);
update_option( 'abss_database_check', array( 'checked_at' => $now - 7200, 'warnings' => 2 ) );
delete_user_meta( 2, 'abss_2fa_enabled' );
Settings::update(
	array(
		'vulnerability_check_enabled' => true,
		'vulnerability_api_key'       => 'test-token',
	)
);
update_option(
	'abss_vulnerability_state',
	array(
		'status'   => 'complete',
		'last_run' => $now - 3600,
		'counts'   => array( 'vulnerable' => 2, 'clean' => 3, 'unknown' => 0, 'deferred' => 1, 'total' => 6 ),
		'items'    => array(
			'plugin:bad'   => array(
				'result'       => 'vulnerable',
				'vulns'        => array( array( 'title' => 'Bad thing' ) ),
				'details_at'   => $now - 3600,
				'last_checked' => $now - 3600,
			),
			'plugin:stale' => array(
				'result'       => 'vulnerable',
				'vulns'        => array( array( 'title' => 'Old thing' ) ),
				'details_at'   => $now - 90000,
				'last_checked' => $now - 90000,
			),
			'plugin:later' => array(
				'result'       => 'deferred',
				'vulns'        => array(),
				'last_checked' => 0,
			),
		),
	)
);

$body = $report->build_body();
check( 'integrity issues reported', false !== strpos( $body, 'found 2 issue(s): 1 modified, 0 missing, 1 unexpected' ) );
check( 'unverifiable reported separately', false !== strpos( $body, '2 file(s) could not be verified' ) );
check( 'expired vuln details become unknown', false !== strpos( $body, '1 vulnerable, 1 unknown, 1 deferred' ) );
check( 'expiry re-check wording', false !== strpos( $body, 'expired after 24 hours' ) && false !== strpos( $body, 'need a re-check' ) );
check( 'unknown never called safe', false !== strpos( $body, 'not verified safe' ) );
check( 'database warnings reported', false !== strpos( $body, 'found 2 warning(s)' ) );
check( '2FA partial enrolment reported', false !== strpos( $body, '1 of 2 administrator(s)' ) );
check( 'action items listed with links', false !== strpos( $body, 'Review the file integrity findings:' ) && false !== strpos( $body, 'ab-security-shield-vulnerabilities' ) && false !== strpos( $body, 'ab-security-shield-database' ) );
check( '2FA action item listed', false !== strpos( $body, 'enrol in two-factor' ) );
check( 'no all-clear when issues exist', false === strpos( $body, 'No action needed this week.' ) );

// Activity log off: counts unavailable, never zero.
Settings::update( array( 'activity_log_enabled' => false ) );
$body = $report->build_body();
check( 'log-off counts unavailable', false !== strpos( $body, 'Event counts unavailable' ) && false === strpos( $body, 'Failed logins: 0' ) );
check( 'log-off highlights unavailable', false !== strpos( $body, 'Unavailable: the activity log is switched off.' ) );
Settings::update( array( 'activity_log_enabled' => true ) );

// Send: recipient fallback, last-sent recorded, sent event logged.
$GLOBALS['abss_test_mail'] = array();
delete_option( WeeklyReport::LAST_SENT_OPTION );
check( 'report sends to admin email fallback', $report->send_report() );
list( $to, $subject ) = $GLOBALS['abss_test_mail'][0];
check( 'recipient and subject', 'owner@example.com' === $to && false !== strpos( $subject, '[Test Site] Weekly security report' ) );
check( 'last sent recorded', $now === $report->last_sent() );
$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'weekly_report_sent'" );
check( 'sent event logged', 2 === count( $rows ) ); // Due-event send above + this one.

// Configured alerts recipient wins.
Settings::update( array( 'alerts_email' => 'security@example.com' ) );
$GLOBALS['abss_test_mail'] = array();
$report->send_report();
check( 'configured recipient used', 'security@example.com' === $GLOBALS['abss_test_mail'][0][0] );
Settings::update( array( 'alerts_email' => '' ) );

// Manual send works while schedule is off.
Settings::update( array( 'weekly_report_enabled' => false ) );
$GLOBALS['abss_test_mail'] = array();
check( 'manual send while disabled', $report->send_report( true ) && 1 === count( $GLOBALS['abss_test_mail'] ) );
check( 'non-manual send blocked while disabled', ! $report->send_report() );
Settings::update( array( 'weekly_report_enabled' => true ) );

// Mail failure: logged, last-sent untouched.
$GLOBALS['abss_test_mail_result'] = false;
$before = $report->last_sent();
$now   += 3600;
check( 'mail failure returns false', ! $report->send_report() );
check( 'last sent untouched on failure', $before === $report->last_sent() );
$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'weekly_report_failed'" );
check( 'failure logged', 1 === count( $rows ) );
$GLOBALS['abss_test_mail_result'] = true;

// Send-now handler: hook registered, capability enforced.
check(
	'send-now admin-post hook registered',
	isset( $GLOBALS['abss_test_hooks']['admin_post_abss_send_weekly_report'] )
);
$GLOBALS['abss_test_can'] = false;
$denied = false;
try {
	$report->handle_send_now();
} catch ( ABSS_Test_WP_Die $e ) {
	$denied = true;
}
check( 'send-now denies non-admins before nonce', $denied && 'abss_send_weekly_report' !== $GLOBALS['abss_test_nonce_verified'] );
$GLOBALS['abss_test_can'] = true;

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll weekly report tests passed.\n";
exit( $failures ? 1 : 0 );
