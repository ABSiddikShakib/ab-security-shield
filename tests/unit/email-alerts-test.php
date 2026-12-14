<?php
/**
 * Standalone test: Phase 7 throttled email alerts.
 * Run: php tests/unit/email-alerts-test.php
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
use ABSecurityShield\EmailAlerts;

Settings::ensure_defaults();
update_option( 'admin_email', 'owner@example.com' );

$now = strtotime( '2026-12-12 12:00:00 UTC' );
$clock = static function () use ( &$now ) {
	return $now;
};
$alerts = new EmailAlerts( $clock );

$lockout = array(
	'user_login'  => 'victim',
	'ip_address'  => '198.51.100.9',
	'description' => 'Login lockout created for victim from 198.51.100.9 after 5 failed attempts.',
);

// Recipient fallback + first alert sends.
check( 'recipient falls back to admin email', 'owner@example.com' === $alerts->recipient() );
check( 'first lockout alert sends', $alerts->handle_event( 'lockout_created', $lockout ) );
check( 'one email captured', 1 === count( $GLOBALS['abss_test_mail'] ) );
list( $to, $subject, $body ) = $GLOBALS['abss_test_mail'][0];
check( 'email to recipient with site subject', 'owner@example.com' === $to && false !== strpos( $subject, '[Test Site] Security alert: Login lockout' ) );
check( 'body has description, IP and review link', false !== strpos( $body, '198.51.100.9' ) && false !== strpos( $body, 'ab-security-shield-lockouts' ) );

// Cooldown suppresses repeats and counts them.
check( 'repeat within cooldown suppressed', ! $alerts->handle_event( 'lockout_created', $lockout ) );
check( 'still one email', 1 === count( $GLOBALS['abss_test_mail'] ) );
$alerts->handle_event( 'lockout_created', $lockout );

// Different type is not blocked by another type's cooldown.
check( 'different type sends during cooldown', $alerts->handle_event( 'vulnerability_found', array( 'description' => 'Vulnerability check found known vulnerabilities in 1 of 5 components.' ) ) );
$last = $GLOBALS['abss_test_mail'][ count( $GLOBALS['abss_test_mail'] ) - 1 ];
check( 'suppressed summary included', false !== strpos( $last[2], 'lockout_created x2' ) );

// After cooldown, same type sends again; summary was cleared.
$now += 3601;
check( 'after cooldown sends again', $alerts->handle_event( 'lockout_created', $lockout ) );
$last = $GLOBALS['abss_test_mail'][ count( $GLOBALS['abss_test_mail'] ) - 1 ];
check( 'summary cleared after sending', false === strpos( $last[2], 'counted instead of emailed' ) );

// Non-alertable events never email.
$before = count( $GLOBALS['abss_test_mail'] );
check( 'failed login does not alert', ! $alerts->handle_event( 'failed_login', $lockout ) );
check( 'settings change does not alert', ! $alerts->handle_event( 'settings_changed', $lockout ) );
check( 'no extra emails', $before === count( $GLOBALS['abss_test_mail'] ) );

// Disabled alerts stay silent.
Settings::update( array( 'alerts_enabled' => false ) );
$now += 7200;
check( 'disabled alerts silent', ! $alerts->handle_event( 'lockout_created', $lockout ) );
Settings::update( array( 'alerts_enabled' => true ) );

// Configured recipient wins.
Settings::update( array( 'alerts_email' => 'security@example.com' ) );
check( 'configured recipient used', 'security@example.com' === $alerts->recipient() );
Settings::update( array( 'alerts_email' => '' ) );

// Admin login new-IP logic: baseline silent, new IP alerts, known IP silent.
delete_option( EmailAlerts::STATE_OPTION );
$GLOBALS['abss_test_mail'] = array();
$login = array( 'user_login' => 'admin', 'ip_address' => '192.0.2.1', 'description' => 'Administrator admin logged in.' );
check( 'first admin IP is silent baseline', ! $alerts->handle_event( 'admin_login', $login ) );
check( 'known IP silent', ! $alerts->handle_event( 'admin_login', $login ) );
$login['ip_address'] = '192.0.2.99';
check( 'new admin IP alerts', $alerts->handle_event( 'admin_login', $login ) );
check( 'new IP email mentions IP', false !== strpos( $GLOBALS['abss_test_mail'][0][2], '192.0.2.99' ) );

// Daily cap: exhaust it, further alerts suppressed.
delete_option( EmailAlerts::STATE_OPTION );
$GLOBALS['abss_test_mail'] = array();
Settings::update( array( 'alerts_throttle_minutes' => 5 ) );
$types = array( 'lockout_created', 'file_integrity_issues', 'vulnerability_found' );
$sent = 0;
for ( $i = 0; $i < 30; $i++ ) {
	$now += 301; // Step past the 5-minute cooldown, same day.
	if ( $alerts->handle_event( $types[ $i % 3 ], $lockout ) ) {
		++$sent;
	}
}
check( 'daily cap enforced', EmailAlerts::DAILY_CAP === $sent && EmailAlerts::DAILY_CAP === count( $GLOBALS['abss_test_mail'] ) );

// Next day resets the cap.
Settings::update( array( 'alerts_throttle_minutes' => 60 ) );
$now += DAY_IN_SECONDS;
check( 'next day sends again', $alerts->handle_event( 'lockout_created', $lockout ) );

// Mail failure: logged, counted against throttle, no retry loop.
delete_option( EmailAlerts::STATE_OPTION );
$GLOBALS['abss_test_mail'] = array();
$GLOBALS['abss_test_mail_result'] = false;
check( 'mail failure returns false', ! $alerts->handle_event( 'lockout_created', $lockout ) );
$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM `wp_abss_activity_log` WHERE event_type = 'alert_failed'" );
check( 'mail failure logged', 1 === count( $rows ) );
$attempts = count( $GLOBALS['abss_test_mail'] );
$alerts->handle_event( 'lockout_created', $lockout );
check( 'failed attempt still throttles retries', $attempts === count( $GLOBALS['abss_test_mail'] ) );
$GLOBALS['abss_test_mail_result'] = true;

// Integration: activity log event drives an alert, secrets redacted.
delete_option( EmailAlerts::STATE_OPTION );
$GLOBALS['abss_test_mail'] = array();
Settings::update( array( 'vulnerability_api_key' => 'TOP-SECRET-KEY' ) );
$log = new ActivityLog( $clock );
$log->log( 'lockout_created', 'Lockout with token=TOP-SECRET-KEY inside.' );
check( 'log event triggers alert email', 1 === count( $GLOBALS['abss_test_mail'] ) );
check( 'secret never emailed', false === strpos( $GLOBALS['abss_test_mail'][0][2], 'TOP-SECRET-KEY' ) );

// Alerts work when log storage is off.
delete_option( EmailAlerts::STATE_OPTION );
$GLOBALS['abss_test_mail'] = array();
Settings::update( array( 'activity_log_enabled' => false ) );
$log->log( 'vulnerability_found', 'Vulnerability check found known vulnerabilities in 2 of 9 components.' );
check( 'alert sends with log storage off', 1 === count( $GLOBALS['abss_test_mail'] ) );
Settings::update( array( 'activity_log_enabled' => true ) );

// Test email bypasses throttle.
$GLOBALS['abss_test_mail'] = array();
check( 'test email sends', $alerts->send_test_email() );
check( 'test email subject clear', false !== strpos( $GLOBALS['abss_test_mail'][0][1], 'test alert' ) );

// Batch C: suspicious-activity correlation alerts through the same throttle.
delete_option( EmailAlerts::STATE_OPTION );
$GLOBALS['abss_test_mail'] = array();
check(
	'suspicious activity alerts',
	$alerts->handle_event(
		'suspicious_activity',
		array(
			'user_login'  => 'boss',
			'ip_address'  => '198.51.100.90',
			'description' => 'Suspicious activity: test correlation.',
		)
	)
);
check( 'suspicious alert subject clear', false !== strpos( $GLOBALS['abss_test_mail'][0][1], 'Suspicious activity' ) );
check(
	'suspicious repeat throttled',
	! $alerts->handle_event( 'suspicious_activity', array( 'description' => 'again' ) )
);

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll email alert tests passed.\n";
exit( $failures ? 1 : 0 );
