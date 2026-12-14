<?php
/**
 * Standalone test: Settings defaults and sanitisation.
 * Run: php tests/unit/settings-sanitize-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
define( 'ABSS_PLUGIN_DIR', dirname( __DIR__, 2 ) . '/' );

require __DIR__ . '/wp-stubs.php';
require ABSS_PLUGIN_DIR . 'includes/class-autoloader.php';

\ABSecurityShield\Autoloader::register();

use ABSecurityShield\Settings;

$failures = 0;

function check( $label, $actual, $expected ) {
	global $failures;
	if ( $actual === $expected ) {
		echo "PASS  {$label}\n";
	} else {
		$failures++;
		echo "FAIL  {$label}\n";
		echo '      expected: ' . var_export( $expected, true ) . "\n";
		echo '      actual:   ' . var_export( $actual, true ) . "\n";
	}
}

// Defaults: risky features off, safe features on.
$defaults = Settings::defaults();
check( 'login protection on by default', $defaults['login_protection_enabled'], true );
check( 'XML-RPC hardening off by default', $defaults['hardening_disable_xmlrpc'], false );
check( 'vulnerability check off by default', $defaults['vulnerability_check_enabled'], false );
check( 'default max attempts', $defaults['login_max_attempts'], 5 );

// Clamping.
$clean = Settings::sanitize(
	array(
		'login_max_attempts'          => 999,
		'login_lockout_minutes'       => 0,
		'activity_log_retention_days' => 'not-a-number',
		'alerts_throttle_minutes'     => 30,
	)
);
check( 'max attempts clamped to 20', $clean['login_max_attempts'], 20 );
check( 'lockout clamped to minimum 1', $clean['login_lockout_minutes'], 1 );
check( 'non-numeric retention falls back to default', $clean['activity_log_retention_days'], 30 );
check( 'valid throttle kept', $clean['alerts_throttle_minutes'], 30 );

// Enums.
$clean = Settings::sanitize(
	array(
		'hardening_frame_options' => 'DENY',
		'file_integrity_schedule' => 'every-minute',
	)
);
check( 'frame options enum normalised', $clean['hardening_frame_options'], 'deny' );
check( 'invalid schedule falls back to daily', $clean['file_integrity_schedule'], 'daily' );

// IP allowlist: valid v4/v6 kept, junk and duplicates removed.
$clean = Settings::sanitize(
	array(
		'login_allowlist' => array( '203.0.113.10', 'not-an-ip', '2001:db8::1', '203.0.113.10', '' ),
	)
);
check( 'allowlist keeps valid unique IPs', $clean['login_allowlist'], array( '203.0.113.10', '2001:db8::1' ) );

$clean = Settings::sanitize( array( 'login_allowlist' => "203.0.113.10\n198.51.100.5, junk" ) );
check( 'allowlist accepts string input', $clean['login_allowlist'], array( '203.0.113.10', '198.51.100.5' ) );

// Email and API key.
$clean = Settings::sanitize(
	array(
		'alerts_email'          => 'not an email',
		'vulnerability_api_key' => '  abc123  ',
	)
);
check( 'invalid alert email cleared', $clean['alerts_email'], '' );
check( 'api key trimmed', $clean['vulnerability_api_key'], 'abc123' );

$clean = Settings::sanitize( array( 'alerts_email' => 'admin@example.com' ) );
check( 'valid alert email kept', $clean['alerts_email'], 'admin@example.com' );

// Unknown keys never survive; every known key is present.
$clean = Settings::sanitize( array( 'evil_key' => 'x', 'login_max_attempts' => 7 ) );
check( 'unknown key removed', array_key_exists( 'evil_key', $clean ), false );
check( 'all default keys present', array_keys( $clean ), array_keys( $defaults ) );

// ensure_defaults + update + reset round-trip through stubbed options.
Settings::ensure_defaults();
check( 'ensure_defaults stores defaults', get_option( Settings::OPTION_NAME ), $defaults );

Settings::update( array( 'login_max_attempts' => 8, 'evil_key' => true ) );
check( 'update stores sanitised value', Settings::get( 'login_max_attempts' ), 8 );
check( 'update ignores unknown key', Settings::get( 'evil_key', 'missing' ), 'missing' );

// Existing user choice survives ensure_defaults (upgrade path).
Settings::ensure_defaults();
check( 'ensure_defaults preserves user choice', Settings::get( 'login_max_attempts' ), 8 );

Settings::reset_defaults();
check( 'reset restores defaults', Settings::all(), $defaults );

// Batch C defaults + enums.
check( 'PP conservative default', $defaults['hardening_permissions_policy'], 'conservative' );
check( 'COOP off default', $defaults['hardening_coop'], 'off' );
check( 'CSP mode off default', $defaults['hardening_csp_mode'], 'off' );
check( 'correlation on default', $defaults['activity_correlation_enabled'], true );
$clean = Settings::sanitize(
	array(
		'hardening_coop'     => 'SAME-ORIGIN-ALLOW-POPUPS',
		'hardening_csp_mode' => 'enforce',
	)
);
check( 'COOP enum normalised', $clean['hardening_coop'], 'same-origin-allow-popups' );
check( 'CSP enforce kept when explicit', $clean['hardening_csp_mode'], 'enforce' );
check( 'enum options exposed for import validation', isset( Settings::enum_options()['hardening_csp_mode'] ), true );

echo $failures ? "\n{$failures} failure(s)\n" : "\nAll settings tests passed.\n";
exit( $failures ? 1 : 0 );
