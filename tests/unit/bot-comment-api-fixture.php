<?php
/**
 * Subprocess fixture: bot check_comment() under a request
 * constant (REST_REQUEST or XMLRPC_REQUEST, argv[1]) that
 * cannot be undefined in the parent test process. Prints
 * the approval result: 1, 0, spam or WP_Error code.
 * Run by bot-protection-test.php; not a suite itself.
 */

error_reporting( E_ALL );

$constant = isset( $argv[1] ) ? (string) $argv[1] : '';
if ( in_array( $constant, array( 'REST_REQUEST', 'XMLRPC_REQUEST' ), true ) ) {
	define( $constant, true );
}

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR']     = '203.0.113.50';
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36';

require __DIR__ . '/wp-stubs.php';
require __DIR__ . '/wp-admin-stubs.php';
require __DIR__ . '/fake-wpdb.php';
$GLOBALS['wpdb'] = new ABSS_Fake_WPDB();

require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\BotProtection;

Settings::ensure_defaults();
// Block mode: fresh default is monitor (2.3.8), and this
// fixture proves form submissions are hard-blocked there.
Settings::update( array( 'bot_mode' => 'block' ) );
$GLOBALS['abss_test_can']       = false;
$GLOBALS['abss_test_logged_in'] = false;

// Honeypot filled and no timing/JS fields: a form submission
// like this is hard-blocked; an API submission must not be.
$_POST = array( BotProtection::honeypot_field_name() => 'http://spam.example' );

$bot    = new BotProtection();
$result = $bot->check_comment( 1, array( 'comment_content' => 'hello' ) );
echo is_wp_error( $result ) ? $result->get_error_code() : (string) $result;
echo "\n";
