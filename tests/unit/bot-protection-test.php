<?php
/**
 * Standalone test: bot protection / CAPTCHA (2.3.1).
 * Run: php tests/unit/bot-protection-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR']     = '203.0.113.50';
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36';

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
use ABSecurityShield\BotProtection;
use ABSecurityShield\SettingsTransfer;
use ABSecurityShield\Admin\SettingsPage;

Settings::ensure_defaults();

// Bot protection exempts administrators; run as a visitor.
$GLOBALS['abss_test_can']       = false;
$GLOBALS['abss_test_logged_in'] = false;

$now = time();
$bot = new BotProtection(
	static function () use ( &$now ) {
		return $now;
	}
);

// --- Defaults + registration -------------------------------------------------
$defaults = Settings::defaults();
check( 'bot protection on by default', true === $defaults['bot_protection_enabled'] );
check( 'monitor mode default (fresh installs)', 'monitor' === $defaults['bot_mode'] );
check( 'builtin provider default', 'builtin' === $defaults['bot_captcha_provider'] );
check( 'fail-open default', true === $defaults['bot_captcha_fail_open'] );
check( 'captcha not always-on default', false === $defaults['bot_captcha_always'] );
check( 'login render hook registered', isset( $GLOBALS['abss_test_hooks']['login_form'] ) );
check( 'register render hook registered', isset( $GLOBALS['abss_test_hooks']['register_form'] ) );
check( 'lostpassword render hook registered', isset( $GLOBALS['abss_test_hooks']['lostpassword_form'] ) );
check( 'comment render hook registered', isset( $GLOBALS['abss_test_hooks']['comment_form_after_fields'] ) );
check( 'checkout render hook registered', isset( $GLOBALS['abss_test_hooks']['woocommerce_review_order_before_submit'] ) );
check( 'checkout check hook registered', isset( $GLOBALS['abss_test_hooks']['woocommerce_checkout_process'] ) );
check( 'bot authenticate filter at 29', in_array( 29, array_column( $GLOBALS['abss_test_filters']['authenticate'], 'priority' ), true ) );
// Fresh default is monitor (2.3.8); blocking behaviour below
// is exercised in block mode, as an owner would enable it
// after reviewing monitor counters.
Settings::update( array( 'bot_mode' => 'block' ) );

// --- Honeypot / timing / JS / UA signals ------------------------------------
$hp = BotProtection::honeypot_field_name();
check( 'honeypot field name is per-site shaped', 1 === preg_match( '/^abss_hp_[a-f0-9]{10}$/', $hp ) );

$clean_post = array(
	$hp               => '',
	'abss_bot_timing' => $bot->timing_token( 'login', $now - 30 ),
	'abss_bot_js'     => $bot->js_token( 'login' ),
);
$a = $bot->assess( 'login', $clean_post, $_SERVER['HTTP_USER_AGENT'] );
check( 'clean human submission scores 0', 0 === $a['score'] && ! $a['hard_block'] && ! $a['captcha_required'] );

$filled       = $clean_post;
$filled[ $hp ] = 'http://spam.example';
$a = $bot->assess( 'login', $filled, $_SERVER['HTTP_USER_AGENT'] );
check( 'filled honeypot hard-blocks anonymous', $a['hard_block'] && in_array( 'honeypot', $a['signals'], true ) );
$a = $bot->assess( 'login', $filled, $_SERVER['HTTP_USER_AGENT'], true );
check( 'filled honeypot only scores for logged-in', ! $a['hard_block'] && $a['captcha_required'] );

$legacy                 = $clean_post;
$legacy['abss_website'] = 'spam';
check( 'legacy honeypot honoured', $bot->assess( 'login', $legacy, 'Mozilla/5.0' )['hard_block'] );

check( 'timing ok after min seconds', 'ok' === $bot->verify_timing( 'login', $bot->timing_token( 'login', $now - 30 ) ) );
check( 'timing too fast flagged', 'too_fast' === $bot->verify_timing( 'login', $bot->timing_token( 'login', $now ) ) );
check( 'timing stale is stale not invalid', 'stale' === $bot->verify_timing( 'login', $bot->timing_token( 'login', $now - 100000 ) ) );
check( 'timing wrong form invalid', 'invalid' === $bot->verify_timing( 'comment', $bot->timing_token( 'login', $now - 30 ) ) );
check( 'timing garbage invalid', 'invalid' === $bot->verify_timing( 'login', 'garbage' ) );
check( 'timing missing', 'missing' === $bot->verify_timing( 'login', '' ) );
check( 'timing future invalid', 'invalid' === $bot->verify_timing( 'login', $bot->timing_token( 'login', $now + 3600 ) ) );

check( 'js token verifies', $bot->verify_js( 'login', $bot->js_token( 'login' ) ) );
check( 'js token yesterday accepted (cached page)', $bot->verify_js( 'login', $bot->js_token( 'login', $now - DAY_IN_SECONDS ) ) );
check( 'js token wrong form rejected', ! $bot->verify_js( 'comment', $bot->js_token( 'login' ) ) );
check( 'js token empty rejected', ! $bot->verify_js( 'login', '' ) );

check( 'empty UA signal', array( 'empty_ua' ) === BotProtection::ua_signals( '' ) );
check( 'scanner UA signal', in_array( 'scanner_ua', BotProtection::ua_signals( 'sqlmap/1.7' ), true ) );
check( 'headless UA signal', in_array( 'headless_ua', BotProtection::ua_signals( 'Mozilla/5.0 HeadlessChrome/120' ), true ) );
check( 'normal UA no signal', array() === BotProtection::ua_signals( $_SERVER['HTTP_USER_AGENT'] ) );

// Risk scoring: single weak signal passes, combined signals challenge.
$no_js                 = $clean_post;
$no_js['abss_bot_js']  = '';
$a = $bot->assess( 'login', $no_js, $_SERVER['HTTP_USER_AGENT'] );
check( 'no-JS alone does not require captcha', 1 === $a['score'] && ! $a['captcha_required'] );
$a = $bot->assess( 'login', $no_js, '' );
check( 'no-JS + empty UA requires captcha', $a['score'] >= 3 && $a['captcha_required'] );
$fast                    = $clean_post;
$fast['abss_bot_timing'] = $bot->timing_token( 'login', $now );
$fast['abss_bot_js']     = '';
check( 'too-fast + no-JS requires captcha', $bot->assess( 'login', $fast, $_SERVER['HTTP_USER_AGENT'] )['captcha_required'] );
check( 'scanner UA not hard block by default', ! $bot->assess( 'login', $clean_post, 'nikto/2.5' )['hard_block'] );
Settings::update( array( 'bot_block_scanner_ua' => true ) );
check( 'scanner UA hard block when opted in', $bot->assess( 'login', $clean_post, 'nikto/2.5' )['hard_block'] );
Settings::update( array( 'bot_block_scanner_ua' => false ) );

// --- Rendering ---------------------------------------------------------------
$_POST = array();
$html  = capture(
	static function () use ( $bot ) {
		$bot->render_fields( 'login' );
	}
);
check( 'honeypot rendered hidden', false !== strpos( $html, 'name="' . $hp . '"' ) && false !== strpos( $html, 'aria-hidden="true"' ) );
check( 'timing field rendered', false !== strpos( $html, 'name="abss_bot_timing"' ) );
check( 'js field + inline script rendered', false !== strpos( $html, 'name="abss_bot_js"' ) && false !== strpos( $html, 'abss-bot-js-login' ) );
check( 'no captcha for clean visitor by default', false === strpos( $html, 'abss_captcha_answer' ) );

Settings::update( array( 'bot_captcha_always' => true ) );
$html = capture(
	static function () use ( $bot ) {
		$bot->render_fields( 'comment' );
	}
);
check( 'always-on renders builtin question', 1 === preg_match( '/what is (\d+) \+ (\d+)\?/', $html, $qm ) );
preg_match( '/name="abss_captcha_token" value="([^"]+)"/', $html, $tm );
preg_match( '/name="abss_captcha_signature" value="([^"]+)"/', $html, $sm );
check(
	'builtin answer verifies',
	$bot->verify_builtin_captcha( 'comment', '203.0.113.50', (string) ( (int) $qm[1] + (int) $qm[2] ), $tm[1], $sm[1] )
);
check(
	'builtin challenge single-use',
	! $bot->verify_builtin_captcha( 'comment', '203.0.113.50', (string) ( (int) $qm[1] + (int) $qm[2] ), $tm[1], $sm[1] )
);
Settings::update( array( 'bot_captcha_always' => false ) );

// --- Submission evaluation: human passes, bot blocked -----------------------
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (X11; Linux x86_64) Chrome/120';
$_POST                      = $clean_post;
$decision                   = ( new BotProtection(
	static function () use ( &$now ) {
		return $now;
	}
) )->evaluate_submission( 'login', 'someuser' );
check( 'human login submission allowed', $decision['allowed'] );

$_POST           = $filled;
$decision        = ( new BotProtection(
	static function () use ( &$now ) {
		return $now;
	}
) )->evaluate_submission( 'login', 'someuser' );
check( 'honeypot bot blocked', ! $decision['allowed'] && 'abss_bot_blocked' === $decision['error_code'] );
check( 'blocked stat counted', ( new BotProtection() )->stats_last_7_days()['blocked'] >= 1 );

// Monitor mode logs and allows.
Settings::update( array( 'bot_mode' => 'monitor' ) );
$decision = ( new BotProtection(
	static function () use ( &$now ) {
		return $now;
	}
) )->evaluate_submission( 'comment' );
check( 'monitor mode allows honeypot bot', $decision['allowed'] );
check( 'monitored stat counted', ( new BotProtection() )->stats_last_7_days()['monitored'] >= 1 );
Settings::update( array( 'bot_mode' => 'block' ) );

// Risky submission without CAPTCHA blocked + escalated; form then shows it.
$_POST = array(
	$hp               => '',
	'abss_bot_timing' => $bot->timing_token( 'register', $now ),
	'abss_bot_js'     => '',
);
$_SERVER['HTTP_USER_AGENT'] = '';
$decision                   = ( new BotProtection(
	static function () use ( &$now ) {
		return $now;
	}
) )->evaluate_submission( 'register' );
check( 'risky submission without captcha blocked', ! $decision['allowed'] );
check( 'escalation set after captcha block', $bot->is_escalated( 'register', '203.0.113.50' ) );
check( 'captcha visible after escalation', $bot->captcha_visible( 'register', '203.0.113.50' ) );
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (X11; Linux x86_64) Chrome/120';

// Allowlisted IP exempt.
Settings::update( array( 'login_allowlist' => array( '203.0.113.50' ) ) );
$_POST    = $filled;
$decision = ( new BotProtection() )->evaluate_submission( 'login', 'someuser' );
check( 'allowlisted IP exempt', $decision['allowed'] );
Settings::update( array( 'login_allowlist' => array() ) );

// Disabled module allows everything.
Settings::update( array( 'bot_protection_enabled' => false ) );
$decision = ( new BotProtection() )->evaluate_submission( 'login', 'someuser' );
check( 'disabled module allows', $decision['allowed'] );
Settings::update( array( 'bot_protection_enabled' => true ) );

// --- Provider verification (stubbed HTTP) ------------------------------------
Settings::update(
	array(
		'bot_captcha_provider'   => 'turnstile',
		'bot_captcha_site_key'   => 'sitekey-12345678',
		'bot_captcha_secret_key' => 'secretkey-12345678',
	)
);
check( 'turnstile effective when configured', 'turnstile' === $bot->effective_provider() );
check( 'turnstile endpoint fixed', 'https://challenges.cloudflare.com/turnstile/v0/siteverify' === BotProtection::provider_endpoint( 'turnstile' ) );

$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":true,"hostname":"example.test"}',
);
$v = $bot->verify_provider_token( 'turnstile', 'token-abc', '203.0.113.50', 'login' );
check( 'provider success passes', 'pass' === $v['status'] );
$call = end( $GLOBALS['abss_test_remote_calls'] );
check( 'provider call sends secret+response+remoteip', 'secretkey-12345678' === $call[1]['body']['secret'] && 'token-abc' === $call[1]['body']['response'] && '203.0.113.50' === $call[1]['body']['remoteip'] );
check( 'provider call has timeout', isset( $call[1]['timeout'] ) && $call[1]['timeout'] > 0 );

$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":false,"error-codes":["invalid-input-response"]}',
);
check( 'provider rejection fails', 'fail' === $bot->verify_provider_token( 'turnstile', 'bad', '203.0.113.50', 'login' )['status'] );

$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":false,"error-codes":["invalid-input-secret"]}',
);
check( 'bad secret is error not fail', 'error' === $bot->verify_provider_token( 'turnstile', 'tok', '203.0.113.50', 'login' )['status'] );

$GLOBALS['abss_test_remote'] = new WP_Error( 'http_request_failed', 'timeout' );
check( 'network error is error', 'error' === $bot->verify_provider_token( 'turnstile', 'tok', '203.0.113.50', 'login' )['status'] );

$GLOBALS['abss_test_remote'] = array(
	'code' => 503,
	'body' => 'down',
);
check( 'provider 503 is error', 'error' === $bot->verify_provider_token( 'turnstile', 'tok', '203.0.113.50', 'login' )['status'] );

$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => 'not json',
);
check( 'malformed provider reply is error', 'error' === $bot->verify_provider_token( 'turnstile', 'tok', '203.0.113.50', 'login' )['status'] );
check( 'missing token fails without call', 'fail' === $bot->verify_provider_token( 'turnstile', '', '203.0.113.50', 'login' )['status'] );

// Fail-open vs fail-closed on provider outage, end to end.
Settings::update( array( 'bot_captcha_always' => true ) );
$_POST = array(
	$hp                    => '',
	'abss_bot_timing'      => $bot->timing_token( 'login', $now - 30 ),
	'abss_bot_js'          => $bot->js_token( 'login' ),
	'cf-turnstile-response' => 'some-token',
);
$GLOBALS['abss_test_remote'] = new WP_Error( 'http_request_failed', 'timeout' );
$decision                   = ( new BotProtection(
	static function () use ( &$now ) {
		return $now;
	}
) )->evaluate_submission( 'login', 'someuser' );
check( 'provider outage fails open by default', $decision['allowed'] );
check( 'provider error stat counted', ( new BotProtection() )->stats_last_7_days()['provider_errors'] >= 1 );

Settings::update( array( 'bot_captcha_fail_open' => false ) );
$decision = ( new BotProtection(
	static function () use ( &$now ) {
		return $now;
	}
) )->evaluate_submission( 'login', 'someuser' );
check( 'provider outage fails closed when opted in', ! $decision['allowed'] );
Settings::update(
	array(
		'bot_captcha_fail_open' => true,
		'bot_captcha_always'    => false,
	)
);

// reCAPTCHA v3 score + action.
Settings::update( array( 'bot_captcha_provider' => 'recaptcha_v3' ) );
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":true,"score":0.9,"action":"abss_login"}',
);
check( 'v3 high score passes', 'pass' === $bot->verify_provider_token( 'recaptcha_v3', 'tok', '203.0.113.50', 'login' )['status'] );
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":true,"score":0.2,"action":"abss_login"}',
);
$v = $bot->verify_provider_token( 'recaptcha_v3', 'tok', '203.0.113.50', 'login' );
check( 'v3 low score fails', 'fail' === $v['status'] && 'low_score' === $v['reason'] );
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":true,"score":0.9,"action":"abss_checkout"}',
);
check( 'v3 action mismatch fails', 'fail' === $bot->verify_provider_token( 'recaptcha_v3', 'tok', '203.0.113.50', 'login' )['status'] );
Settings::update( array( 'bot_recaptcha_v3_threshold' => 95 ) );
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":true,"score":0.9,"action":"abss_login"}',
);
check( 'v3 threshold configurable', 'fail' === $bot->verify_provider_token( 'recaptcha_v3', 'tok', '203.0.113.50', 'login' )['status'] );
Settings::update( array( 'bot_recaptcha_v3_threshold' => 50 ) );

// hCaptcha sends sitekey.
Settings::update( array( 'bot_captcha_provider' => 'hcaptcha' ) );
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":true}',
);
$bot->verify_provider_token( 'hcaptcha', 'tok', '203.0.113.50', 'comment' );
$call = end( $GLOBALS['abss_test_remote_calls'] );
check( 'hcaptcha call includes sitekey', 'sitekey-12345678' === $call[1]['body']['sitekey'] );
check( 'hcaptcha endpoint fixed', 'https://api.hcaptcha.com/siteverify' === BotProtection::provider_endpoint( 'hcaptcha' ) );

// Missing keys fall back to builtin (never lock the form).
Settings::update(
	array(
		'bot_captcha_provider'   => 'turnstile',
		'bot_captcha_secret_key' => '',
	)
);
check( 'missing secret falls back to builtin', 'builtin' === $bot->effective_provider() );

// Test-keys helper verdicts.
Settings::update( array( 'bot_captcha_provider' => 'builtin' ) );
check( 'test keys builtin ok', 'ok' === $bot->test_provider_keys()['status'] );
Settings::update(
	array(
		'bot_captcha_provider'   => 'turnstile',
		'bot_captcha_site_key'   => 'sitekey-12345678',
		'bot_captcha_secret_key' => 'secretkey-12345678',
	)
);
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":false,"error-codes":["invalid-input-response"]}',
);
check( 'test keys dummy rejected = secret accepted', 'ok' === $bot->test_provider_keys()['status'] );
$GLOBALS['abss_test_remote'] = array(
	'code' => 200,
	'body' => '{"success":false,"error-codes":["invalid-input-secret"]}',
);
check( 'test keys bad secret reported', 'error' === $bot->test_provider_keys()['status'] );

// --- Secret handling: export/import/settings form ---------------------------
$export = ( new SettingsTransfer() )->build_export();
check( 'captcha secret excluded from export', ! isset( $export['settings']['bot_captcha_secret_key'] ) );
check( 'captcha site key exportable (public)', isset( $export['settings']['bot_captcha_site_key'] ) );
check( 'secret value nowhere in export json', false === strpos( wp_json_encode( $export ), 'secretkey-12345678' ) );

$page  = new SettingsPage();
$clean = $page->sanitize_settings(
	array(
		'_abss_form'             => '1',
		'_abss_scope'            => 'partial-bot-provider',
		'_abss_sentinel'         => '1',
		'bot_captcha_secret_key' => '',
		'bot_captcha_provider'   => 'turnstile',
	)
);
check( 'blank secret field keeps saved secret', 'secretkey-12345678' === $clean['bot_captcha_secret_key'] );
$clean = $page->sanitize_settings(
	array(
		'_abss_form'                   => '1',
		'_abss_scope'                  => 'partial-bot-provider',
		'_abss_sentinel'               => '1',
		'bot_captcha_secret_key'       => '',
		'clear_bot_captcha_secret_key' => '1',
	)
);
check( 'clear checkbox removes secret', '' === $clean['bot_captcha_secret_key'] );

// Settings sanitisation clamps + enums.
$clean = Settings::sanitize(
	array_merge(
		Settings::defaults(),
		array(
			'bot_mode'                 => 'bogus',
			'bot_captcha_provider'     => 'bogus',
			'bot_timing_min_seconds'   => 999,
			'bot_risk_threshold'       => 0,
			'bot_recaptcha_v3_threshold' => 250,
			'bot_captcha_site_key'     => 'bad key with spaces!',
			'bot_captcha_secret_key'   => 'short',
		)
	)
);
check( 'invalid bot mode defaults', 'monitor' === $clean['bot_mode'] );
check( 'invalid provider defaults', 'builtin' === $clean['bot_captcha_provider'] );
check( 'timing seconds clamped', 30 === $clean['bot_timing_min_seconds'] );
check( 'risk threshold clamped', 1 === $clean['bot_risk_threshold'] );
check( 'v3 threshold clamped', 100 === $clean['bot_recaptcha_v3_threshold'] );
check( 'invalid site key rejected', '' === $clean['bot_captcha_site_key'] );
check( 'short secret rejected', '' === $clean['bot_captcha_secret_key'] );

// --- 2.3.5 regression: REST/XML-RPC comments not bot-scored ----------------
// API submissions never render the comment form, so they lack
// timing/JS fields; check_comment() must leave them untouched.
// Constants cannot be undefined here, so run a subprocess
// fixture per request type (honeypot filled in all three).
foreach ( array( 'REST_REQUEST', 'XMLRPC_REQUEST', 'NONE' ) as $api_constant ) {
	$api_out = array();
	exec(
		escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __DIR__ . '/bot-comment-api-fixture.php' )
			. ' ' . escapeshellarg( $api_constant ) . ' 2>/dev/null',
		$api_out
	);
	$api_result = isset( $api_out[0] ) ? trim( $api_out[0] ) : '';
	if ( 'NONE' === $api_constant ) {
		check( 'form comment honeypot still blocked', 'abss_bot_blocked' === $api_result );
	} else {
		check( $api_constant . ' comment passes bot check untouched', '1' === $api_result );
	}
}


// Restore defaults for any later suites sharing state (none, but tidy).
Settings::reset_defaults();
$_POST = array();

echo $failures ? "\n{$failures} FAILURES\n" : "\nALL PASS\n";
exit( $failures ? 1 : 0 );
