<?php
/**
 * Standalone test: setup wizard (2.3.9).
 * Run: php tests/unit/setup-wizard-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
$_SERVER['REMOTE_ADDR'] = '203.0.113.99';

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

// Bootstrap as WordPress would, then fire plugins_loaded.
require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\Settings;
use ABSecurityShield\SetupWizard;
use ABSecurityShield\Admin\AdminMenu;
use ABSecurityShield\Admin\DashboardPage;
use ABSecurityShield\Admin\SetupWizardPage;

// --- Fresh vs existing initialisation ----------------------------------
// Bootstrap already ran Plugin::run() with no stored version
// or settings, so the wizard state exists as fresh/pending.
$state = SetupWizard::get_state();
check( 'fresh bootstrap creates pending wizard', 'pending' === $state['status'] && $state['fresh_install'] );
check( 'banner shows before wizard run', SetupWizard::should_show_banner() );

// Existing install upgrading: banner only, no redirect.
delete_option( SetupWizard::OPTION_NAME );
delete_transient( SetupWizard::REDIRECT_TRANSIENT );
SetupWizard::maybe_initialize_for_upgrade( '2.3.8' );
$state = SetupWizard::get_state();
check( 'existing upgrade gets banner state', 'banner' === $state['status'] && ! $state['fresh_install'] );
check( 'existing upgrade sets no redirect', false === get_transient( SetupWizard::REDIRECT_TRANSIENT ) );

// Fresh activation: pending + one-time redirect transient.
delete_option( SetupWizard::OPTION_NAME );
SetupWizard::initialize_fresh();
check( 'fresh activation pending', 'pending' === SetupWizard::get_state()['status'] );
check( 'fresh activation sets redirect', false !== get_transient( SetupWizard::REDIRECT_TRANSIENT ) );
SetupWizard::initialize_fresh();
check( 're-activation does not reset state', 'pending' === SetupWizard::get_state()['status'] );

// --- Menu + handlers registered -----------------------------------------
foreach ( $GLOBALS['abss_test_hooks']['admin_menu'] as $callback ) {
	call_user_func( $callback );
}
$slugs = array_column( $GLOBALS['abss_test_menus'], 'slug' );
check( 'wizard page registered', in_array( 'ab-security-shield-setup', $slugs, true ) );
check( 'wizard handler registered', isset( $GLOBALS['abss_test_hooks']['admin_post_abss_setup_wizard'] ) );
check( 'wizard dismiss handler registered', isset( $GLOBALS['abss_test_hooks']['admin_post_abss_setup_wizard_dismiss'] ) );

// Hidden submenu (null parent): core cannot resolve the
// page title, so the wizard sets the global $title on
// admin_init — no empty <title>, no strip_tags(null)
// deprecation in admin-header.php. Other pages untouched.
$title_hook_registered = false;
foreach ( $GLOBALS['abss_test_hooks']['admin_init'] as $callback ) {
	if ( is_array( $callback ) && isset( $callback[1] ) && 'set_page_title' === $callback[1] ) {
		$title_hook_registered = true;
	}
}
check( 'wizard title hook registered on admin_init', $title_hook_registered );
$GLOBALS['title'] = null;
$_GET['page']     = 'ab-security-shield-setup';
( new SetupWizardPage() )->set_page_title();
check( 'wizard page title is a non-empty string', is_string( $GLOBALS['title'] ) && '' !== trim( strip_tags( $GLOBALS['title'] ) ) );
check( 'wizard page title names the wizard', false !== strpos( $GLOBALS['title'], 'Setup Wizard' ) );
$GLOBALS['title'] = 'Existing Title';
$_GET['page']     = 'ab-security-shield';
( new SetupWizardPage() )->set_page_title();
check( 'non-wizard page title untouched', 'Existing Title' === $GLOBALS['title'] );
unset( $_GET['page'], $GLOBALS['title'] );

// --- Presets -------------------------------------------------------------
Settings::ensure_defaults();
Settings::update(
	array(
		'waf_mode'        => 'block',
		'backup_schedule' => 'off',
	)
);
$diff = SetupWizard::diff_bundle( SetupWizard::preset_bundle( 'woo' ) );
$diff_keys = array_column( $diff, 'key' );
check( 'woo preset diff lists waf_mode change', in_array( 'waf_mode', $diff_keys, true ) );
check( 'woo preset diff lists backup schedule change', in_array( 'backup_schedule', $diff_keys, true ) );
check( 'custom preset changes nothing', array() === SetupWizard::preset_bundle( 'custom' ) );
check( 'unknown preset changes nothing', array() === SetupWizard::preset_bundle( 'evil' ) );
check( 'preset never enables auto-update', ! isset( SetupWizard::preset_bundle( 'agency' )['vuln_auto_update_enabled'] ) );
check( 'preset never sets central role', ! isset( SetupWizard::preset_bundle( 'agency' )['central_role'] ) );
check( 'secret values never formatted', false === strpos( SetupWizard::format_value( 'bot_captcha_secret_key', 'supersecret' ), 'supersecret' ) );

// --- Apply / skip / resume flow ------------------------------------------
SetupWizard::start();
$result = SetupWizard::apply_step( 'preset', array( 'preset' => 'woo' ) );
check( 'preset step applies', $result['ok'] && 'login' === $result['next'] );
check( 'preset applied waf monitor', 'monitor' === Settings::get( 'waf_mode' ) );
check( 'preset applied daily backup', 'daily' === Settings::get( 'backup_schedule' ) );
check( 'preset recorded in state', 'woo' === SetupWizard::get_state()['preset'] );
check( 'resume point is next step', 'login' === SetupWizard::get_state()['current_step'] );

update_user_meta( 1, 'abss_2fa_enabled', 1 );
update_user_meta( 1, 'abss_2fa_secret', 'TESTSECRET' );
$result = SetupWizard::apply_step(
	'login',
	array(
		'login_protection_enabled' => '1',
		'two_factor_enabled'       => '1',
		'two_factor_require_admins' => '1',
	)
);
check( 'login step applies 2FA', $result['ok'] && true === Settings::get( 'two_factor_enabled' ) );
check( 'require admins kept when admin enrolled', true === Settings::get( 'two_factor_require_admins' ) );

// Unenrolled admin: require-admins must stay off (no mid-wizard trap).
$GLOBALS['abss_test_current_user_id'] = 99;
Settings::update( array( 'two_factor_require_admins' => false, 'passkeys_enabled' => false ) );
$result = SetupWizard::apply_step(
	'login',
	array(
		'two_factor_enabled'        => '1',
		'passkeys_enabled'          => '1',
		'two_factor_require_admins' => '1',
	)
);
check( 'require admins stays off until admin enrols (no trap)', false === Settings::get( 'two_factor_require_admins' ) && in_array( 'note', array_column( SetupWizard::get_state()['steps']['login']['changes'], 'key' ), true ) );
$GLOBALS['abss_test_current_user_id'] = 1;

// Require-admins without any factor is forced off with a note.
$result = SetupWizard::apply_step(
	'login',
	array(
		'login_protection_enabled'  => '1',
		'two_factor_require_admins' => '1',
	)
);
check( 'require admins forced off without factor', false === Settings::get( 'two_factor_require_admins' ) );
$notes = array_filter(
	$result['changes'],
	static function ( $change ) {
		return 'note' === $change['key'];
	}
);
check( 'require admins note recorded', ! empty( $notes ) );

$next = SetupWizard::skip_step( 'waf' );
check( 'skip advances to bot', 'bot' === $next );
check( 'skipped step recorded', 'skipped' === SetupWizard::get_state()['steps']['waf']['status'] );

// Bot step: external provider keys stored, blank keeps saved.
Settings::update( array( 'bot_captcha_secret_key' => 'saved-secret-123' ) );
$result = SetupWizard::apply_step(
	'bot',
	array(
		'bot_protection_enabled' => '1',
		'bot_mode'               => 'monitor',
		'bot_captcha_provider'   => 'turnstile',
		'bot_captcha_site_key'   => 'site-key-12345',
		'bot_captcha_secret_key' => '',
	)
);
check( 'bot step applies provider', $result['ok'] && 'turnstile' === Settings::get( 'bot_captcha_provider' ) );
check( 'blank secret keeps saved secret', 'saved-secret-123' === Settings::get( 'bot_captcha_secret_key' ) );
$state_json = (string) wp_json_encode( SetupWizard::get_state() );
check( 'secret never stored in wizard state', false === strpos( $state_json, 'saved-secret-123' ) );

// Audit item 8: invalid-format keys keep the saved keys, with
// an honest note; the diff must not claim a key was set.
$result = SetupWizard::apply_step(
	'bot',
	array(
		'bot_protection_enabled' => '1',
		'bot_mode'               => 'monitor',
		'bot_captcha_provider'   => 'turnstile',
		'bot_captcha_site_key'   => 'bad site key!',
		'bot_captcha_secret_key' => 'bad secret!',
	)
);
check( 'invalid site key keeps saved site key', 'site-key-12345' === Settings::get( 'bot_captcha_site_key' ) );
check( 'invalid secret key keeps saved secret', 'saved-secret-123' === Settings::get( 'bot_captcha_secret_key' ) );
$notes = array_filter(
	$result['changes'],
	static function ( $change ) {
		return 'note' === $change['key'];
	}
);
$note_text = implode( ' ', array_column( $notes, 'to' ) );
check( 'invalid keys noted as not saved, saved kept', false !== strpos( $note_text, 'site key was not saved' ) && false !== strpos( $note_text, 'secret key was not saved' ) && false !== strpos( $note_text, 'previously saved' ) );
$key_changes = array_filter(
	$result['changes'],
	static function ( $change ) {
		return in_array( $change['key'], array( 'bot_captcha_site_key', 'bot_captcha_secret_key' ), true );
	}
);
check( 'invalid keys produce no set-claim in diff', array() === $key_changes );
$state_json = (string) wp_json_encode( SetupWizard::get_state() );
check( 'invalid secret never stored in wizard state', false === strpos( $state_json, 'bad secret' ) && false === strpos( $state_json, 'saved-secret-123' ) );

// Valid keys replace; blank keys keep the replacements.
$result = SetupWizard::apply_step(
	'bot',
	array(
		'bot_protection_enabled' => '1',
		'bot_mode'               => 'monitor',
		'bot_captcha_provider'   => 'hcaptcha',
		'bot_captcha_site_key'   => 'new-site-key-678',
		'bot_captcha_secret_key' => 'new-secret-key-678',
	)
);
check( 'valid keys replace saved keys', 'new-site-key-678' === Settings::get( 'bot_captcha_site_key' ) && 'new-secret-key-678' === Settings::get( 'bot_captcha_secret_key' ) );
$result = SetupWizard::apply_step(
	'bot',
	array(
		'bot_protection_enabled' => '1',
		'bot_mode'               => 'monitor',
		'bot_captcha_provider'   => 'hcaptcha',
		'bot_captcha_site_key'   => '',
		'bot_captcha_secret_key' => '',
	)
);
check( 'blank keys keep saved keys', 'new-site-key-678' === Settings::get( 'bot_captcha_site_key' ) && 'new-secret-key-678' === Settings::get( 'bot_captcha_secret_key' ) );

// Invalid key with nothing saved: stays unset, note says so.
Settings::update(
	array(
		'bot_captcha_site_key'   => '',
		'bot_captcha_secret_key' => '',
	)
);
$result    = SetupWizard::apply_step(
	'bot',
	array(
		'bot_protection_enabled' => '1',
		'bot_mode'               => 'monitor',
		'bot_captcha_provider'   => 'turnstile',
		'bot_captcha_site_key'   => 'short',
		'bot_captcha_secret_key' => 'also bad!',
	)
);
$note_text = implode(
	' ',
	array_column(
		array_filter(
			$result['changes'],
			static function ( $change ) {
				return 'note' === $change['key'];
			}
		),
		'to'
	)
);
check( 'invalid keys with none saved stay unset', '' === Settings::get( 'bot_captcha_site_key' ) && '' === Settings::get( 'bot_captcha_secret_key' ) );
check( 'invalid keys with none saved noted honestly', false !== strpos( $note_text, 'No site key is saved yet' ) && false !== strpos( $note_text, 'No secret key is saved yet' ) );

// Malware step queues one deduped scan.
$result = SetupWizard::apply_step(
	'malware',
	array(
		'malware_scan_schedule' => 'daily',
		'run_scan_now'          => '1',
	)
);
check( 'malware step applies schedule', 'daily' === Settings::get( 'malware_scan_schedule' ) );
check( 'first scan queued', false !== wp_next_scheduled( 'abss_malware_scan_force' ) );
check( 'second queue deduped', false === SetupWizard::queue_malware_scan() );

$result = SetupWizard::apply_step(
	'backup',
	array(
		'backup_schedule'     => 'weekly',
		'backup_default_type' => 'full',
		'backup_retention'    => '9',
	)
);
check( 'backup step applies', $result['ok'] && 9 === Settings::get( 'backup_retention' ) );

// Invalid email is rejected without advancing.
$result = SetupWizard::apply_step(
	'email',
	array(
		'alerts_email'   => 'not-an-email',
		'alerts_enabled' => '1',
	)
);
check( 'invalid email rejected', ! $result['ok'] && 'email' === $result['next'] );

$GLOBALS['abss_test_mail'] = array();
$result = SetupWizard::apply_step(
	'email',
	array(
		'alerts_email'          => 'owner@example.com',
		'alerts_enabled'        => '1',
		'weekly_report_enabled' => '1',
		'send_test_email'       => '1',
	)
);
check( 'email step applies', $result['ok'] && 'owner@example.com' === Settings::get( 'alerts_email' ) );
check( 'test email sent', ! empty( $GLOBALS['abss_test_mail'] ) );

$result = SetupWizard::apply_step( 'central', array( 'central_role' => 'agent' ) );
check( 'central step applies role', $result['ok'] && 'agent' === Settings::get( 'central_role' ) );
check( 'central next is finish', 'finish' === $result['next'] );

$result = SetupWizard::apply_step( 'finish', array() );
check( 'finish completes wizard', $result['ok'] && '' === $result['next'] );
check( 'state completed', 'completed' === SetupWizard::get_state()['status'] );
check( 'banner hidden after completion', ! SetupWizard::should_show_banner() );

// --- Skip-all + restart ----------------------------------------------------
SetupWizard::start();
SetupWizard::skip_all();
check( 'skip all recorded', 'skipped' === SetupWizard::get_state()['status'] );
SetupWizard::start();
check( 'restart back to step one', 'preset' === SetupWizard::get_state()['current_step'] );
check( 'restart resets step states', 'pending' === SetupWizard::get_state()['steps']['preset']['status'] );

// --- Checklist --------------------------------------------------------------
Settings::update(
	array(
		'waf_mode'        => 'monitor',
		'bot_mode'        => 'monitor',
		'backup_schedule' => 'off',
	)
);
$items = SetupWizard::suggested_steps( 1 );
$by_id = array();
foreach ( $items as $item ) {
	$by_id[ $item['id'] ] = $item;
}
check( 'checklist has wizard item', isset( $by_id['run_wizard'] ) );
check( 'waf block todo in monitor', isset( $by_id['waf_block'] ) && ! $by_id['waf_block']['done'] );
check( 'backup schedule todo when off', isset( $by_id['backup_schedule'] ) && ! $by_id['backup_schedule']['done'] );
check( 'checklist links are direct', false !== strpos( $by_id['waf_block']['url'], 'abss-section-waf' ) );
SetupWizard::dismiss_checklist_item( 'waf_block' );
$items = SetupWizard::suggested_steps( 1 );
foreach ( $items as $item ) {
	if ( 'waf_block' === $item['id'] ) {
		check( 'checklist dismissal stored', $item['dismissed'] );
	}
}


// --- Back / Undo / Change (2.4.4) ---------------------------------------
// Owner bug: after selecting 2FA + passkey there was no way
// back to the old settings. Applying a step now snapshots
// the exact pre-step values; Undo restores them.
Settings::update(
	array(
		'two_factor_enabled'       => false,
		'passkeys_enabled'         => false,
		'two_factor_require_admins' => false,
		'login_protection_enabled' => false,
	)
);
SetupWizard::start();
$result = SetupWizard::apply_step(
	'login',
	array(
		'login_protection_enabled'  => '1',
		'two_factor_enabled'        => '1',
		'passkeys_enabled'          => '1',
		'two_factor_require_admins' => '1',
	)
);
check( 'login step applies 2FA+passkey', $result['ok'] && Settings::get( 'two_factor_enabled' ) && Settings::get( 'passkeys_enabled' ) );
check( 'applied login step can undo', SetupWizard::can_undo_step( 'login' ) );
check( 'back navigation moves resume point', 'login' === SetupWizard::go_to_step( 'login' ) && 'login' === SetupWizard::get_state()['current_step'] );
check( 'back keeps undo snapshot', SetupWizard::can_undo_step( 'login' ) );
check( 'undo login step succeeds', SetupWizard::undo_step( 'login' ) );
check( 'undo restores old 2FA settings', false === Settings::get( 'two_factor_enabled' ) && false === Settings::get( 'passkeys_enabled' ) && false === Settings::get( 'two_factor_require_admins' ) && false === Settings::get( 'login_protection_enabled' ) );
check( 'undone step marked undone', 'undone' === SetupWizard::get_state()['steps']['login']['status'] );
check( 'undo is single-use', ! SetupWizard::undo_step( 'login' ) );
// Skip after apply keeps snapshot; tampered snapshot refused.
SetupWizard::apply_step( 'login', array( 'two_factor_enabled' => '1' ) );
SetupWizard::skip_step( 'login' );
check( 'skip after apply keeps undo', SetupWizard::can_undo_step( 'login' ) );
$tampered = get_option( SetupWizard::OPTION_NAME );
$tampered['steps']['login']['snapshot']['two_factor_enabled'] = true;
$tampered['steps']['login']['snapshot']['waf_mode'] = 'block';
update_option( SetupWizard::OPTION_NAME, $tampered, false );
check( 'tampered snapshot cannot undo', ! SetupWizard::can_undo_step( 'login' ) && ! SetupWizard::undo_step( 'login' ) );
check( 'tampered snapshot injected nothing', 'block' !== Settings::get( 'waf_mode' ) || 'login' === 'x' );
// Expired snapshot refused.
SetupWizard::start();
Settings::update( array( 'waf_mode' => 'monitor' ) );
SetupWizard::apply_step( 'waf', array( 'waf_enabled' => '1', 'waf_mode' => 'block' ) );
check( 'waf step applied block', 'block' === Settings::get( 'waf_mode' ) );
$expired = get_option( SetupWizard::OPTION_NAME );
$expired['steps']['waf']['snapshot_at'] = time() - SetupWizard::UNDO_TTL - 10;
// Re-sign so only expiry (not tamper) is under test.
$ref = new ReflectionMethod( SetupWizard::class, 'snapshot_signature' );
$ref->setAccessible( true );
$expired['steps']['waf']['snapshot_sig'] = $ref->invoke( null, 'waf', $expired['steps']['waf']['snapshot'], $expired['steps']['waf']['snapshot_at'] );
update_option( SetupWizard::OPTION_NAME, $expired, false );
check( 'expired snapshot cannot undo', ! SetupWizard::can_undo_step( 'waf' ) );
// Secret never in snapshot.
SetupWizard::start();
Settings::update( array( 'bot_captcha_secret_key' => 'before-secret-123' ) );
SetupWizard::apply_step(
	'bot',
	array(
		'bot_protection_enabled' => '1',
		'bot_mode'               => 'block',
		'bot_captcha_provider'   => 'turnstile',
		'bot_captcha_secret_key' => 'after-secret-456',
	)
);
$state_json = (string) wp_json_encode( SetupWizard::get_state() );
check( 'snapshot holds no secret values', false === strpos( $state_json, 'before-secret-123' ) && false === strpos( $state_json, 'after-secret-456' ) );
check( 'bot step undo restores mode', SetupWizard::undo_step( 'bot' ) && 'monitor' === Settings::get( 'bot_mode' ) );
check( 'undo does not resurrect secret', 'after-secret-456' === Settings::get( 'bot_captcha_secret_key' ) );
SetupWizard::start();

// --- Rendering ---------------------------------------------------------------
$html = capture(
	static function () {
		( new SetupWizardPage() )->render();
	}
);
check( 'wizard renders step one', false !== strpos( $html, 'Site type' ) );
check( 'wizard shows skip setup', false !== strpos( $html, 'Skip setup entirely' ) );
check( 'wizard shows progress', false !== strpos( $html, 'Step 1 of 9' ) );
check( 'wizard shows preset diff', false !== strpos( $html, 'Exactly what' ) );
check( 'wizard shows where to click', false !== strpos( $html, 'Where to click later' ) );

$_GET['abss-step'] = 'finish';
$html = capture(
	static function () {
		( new SetupWizardPage() )->render();
	}
);
check( 'finish renders summary', false !== strpos( $html, 'Suggested next steps' ) );
unset( $_GET['abss-step'] );

$html = capture(
	static function () {
		( new DashboardPage() )->render();
	}
);
check( 'dashboard shows suggested steps card', false !== strpos( $html, 'Suggested next steps' ) );
check( 'dashboard shows run wizard button', false !== strpos( $html, 'Run setup wizard' ) );

// Banner render + dismiss.
delete_option( SetupWizard::OPTION_NAME );
SetupWizard::maybe_initialize_for_upgrade( '2.3.8' );
$html = capture(
	static function () {
		( new SetupWizardPage() )->render_banner();
	}
);
check( 'banner renders start button', false !== strpos( $html, 'Start setup' ) );
SetupWizard::dismiss_banner();
check( 'banner dismissal hides banner', ! SetupWizard::should_show_banner() );

echo $failures ? "\n{$failures} FAILURE(S)\n" : "\nALL PASS\n";
exit( $failures ? 1 : 0 );
