<?php
/**
 * Minimal WordPress function stubs for standalone unit tests.
 * These imitate core behaviour only as far as the tests need.
 * Never ship or load this file inside WordPress.
 */

$GLOBALS['abss_test_options']    = array();
$GLOBALS['abss_test_hooks']      = array();
$GLOBALS['abss_test_hook_priorities'] = array();
$GLOBALS['abss_test_cleared']    = array();
$GLOBALS['abss_test_transients'] = array();

function get_option( $key, $default = false ) {
	return array_key_exists( $key, $GLOBALS['abss_test_options'] )
		? $GLOBALS['abss_test_options'][ $key ]
		: $default;
}

function add_option( $key, $value, $deprecated = '', $autoload = null ) {
	if ( array_key_exists( $key, $GLOBALS['abss_test_options'] ) ) {
		return false;
	}
	$GLOBALS['abss_test_options'][ $key ] = $value;
	return true;
}

function update_option( $key, $value, $autoload = null ) {
	$GLOBALS['abss_test_options'][ $key ] = $value;
	return true;
}

function delete_option( $key ) {
	unset( $GLOBALS['abss_test_options'][ $key ] );
	return true;
}

function sanitize_email( $email ) {
	return trim( filter_var( $email, FILTER_SANITIZE_EMAIL ) );
}

function is_email( $email ) {
	return false !== filter_var( $email, FILTER_VALIDATE_EMAIL ) ? $email : false;
}

function sanitize_text_field( $value ) {
	return trim( strip_tags( $value ) );
}

function sanitize_key( $key ) {
	return strtolower( preg_replace( '/[^a-zA-Z0-9_\-]/', '', $key ) );
}

function plugin_dir_path( $file ) {
	return dirname( $file ) . '/';
}

function plugin_dir_url( $file ) {
	return 'https://example.test/wp-content/plugins/' . basename( dirname( $file ) ) . '/';
}

function plugin_basename( $file ) {
	return basename( dirname( $file ) ) . '/' . basename( $file );
}

function register_activation_hook( $file, $callback ) {
	$GLOBALS['abss_test_hooks']['activation'] = $callback;
}

function register_deactivation_hook( $file, $callback ) {
	$GLOBALS['abss_test_hooks']['deactivation'] = $callback;
}

function add_action( $hook, $callback, $priority = 10, $accepted_args = 1 ) {
	$GLOBALS['abss_test_hooks'][ $hook ][]           = $callback;
	$GLOBALS['abss_test_hook_priorities'][ $hook ][] = array(
		'callback' => $callback,
		'priority' => $priority,
		'args'     => $accepted_args,
	);
	return true;
}

function load_plugin_textdomain( $domain, $deprecated = false, $path = false ) {
	$GLOBALS['abss_test_hooks']['textdomain'] = array( $domain, $path );
	return true;
}

function wp_clear_scheduled_hook( $hook ) {
	$GLOBALS['abss_test_cleared'][] = $hook;
	if ( isset( $GLOBALS['abss_test_cron'][ $hook ] ) ) {
		unset( $GLOBALS['abss_test_cron'][ $hook ] );
	}
	if ( isset( $GLOBALS['abss_test_schedules'][ $hook ] ) ) {
		unset( $GLOBALS['abss_test_schedules'][ $hook ] );
	}
	return 1;
}

function delete_transient( $transient ) {
	$GLOBALS['abss_test_transients'][] = $transient;
	return true;
}

if ( ! class_exists( 'WP_User' ) ) {
	class WP_User {
		public $ID;
		public $user_login;
		public $roles = array();
		public function __construct( $id = 0, $login = '' ) {
			$this->ID         = $id;
			$this->user_login = $login;
		}
	}
}

