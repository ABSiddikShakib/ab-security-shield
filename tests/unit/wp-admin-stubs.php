<?php
/**
 * Additional WordPress admin stubs for Phase 1 tests.
 * Load after wp-stubs.php. Never ship or load inside WordPress.
 */

$GLOBALS['abss_test_menus']            = array();
$GLOBALS['abss_test_registered']       = array();
$GLOBALS['abss_test_sections']         = array();
$GLOBALS['abss_test_fields']           = array();
$GLOBALS['abss_test_enqueued']         = array();
$GLOBALS['abss_test_can']              = true;
$GLOBALS['abss_test_redirect']         = null;
$GLOBALS['abss_test_nonce_verified']   = false;

class ABSS_Test_WP_Die extends Exception {}

function is_admin() {
	return true;
}

function __( $text, $domain = 'default' ) {
	return $text;
}

function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}

function esc_attr( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}

function esc_url( $url ) {
	return htmlspecialchars( (string) $url, ENT_QUOTES, 'UTF-8' );
}

function esc_js( $text ) {
	return addslashes( (string) $text );
}

function esc_textarea( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}

function esc_html__( $text, $domain = 'default' ) {
	return esc_html( $text );
}

function _n( $single, $plural, $number, $domain = 'default' ) {
	return 1 === (int) $number ? $single : $plural;
}

function esc_attr__( $text, $domain = 'default' ) {
	return esc_attr( $text );
}

function esc_html_e( $text, $domain = 'default' ) {
	echo esc_html( $text );
}

function esc_attr_e( $text, $domain = 'default' ) {
	echo esc_attr( $text );
}

function checked( $checked, $current = true, $echo = true ) {
	$result = ( is_bool( $checked ) || is_bool( $current ) ? (bool) $checked === (bool) $current : (string) $checked === (string) $current ) ? " checked='checked'" : '';
	if ( $echo ) {
		echo $result;
	}
	return $result;
}

function selected( $selected, $current = true, $echo = true ) {
	$result = (string) $selected === (string) $current ? " selected='selected'" : '';
	if ( $echo ) {
		echo $result;
	}
	return $result;
}

function current_user_can( $capability ) {
	$GLOBALS['abss_test_last_capability'] = $capability;
	return $GLOBALS['abss_test_can'];
}

function wp_die( $message = '' ) {
	throw new ABSS_Test_WP_Die( is_string( $message ) ? $message : 'wp_die' );
}

function admin_url( $path = '' ) {
	return 'https://example.test/wp-admin/' . $path;
}

function add_menu_page( $page_title, $menu_title, $capability, $slug, $callback, $icon = '', $position = null ) {
	$GLOBALS['abss_test_menus'][] = array(
		'type'       => 'menu',
		'menu_title' => $menu_title,
		'capability' => $capability,
		'slug'       => $slug,
		'callback'   => $callback,
	);
	return 'toplevel_page_' . $slug;
}

function add_submenu_page( $parent, $page_title, $menu_title, $capability, $slug, $callback ) {
	$GLOBALS['abss_test_menus'][] = array(
		'type'       => 'submenu',
		'parent'     => $parent,
		'menu_title' => $menu_title,
		'capability' => $capability,
		'slug'       => $slug,
		'callback'   => $callback,
	);
	return $parent . '_page_' . $slug;
}

function register_setting( $group, $option, $args = array() ) {
	$GLOBALS['abss_test_registered'] = array(
		'group'  => $group,
		'option' => $option,
		'args'   => $args,
	);
}

function add_settings_section( $id, $title, $callback, $page ) {
	$GLOBALS['abss_test_sections'][ $id ] = array(
		'title'    => $title,
		'callback' => $callback,
		'page'     => $page,
	);
}

function add_settings_field( $id, $title, $callback, $page, $section, $args = array() ) {
	$GLOBALS['abss_test_fields'][ $id ] = array(
		'title'    => $title,
		'callback' => $callback,
		'page'     => $page,
		'section'  => $section,
		'args'     => $args,
	);
}

function settings_fields( $group ) {
	echo '<input type="hidden" name="option_page" value="' . esc_attr( $group ) . '" />';
	echo '<input type="hidden" name="_wpnonce" value="test-nonce" />';
}

function do_settings_sections( $page ) {
	foreach ( $GLOBALS['abss_test_sections'] as $section_id => $section ) {
		echo '<h2>' . esc_html( $section['title'] ) . '</h2>';
		call_user_func( $section['callback'] );
		foreach ( $GLOBALS['abss_test_fields'] as $field ) {
			if ( $field['section'] === $section_id ) {
				echo '<div class="abss-test-field"><span>' . esc_html( $field['title'] ) . '</span>';
				call_user_func( $field['callback'], $field['args'] );
				echo '</div>';
			}
		}
	}
}

function settings_errors() {
	echo '';
}

$GLOBALS['abss_test_settings_errors'] = array();

function add_settings_error( $setting, $code, $message, $type = 'error' ) {
	$GLOBALS['abss_test_settings_errors'][] = array(
		'setting' => $setting,
		'code'    => $code,
		'message' => $message,
		'type'    => $type,
	);
}

function submit_button( $text, $type = 'primary', $name = 'submit', $wrap = true, $attributes = array() ) {
	$confirm = isset( $attributes['data-confirm'] )
		? ' data-confirm="' . esc_attr( $attributes['data-confirm'] ) . '"'
		: '';
	echo '<input type="submit" name="' . esc_attr( $name ) . '" class="button ' . esc_attr( $type ) . '" value="' . esc_attr( $text ) . '"' . $confirm . ' />';
}

function wp_nonce_field( $action ) {
	echo '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr( $action ) . '" />';
	return '';
}

function check_admin_referer( $action ) {
	$GLOBALS['abss_test_nonce_verified'] = $action;
	return true;
}

function wp_safe_redirect( $url ) {
	$GLOBALS['abss_test_redirect'] = $url;
	return true;
}

function wp_enqueue_style( $handle, $src, $deps = array(), $version = false ) {
	$GLOBALS['abss_test_enqueued'][] = array( 'style', $handle, $src, $version );
}

function wp_enqueue_script( $handle, $src, $deps = array(), $version = false, $footer = false ) {
	$GLOBALS['abss_test_enqueued'][] = array( 'script', $handle, $src, $version, $footer );
}

function wp_unslash( $value ) {
	return is_array( $value ) ? array_map( 'wp_unslash', $value ) : stripslashes( (string) $value );
}

$GLOBALS['abss_test_filters'] = array();
$GLOBALS['abss_test_users']   = array();
$GLOBALS['abss_test_dbdelta'] = array();

if ( ! defined( 'DAY_IN_SECONDS' ) ) {
	define( 'DAY_IN_SECONDS', 86400 );
}

class WP_Error {
	private $errors = array();
	private $data;
	public function __construct( $code = '', $message = '', $data = '' ) {
		$this->data = $data;
		if ( '' !== $code ) {
			$this->errors[ $code ][] = $message;
		}
	}
	public function get_error_data() {
		return $this->data;
	}
	public function add( $code, $message ) {
		$this->errors[ $code ][] = $message;
	}
	public function get_error_code() {
		$codes = $this->get_error_codes();
		return $codes ? $codes[0] : '';
	}
	public function get_error_codes() {
		return array_keys( $this->errors );
	}
	public function get_error_message( $code = '' ) {
		$messages = $this->get_error_messages( $code );
		return $messages ? $messages[0] : '';
	}
	public function get_error_messages( $code = '' ) {
		if ( '' !== $code ) {
			return $this->errors[ $code ] ?? array();
		}
		$all = array();
		foreach ( $this->errors as $messages ) {
			$all = array_merge( $all, $messages );
		}
		return $all;
	}
	public function has_errors() {
		return array() !== $this->errors;
	}
}

$GLOBALS['abss_test_filter_values'] = array();

function apply_filters( $hook, $value, ...$args ) {
	if ( array_key_exists( $hook, $GLOBALS['abss_test_filter_values'] ) ) {
		$override = $GLOBALS['abss_test_filter_values'][ $hook ];
		return is_callable( $override ) ? call_user_func_array( $override, array_merge( array( $value ), $args ) ) : $override;
	}
	return $value;
}

function add_filter( $hook, $callback, $priority = 10, $accepted_args = 1 ) {
	$GLOBALS['abss_test_filters'][ $hook ][] = array(
		'callback' => $callback,
		'priority' => $priority,
		'args'     => $accepted_args,
	);
	return true;
}

function get_user_by( $field, $value ) {
	foreach ( $GLOBALS['abss_test_users'] as $user ) {
		if ( 'id' === $field && (int) $user->ID === (int) $value ) {
			return $user;
		}
		if ( 'login' === $field && strtolower( $user->user_login ) === strtolower( (string) $value ) ) {
			return $user;
		}
		if ( 'email' === $field && strtolower( $user->user_email ) === strtolower( (string) $value ) ) {
			return $user;
		}
	}
	return false;
}

function dbDelta( $sql ) {
	$GLOBALS['abss_test_dbdelta'][] = $sql;
	return array();
}

function wp_date( $format, $timestamp ) {
	return gmdate( $format, $timestamp );
}

$GLOBALS['abss_test_removed_actions'] = array();
$GLOBALS['abss_test_removed_menus']   = array();
$GLOBALS['abss_test_logged_in']       = true;

function remove_action( $hook, $callback, $priority = 10 ) {
	$GLOBALS['abss_test_removed_actions'][] = array( $hook, $callback );
	return true;
}

function remove_submenu_page( $parent, $slug ) {
	$GLOBALS['abss_test_removed_menus'][] = array( $parent, $slug );
	return true;
}

function is_user_logged_in() {
	return $GLOBALS['abss_test_logged_in'];
}

function current_filter() {
	return isset( $GLOBALS['abss_test_current_filter'] ) ? $GLOBALS['abss_test_current_filter'] : '';
}

function home_url( $path = '/' ) {
	return 'https://example.test' . $path;
}

function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component );
}

function remove_query_arg( $key, $url ) {
	$parts = parse_url( $url );
	parse_str( isset( $parts['query'] ) ? $parts['query'] : '', $params );
	unset( $params[ $key ] );
	$query = http_build_query( $params );
	return $parts['scheme'] . '://' . $parts['host'] . $parts['path'] . ( '' !== $query ? '?' . $query : '' );
}

$GLOBALS['abss_test_current_user_id'] = 1;
$GLOBALS['abss_test_cron']            = array();
$GLOBALS['abss_test_actions_fired']   = array();

if ( ! defined( 'MINUTE_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
}
if ( ! defined( 'HOUR_IN_SECONDS' ) ) {
	define( 'HOUR_IN_SECONDS', 3600 );
}

function get_current_user_id() {
	return $GLOBALS['abss_test_current_user_id'];
}

function wp_get_current_user() {
	foreach ( $GLOBALS['abss_test_users'] as $user ) {
		if ( isset( $user->ID ) && $user->ID === $GLOBALS['abss_test_current_user_id'] ) {
			return $user;
		}
	}
	return (object) array(
		'ID'         => $GLOBALS['abss_test_current_user_id'],
		'user_login' => $GLOBALS['abss_test_current_user_id'] ? 'admin' : '',
		'roles'      => array( 'administrator' ),
	);
}

function get_userdata( $user_id ) {
	foreach ( $GLOBALS['abss_test_users'] as $user ) {
		if ( isset( $user->ID ) && (int) $user->ID === (int) $user_id ) {
			return $user;
		}
	}
	return false;
}

function wp_next_scheduled( $hook ) {
	return isset( $GLOBALS['abss_test_cron'][ $hook ] ) ? $GLOBALS['abss_test_cron'][ $hook ] : false;
}

function wp_schedule_event( $timestamp, $recurrence, $hook ) {
	$GLOBALS['abss_test_cron'][ $hook ]      = $timestamp;
	$GLOBALS['abss_test_schedules'][ $hook ] = $recurrence;
	return true;
}

function do_action( $hook, ...$args ) {
	$GLOBALS['abss_test_actions_fired'][] = array( $hook, $args );
	if ( isset( $GLOBALS['abss_test_hooks'][ $hook ] ) ) {
		foreach ( $GLOBALS['abss_test_hooks'][ $hook ] as $callback ) {
			call_user_func_array( $callback, $args );
		}
	}
}

$GLOBALS['abss_test_transient_store']    = array();
$GLOBALS['abss_test_remote']        = null;
$GLOBALS['abss_test_remote_calls']  = array();
$GLOBALS['abss_test_schedules']     = array();
$GLOBALS['wp_version']              = '6.8.1';

function get_locale() {
	return 'en_US';
}

function get_transient( $key ) {
	return isset( $GLOBALS['abss_test_transient_store'][ $key ] ) ? $GLOBALS['abss_test_transient_store'][ $key ] : false;
}

function set_transient( $key, $value, $ttl = 0 ) {
	$GLOBALS['abss_test_transient_store'][ $key ] = $value;
	return true;
}

function add_query_arg( $args, $url = false, $extra = false ) {
	// Support both core forms: add_query_arg( array, url )
	// and add_query_arg( key, value, url ).
	if ( false !== $extra ) {
		$args = array( $args => $url );
		$url  = $extra;
	}
	$separator = false !== strpos( (string) $url, '?' ) ? '&' : '?';
	return $url . $separator . http_build_query( $args );
}

function wp_remote_get( $url, $args = array() ) {
	$GLOBALS['abss_test_remote_calls'][] = array( $url, $args );
	if ( is_callable( $GLOBALS['abss_test_remote'] ) ) {
		return call_user_func( $GLOBALS['abss_test_remote'], $url, $args );
	}
	return $GLOBALS['abss_test_remote'];
}

function wp_remote_post( $url, $args = array() ) {
	$GLOBALS['abss_test_remote_calls'][] = array( $url, $args );
	if ( is_callable( $GLOBALS['abss_test_remote'] ) ) {
		return call_user_func( $GLOBALS['abss_test_remote'], $url, $args );
	}
	return $GLOBALS['abss_test_remote'];
}

$GLOBALS['abss_test_cron_array'] = null;

function _get_cron_array() {
	if ( is_array( $GLOBALS['abss_test_cron_array'] ) ) {
		return $GLOBALS['abss_test_cron_array'];
	}
	$cron = get_option( 'cron', array() );
	return is_array( $cron ) ? $cron : array();
}

function wp_remote_retrieve_response_code( $response ) {
	return is_array( $response ) && isset( $response['code'] ) ? $response['code'] : 0;
}

function wp_remote_retrieve_body( $response ) {
	return is_array( $response ) && isset( $response['body'] ) ? $response['body'] : '';
}

function wp_get_schedule( $hook ) {
	return isset( $GLOBALS['abss_test_schedules'][ $hook ] ) ? $GLOBALS['abss_test_schedules'][ $hook ] : false;
}

function wp_schedule_single_event( $timestamp, $hook ) {
	$GLOBALS['abss_test_cron'][ $hook ] = $timestamp;
	return true;
}

function wp_unschedule_event( $timestamp, $hook ) {
	$GLOBALS['abss_test_unscheduled'][] = array( $timestamp, $hook );
	if ( isset( $GLOBALS['abss_test_cron'][ $hook ] )
		&& $GLOBALS['abss_test_cron'][ $hook ] === $timestamp ) {
		unset( $GLOBALS['abss_test_cron'][ $hook ], $GLOBALS['abss_test_schedules'][ $hook ] );
	}
	$cron = get_option( 'cron', array() );
	if ( is_array( $cron ) && isset( $cron[ $timestamp ][ $hook ] ) ) {
		unset( $cron[ $timestamp ][ $hook ] );
		if ( empty( $cron[ $timestamp ] ) ) {
			unset( $cron[ $timestamp ] );
		}
		update_option( 'cron', $cron );
	}
	return true;
}

function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}

$GLOBALS['abss_test_plugins'] = array();
$GLOBALS['abss_test_themes']  = array();

function get_plugins() {
	return $GLOBALS['abss_test_plugins'];
}

function is_plugin_active( $basename ) {
	return ! empty( $GLOBALS['abss_test_plugins'][ $basename ]['__active'] )
		|| is_plugin_active_for_network( $basename );
}

$GLOBALS['abss_test_network_plugins'] = array();
$GLOBALS['abss_test_activations']     = array();

function is_plugin_active_for_network( $basename ) {
	return in_array( $basename, $GLOBALS['abss_test_network_plugins'], true );
}

function activate_plugin( $basename, $redirect = '', $network_wide = false, $silent = false ) {
	$GLOBALS['abss_test_activations'][] = array( $basename, $redirect, $network_wide, $silent );
	$GLOBALS['abss_test_plugins'][ $basename ]['__active'] = true;
	if ( $network_wide && ! is_plugin_active_for_network( $basename ) ) {
		$GLOBALS['abss_test_network_plugins'][] = $basename;
	}
	return true;
}

function wp_clean_plugins_cache( $clear_update_cache = true ) {
	return true;
}

function wp_clean_themes_cache( $clear_update_cache = true ) {
	return true;
}

function wp_get_themes() {
	return $GLOBALS['abss_test_themes'];
}

function get_stylesheet() {
	return 'twentytwentyfive';
}

$GLOBALS['abss_test_mail']        = array();
$GLOBALS['abss_test_mail_result'] = true;

function wp_mail( $to, $subject, $body ) {
	$GLOBALS['abss_test_mail'][] = array( $to, $subject, $body );
	return $GLOBALS['abss_test_mail_result'];
}

function get_bloginfo( $show = '' ) {
	return 'name' === $show ? 'Test Site' : '';
}

$GLOBALS['abss_test_user_meta'] = array();

function get_user_meta( $user_id, $key, $single = false ) {
	return $GLOBALS['abss_test_user_meta'][ $user_id ][ $key ] ?? '';
}

function update_user_meta( $user_id, $key, $value ) {
	$GLOBALS['abss_test_user_meta'][ $user_id ][ $key ] = $value;
	return true;
}

function delete_user_meta( $user_id, $key ) {
	unset( $GLOBALS['abss_test_user_meta'][ $user_id ][ $key ] );
	return true;
}

function wp_salt( $scheme = 'auth' ) {
	return 'test-salt-' . $scheme;
}

function wp_hash_password( $password ) {
	return password_hash( $password, PASSWORD_BCRYPT, array( 'cost' => 4 ) );
}

function wp_check_password( $password, $hash, $user_id = 0 ) {
	return password_verify( $password, $hash );
}

function wp_doing_ajax() {
	return ! empty( $GLOBALS['abss_test_doing_ajax'] );
}

function wp_create_nonce( $action ) {
	return 'nonce-for-' . $action;
}

function wp_verify_nonce( $nonce, $action ) {
	return 'nonce-for-' . $action === $nonce ? 1 : false;
}

class ABSS_Test_JSON extends Exception {
	public $data;
	public $status;
	public $success;
	public function __construct( $success, $data, $status ) {
		parent::__construct( 'json' );
		$this->success = $success;
		$this->data    = $data;
		$this->status  = $status;
	}
}

function wp_send_json_success( $data = null, $status = 200 ) {
	throw new ABSS_Test_JSON( true, $data, $status );
}

function wp_send_json_error( $data = null, $status = 400 ) {
	throw new ABSS_Test_JSON( false, $data, $status );
}

function wp_localize_script( $handle, $name, $data ) {
	$GLOBALS['abss_test_localized'][ $handle ] = array( $name, $data );
	return true;
}

function delete_metadata( $type, $id, $key, $value = '', $delete_all = false ) {
	return true;
}

function get_users( $args = array() ) {
	$users = $GLOBALS['abss_test_users'];
	if ( isset( $args['role'] ) ) {
		$users = array_values(
			array_filter(
				$users,
				static function ( $user ) use ( $args ) {
					return isset( $user->roles ) && in_array( $args['role'], (array) $user->roles, true );
				}
			)
		);
	}
	if ( isset( $args['fields'] ) && array( 'ID' ) === $args['fields'] ) {
		return array_map(
			static function ( $user ) {
				return (object) array( 'ID' => $user->ID );
			},
			$users
		);
	}
	return $users;
}

function wp_timezone() {
	$name = get_option( 'timezone_string', '' );
	if ( is_string( $name ) && '' !== $name ) {
		try {
			return new DateTimeZone( $name );
		} catch ( Exception $e ) {
			return new DateTimeZone( 'UTC' );
		}
	}
	return new DateTimeZone( 'UTC' );
}

function has_action( $hook ) {
	return ! empty( $GLOBALS['abss_test_hooks'][ $hook ] ) || ! empty( $GLOBALS['abss_test_filters'][ $hook ] );
}

function wp_json_encode( $data, $options = 0 ) {
	return json_encode( $data, $options );
}

$GLOBALS['abss_test_rest_routes'] = array();

function register_rest_route( $namespace, $route, $args = array() ) {
	$GLOBALS['abss_test_rest_routes'][ $namespace . $route ] = $args;
	return true;
}

class WP_REST_Response {
	public $data;
	public $status;
	public function __construct( $data = null, $status = 200 ) {
		$this->data   = $data;
		$this->status = $status;
	}
}
