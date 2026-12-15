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
	// Remove the timeout+value pair from the fake options table.
	if ( isset( $GLOBALS['wpdb'] ) ) {
		$table = $GLOBALS['wpdb']->prefix . 'options';
		if ( isset( $GLOBALS['wpdb']->tables[ $table ] ) ) {
			$GLOBALS['wpdb']->tables[ $table ] = array_values(
				array_filter(
					$GLOBALS['wpdb']->tables[ $table ],
					static function ( $row ) use ( $transient ) {
						return $row->option_name !== '_transient_' . $transient
							&& $row->option_name !== '_transient_timeout_' . $transient;
					}
				)
			);
		}
	}
	return true;
}

function delete_site_transient( $transient ) {
	$GLOBALS['abss_test_site_transients'][] = $transient;
	if ( isset( $GLOBALS['wpdb'] ) ) {
		$table = $GLOBALS['wpdb']->prefix . 'options';
		if ( isset( $GLOBALS['wpdb']->tables[ $table ] ) ) {
			$GLOBALS['wpdb']->tables[ $table ] = array_values(
				array_filter(
					$GLOBALS['wpdb']->tables[ $table ],
					static function ( $row ) use ( $transient ) {
						return $row->option_name !== '_site_transient_' . $transient
							&& $row->option_name !== '_site_transient_timeout_' . $transient;
					}
				)
			);
		}
	}
	return true;
}

function abss_test_delete_row( $suffix, $key, $id ) {
	if ( ! isset( $GLOBALS['wpdb'] ) ) {
		return false;
	}
	$table = $GLOBALS['wpdb']->prefix . $suffix;
	if ( ! isset( $GLOBALS['wpdb']->tables[ $table ] ) ) {
		return false;
	}
	$before = count( $GLOBALS['wpdb']->tables[ $table ] );
	$GLOBALS['wpdb']->tables[ $table ] = array_values(
		array_filter(
			$GLOBALS['wpdb']->tables[ $table ],
			static function ( $row ) use ( $key, $id ) {
				return (int) $row->$key !== (int) $id;
			}
		)
	);
	return count( $GLOBALS['wpdb']->tables[ $table ] ) < $before;
}

function wp_delete_post( $post_id = 0, $force_delete = false ) {
	$GLOBALS['abss_test_deleted_posts'][] = array( $post_id, $force_delete );
	return abss_test_delete_row( 'posts', 'ID', $post_id );
}

function wp_delete_post_revision( $revision ) {
	$GLOBALS['abss_test_deleted_revisions'][] = $revision;
	return abss_test_delete_row( 'posts', 'ID', $revision );
}

function wp_delete_comment( $comment_id, $force_delete = false ) {
	$GLOBALS['abss_test_deleted_comments'][] = array( $comment_id, $force_delete );
	return abss_test_delete_row( 'comments', 'comment_ID', $comment_id );
}

function number_format_i18n( $number, $decimals = 0 ) {
	return number_format( (float) $number, (int) $decimals );
}

if ( ! class_exists( 'WP_User' ) ) {
	class WP_User {
		public $ID;
		public $user_login;
		public $user_email = '';
		public $user_pass = '';
		public $display_name = '';
		public $roles = array();
		public function __construct( $id = 0, $login = '' ) {
			$this->ID         = $id;
			$this->user_login = $login;
		}
	}
}


function human_time_diff( $from, $to = 0 ) {
	$diff = abs( (int) $to - (int) $from );
	if ( $diff < 60 ) {
		return $diff . ' secs';
	}
	if ( $diff < 3600 ) {
		return round( $diff / 60 ) . ' mins';
	}
	if ( $diff < 86400 ) {
		return round( $diff / 3600 ) . ' hours';
	}
	return round( $diff / 86400 ) . ' days';
}

// In-memory object-cache stubs with persistent-cache
// semantics (wp_cache_incr/decr fail on a missing key,
// wp_cache_add is atomic). Tests toggle
// $GLOBALS['abss_test_ext_object_cache'] to simulate a
// site without a persistent object cache; TTLs are not
// enforced, tests clear the store explicitly.
$GLOBALS['abss_test_object_cache']     = array();
$GLOBALS['abss_test_ext_object_cache'] = true;

if ( ! function_exists( 'wp_using_ext_object_cache' ) ) {
	function wp_using_ext_object_cache() {
		return ! empty( $GLOBALS['abss_test_ext_object_cache'] );
	}
}

if ( ! function_exists( 'wp_cache_get' ) ) {
	function wp_cache_get( $key, $group = '' ) {
		$cache_key = $group . ':' . $key;
		return array_key_exists( $cache_key, $GLOBALS['abss_test_object_cache'] )
			? $GLOBALS['abss_test_object_cache'][ $cache_key ] : false;
	}
}

if ( ! function_exists( 'wp_cache_set' ) ) {
	function wp_cache_set( $key, $value, $group = '', $expire = 0 ) {
		$GLOBALS['abss_test_object_cache'][ $group . ':' . $key ] = $value;
		return true;
	}
}

if ( ! function_exists( 'wp_cache_add' ) ) {
	function wp_cache_add( $key, $value, $group = '', $expire = 0 ) {
		$cache_key = $group . ':' . $key;
		if ( array_key_exists( $cache_key, $GLOBALS['abss_test_object_cache'] ) ) {
			return false;
		}
		$GLOBALS['abss_test_object_cache'][ $cache_key ] = $value;
		return true;
	}
}

if ( ! function_exists( 'wp_cache_delete' ) ) {
	function wp_cache_delete( $key, $group = '' ) {
		unset( $GLOBALS['abss_test_object_cache'][ $group . ':' . $key ] );
		return true;
	}
}

if ( ! function_exists( 'wp_cache_incr' ) ) {
	function wp_cache_incr( $key, $offset = 1, $group = '' ) {
		$cache_key = $group . ':' . $key;
		if ( ! array_key_exists( $cache_key, $GLOBALS['abss_test_object_cache'] ) ) {
			return false;
		}
		$GLOBALS['abss_test_object_cache'][ $cache_key ] =
			(int) $GLOBALS['abss_test_object_cache'][ $cache_key ] + (int) $offset;
		return $GLOBALS['abss_test_object_cache'][ $cache_key ];
	}
}

if ( ! function_exists( 'wp_cache_decr' ) ) {
	function wp_cache_decr( $key, $offset = 1, $group = '' ) {
		$cache_key = $group . ':' . $key;
		if ( ! array_key_exists( $cache_key, $GLOBALS['abss_test_object_cache'] ) ) {
			return false;
		}
		$GLOBALS['abss_test_object_cache'][ $cache_key ] = max(
			0,
			(int) $GLOBALS['abss_test_object_cache'][ $cache_key ] - (int) $offset
		);
		return $GLOBALS['abss_test_object_cache'][ $cache_key ];
	}
}
