<?php
/**
 * Hardening toggles.
 *
 * Every toggle reads its setting at request time, so switching a
 * toggle off in settings reverses it on the next request. No state
 * is stored beyond the existing settings.
 *
 * Safe options default ON. Risky options (XML-RPC, file editor,
 * application passwords, CSP, Cross-Origin-Opener-Policy,
 * HSTS) default OFF and carry breakage warnings in the
 * settings UI. HSTS is HTTPS-only and off by default because
 * a wrong HSTS policy (especially includeSubDomains/preload)
 * can make subdomains unreachable for a long time and is
 * hard to undo; see hsts_warnings().
 * The conservative Permissions-Policy preset defaults ON
 * because it excludes payment/geolocation/fullscreen/autoplay
 * and so cannot break WooCommerce or Elementor. CSP enforce
 * is front-end only unless admin enforcement is opted into;
 * ABSS_DISABLE_CSP in wp-config.php is the recovery bypass.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Applies reversible site hardening.
 */
class Hardening {

	/**
	 * Minimum administrator password length.
	 */
	const MIN_ADMIN_PASSWORD_LENGTH = 12;

	/**
	 * Starter Content Security Policy. Used for report-only
	 * mode and as the editable starting point for enforce
	 * mode. It is permissive (unsafe-inline) because
	 * WordPress, WooCommerce and Elementor rely on inline
	 * scripts/styles; tighten it from report-only console
	 * violations before enforcing.
	 */
	const STARTER_CSP_POLICY = "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'";

	/**
	 * Conservative Permissions-Policy preset. Disables only
	 * device APIs a shop/blog does not use. Deliberately
	 * excludes payment (express checkout), geolocation
	 * (store locators), fullscreen and autoplay (video /
	 * Elementor) so the default cannot break WooCommerce
	 * or Elementor.
	 */
	const PERMISSIONS_POLICY_CONSERVATIVE = 'accelerometer=(), camera=(), gyroscope=(), magnetometer=(), microphone=(), usb=(), browsing-topics=()';

	/**
	 * Maximum accepted CSP policy length in characters.
	 */
	const CSP_POLICY_MAX_LENGTH = 4096;

	/**
	 * Maximum accepted custom Permissions-Policy length.
	 */
	const PERMISSIONS_POLICY_MAX_LENGTH = 1024;

	/**
	 * Header sender callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $header_sender;

	/**
	 * Whether headers were already sent this request.
	 *
	 * @var bool
	 */
	private $headers_sent = false;

	/**
	 * Constructor.
	 *
	 * @param callable|null $header_sender Optional header sender for tests.
	 */
	public function __construct( $header_sender = null ) {
		$this->header_sender = $header_sender;
	}

	/**
	 * Register hardening hooks. Callbacks check their setting
	 * dynamically, except removals/definitions that must happen
	 * at load time (generator tag, RSD link, file editor constant).
	 *
	 * @return void
	 */
	public function register() {
		// Hide WordPress version.
		if ( $this->enabled( 'hardening_hide_wp_version' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
		}
		add_filter( 'the_generator', array( $this, 'filter_generator' ) );
		add_filter( 'style_loader_src', array( $this, 'strip_version_query' ) );
		add_filter( 'script_loader_src', array( $this, 'strip_version_query' ) );

		// Author enumeration and REST user listing.
		// Priority 1: must run before core's redirect_canonical
		// (template_redirect, priority 10), which otherwise 301-redirects
		// ?author=1 to /author/<username>/ under pretty permalinks and
		// leaks the username before this handler ever runs.
		add_action( 'template_redirect', array( $this, 'maybe_block_author_enumeration' ), 1 );
		add_filter( 'rest_pre_dispatch', array( $this, 'maybe_block_rest_users' ), 10, 3 );

		// Strong administrator passwords.
		add_action( 'user_profile_update_errors', array( $this, 'validate_admin_password' ), 10, 3 );
		add_action( 'register_post', array( $this, 'validate_registration_password' ), 10, 3 );

		// Security headers (front end, login and wp-admin).
		add_action( 'send_headers', array( $this, 'send_security_headers' ) );
		add_action( 'login_init', array( $this, 'send_security_headers' ) );
		add_action( 'admin_init', array( $this, 'send_security_headers' ) );

		// Sensitive files routed through WordPress.
		add_action( 'init', array( $this, 'maybe_block_sensitive_file' ), 1 );

		// XML-RPC.
		add_filter( 'xmlrpc_enabled', array( $this, 'filter_xmlrpc_enabled' ) );
		add_filter( 'xmlrpc_methods', array( $this, 'filter_xmlrpc_methods' ) );
		if ( 'disable_all' === $this->xmlrpc_mode() ) {
			remove_action( 'wp_head', 'rsd_link' );
			remove_action( 'wp_head', 'wlwmanifest_link' );
		}

		// File editor.
		if ( $this->enabled( 'hardening_disable_file_editor' ) && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- DISALLOW_FILE_EDIT is a WordPress core constant; defining it is the supported way to disable the editor.
		}
		add_action( 'admin_menu', array( $this, 'maybe_remove_editor_menus' ), 999 );

		// Application passwords.
		add_filter( 'wp_is_application_passwords_available', array( $this, 'filter_app_passwords_available' ) );
		add_filter( 'wp_is_application_passwords_available_for_user', array( $this, 'filter_app_passwords_available' ) );
	}

	/**
	 * Whether a hardening toggle is on.
	 *
	 * @param string $key Setting key.
	 * @return bool
	 */
	public function enabled( $key ) {
		return (bool) Settings::get( $key, false );
	}

	// ------------------------------------------------------------------
	// Hide WordPress version.
	// ------------------------------------------------------------------

	/**
	 * Remove the generator tag content (head, RSS and other feeds).
	 *
	 * @param string $generator Generator HTML/XML.
	 * @return string
	 */
	public function filter_generator( $generator ) {
		return $this->enabled( 'hardening_hide_wp_version' ) ? '' : $generator;
	}

	/**
	 * Strip the version query from asset URLs only when it exposes
	 * the WordPress core version. Plugin/theme versions stay, so
	 * cache busting keeps working.
	 *
	 * @param string $src Asset URL.
	 * @return string
	 */
	public function strip_version_query( $src ) {
		if ( ! $this->enabled( 'hardening_hide_wp_version' ) || ! is_string( $src ) ) {
			return $src;
		}

		global $wp_version;

		$query = wp_parse_url( $src, PHP_URL_QUERY );

		if ( ! $query ) {
			return $src;
		}

		parse_str( $query, $params );

		if ( isset( $params['ver'] ) && isset( $wp_version ) && (string) $params['ver'] === (string) $wp_version ) {
			return remove_query_arg( 'ver', $src );
		}

		return $src;
	}

	// ------------------------------------------------------------------
	// Author enumeration.
	// ------------------------------------------------------------------

	/**
	 * Decision: block numeric ?author=N probing by logged-out visitors.
	 * Pretty author archives (/author/name/) are left alone — if the
	 * site publishes them, the username is already public and SEO
	 * value is preserved.
	 *
	 * @param bool                $is_logged_in Whether the visitor is logged in.
	 * @param array<string,mixed> $get_params   Query parameters.
	 * @return bool
	 */
	public function should_block_author_request( $is_logged_in, array $get_params ) {
		if ( ! $this->enabled( 'hardening_block_author_enumeration' ) || $is_logged_in ) {
			return false;
		}

		return isset( $get_params['author'] )
			&& is_scalar( $get_params['author'] )
			&& is_numeric( trim( (string) $get_params['author'] ) );
	}

	/**
	 * Redirect author-enumeration probes to the home page.
	 *
	 * @return void
	 */
	public function maybe_block_author_enumeration() {
		// Read-only check of a public query parameter; nothing is changed.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only checked for a numeric author value inside the decision method.
		if ( $this->should_block_author_request( is_user_logged_in(), $_GET ) ) {
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	// ------------------------------------------------------------------
	// REST user listing.
	// ------------------------------------------------------------------

	/**
	 * Decision: block REST user listing/detail for logged-out visitors.
	 * /wp/v2/users/me is allowed through (core requires auth for it).
	 *
	 * @param string $route        REST route, e.g. /wp/v2/users.
	 * @param bool   $is_logged_in Whether the visitor is logged in.
	 * @return bool
	 */
	public function should_block_rest_route( $route, $is_logged_in ) {
		if ( ! $this->enabled( 'hardening_restrict_rest_users' ) || $is_logged_in ) {
			return false;
		}

		return '/wp/v2/users' === $route
			|| 1 === preg_match( '#^/wp/v2/users/\d+$#', (string) $route );
	}

	/**
	 * Block restricted REST user routes before dispatch.
	 *
	 * Runs after REST authentication, so logged-in users and
	 * application-password requests are recognised correctly.
	 *
	 * @param mixed $result  Pre-dispatch result.
	 * @param mixed $server  REST server (unused).
	 * @param mixed $request REST request object.
	 * @return mixed
	 */
	public function maybe_block_rest_users( $result, $server, $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundBeforeLastUsed -- Server is part of the rest_pre_dispatch signature.
		if ( null !== $result || ! is_object( $request ) || ! method_exists( $request, 'get_route' ) ) {
			return $result;
		}

		if ( $this->should_block_rest_route( $request->get_route(), is_user_logged_in() ) ) {
			return new WP_Error(
				'abss_rest_users_restricted',
				__( 'User listing is restricted to logged-in users.', 'ab-security-shield' ),
				array( 'status' => 403 )
			);
		}

		return $result;
	}

	// ------------------------------------------------------------------
	// Strong administrator passwords.
	// ------------------------------------------------------------------

	/**
	 * Password rule failures for an administrator password.
	 *
	 * Rule: at least 12 characters with lowercase, uppercase,
	 * a digit and a symbol. A password manager makes this painless;
	 * existing passwords are never forced to change.
	 *
	 * @param string $password Candidate password (never stored/logged).
	 * @return string[] Human-readable failures; empty means strong.
	 */
	public static function password_failures( $password ) {
		$password = (string) $password;
		$failures = array();

		if ( strlen( $password ) < self::MIN_ADMIN_PASSWORD_LENGTH ) {
			$failures[] = sprintf(
				/* translators: %d: minimum password length. */
				__( 'at least %d characters', 'ab-security-shield' ),
				self::MIN_ADMIN_PASSWORD_LENGTH
			);
		}
		if ( ! preg_match( '/[a-z]/', $password ) ) {
			$failures[] = __( 'a lowercase letter', 'ab-security-shield' );
		}
		if ( ! preg_match( '/[A-Z]/', $password ) ) {
			$failures[] = __( 'an uppercase letter', 'ab-security-shield' );
		}
		if ( ! preg_match( '/[0-9]/', $password ) ) {
			$failures[] = __( 'a number', 'ab-security-shield' );
		}
		if ( ! preg_match( '/[^a-zA-Z0-9]/', $password ) ) {
			$failures[] = __( 'a symbol', 'ab-security-shield' );
		}

		return $failures;
	}

	/**
	 * Enforce strong passwords when an administrator account is
	 * created or its password is changed in wp-admin.
	 *
	 * @param WP_Error $errors Validation errors object.
	 * @param bool     $update Whether an existing user is being updated.
	 * @param object   $user   User object being saved.
	 * @return void
	 */
	public function validate_admin_password( $errors, $update, $user ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundBeforeLastUsed -- Update flag is part of the hook signature.
		if ( ! $this->enabled( 'hardening_strong_admin_passwords' ) || ! $this->target_is_admin( $user ) ) {
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Core verifies the nonce before edit_user() fires this hook. Password fields are read only to validate strength, never stored or logged.
		$password = isset( $_POST['pass1'] ) ? (string) wp_unslash( $_POST['pass1'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords must not be sanitised; strength is checked on the raw value.
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( '' === $password ) {
			return; // No password change.
		}

		$this->add_password_error( $errors, $password );
	}

	/**
	 * Enforce the rule on self-registration only when new users
	 * would become administrators (default role misconfiguration).
	 *
	 * @param string   $sanitized_user_login Submitted username (unused).
	 * @param string   $user_email           Submitted email (unused).
	 * @param WP_Error $errors               Validation errors object.
	 * @return void
	 */
	public function validate_registration_password( $sanitized_user_login, $user_email, $errors ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundBeforeLastUsed -- Username/email are part of the register_post signature.
		if ( ! $this->enabled( 'hardening_strong_admin_passwords' ) ) {
			return;
		}

		if ( 'administrator' !== get_option( 'default_role' ) ) {
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Registration form handling is core's; password read only to validate strength, never stored or logged.
		$password = isset( $_POST['user_pass'] ) ? (string) wp_unslash( $_POST['user_pass'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords must not be sanitised; strength is checked on the raw value.
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( '' !== $password ) {
			$this->add_password_error( $errors, $password );
		}
	}

	/**
	 * Whether the account being saved is (or will become) an administrator.
	 *
	 * @param object $user User object being saved.
	 * @return bool
	 */
	private function target_is_admin( $user ) {
		if ( is_object( $user ) && ! empty( $user->roles ) && is_array( $user->roles ) ) {
			if ( in_array( 'administrator', $user->roles, true ) ) {
				return true;
			}
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Core verifies the nonce before edit_user() fires the validation hook.
		$role = isset( $_POST['role'] ) ? sanitize_key( wp_unslash( $_POST['role'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		return 'administrator' === $role;
	}

	/**
	 * Add a clear strength error when the password fails the rule.
	 *
	 * @param WP_Error $errors   Validation errors object.
	 * @param string   $password Candidate password.
	 * @return void
	 */
	private function add_password_error( $errors, $password ) {
		$failures = self::password_failures( $password );

		if ( ! empty( $failures ) && is_object( $errors ) && method_exists( $errors, 'add' ) ) {
			$errors->add(
				'abss_weak_admin_password',
				sprintf(
					/* translators: %s: comma-separated list of missing password requirements. */
					__( 'Administrator passwords must include %s. Use a password manager to generate one.', 'ab-security-shield' ),
					implode( ', ', $failures )
				)
			);
		}
	}

	// ------------------------------------------------------------------
	// Security headers.
	// ------------------------------------------------------------------

	/**
	 * Whether the CSP emergency bypass constant is set.
	 *
	 * Recovery path: if an enforcing policy breaks the site
	 * (including wp-admin, when admin enforcement was opted
	 * into), define ABSS_DISABLE_CSP as true in wp-config.php
	 * to stop sending any CSP header, then fix the policy in
	 * settings and remove the constant.
	 *
	 * @return bool
	 */
	public static function csp_is_bypassed() {
		return defined( 'ABSS_DISABLE_CSP' ) && ABSS_DISABLE_CSP;
	}

	/**
	 * Validate/normalise an admin-supplied CSP policy.
	 *
	 * All whitespace runs (including CR/LF, so header
	 * injection is impossible) collapse to single spaces.
	 * Control characters, non-ASCII bytes and values over
	 * the length cap are rejected (empty string). Directive
	 * names are not allowlisted: unknown directives are
	 * ignored by browsers, and future directives must keep
	 * working.
	 *
	 * @param string $policy Raw policy.
	 * @return string Normalised policy, or '' when invalid.
	 */
	public static function sanitize_csp_policy( $policy ) {
		$policy = self::normalize_header_value( (string) $policy, self::CSP_POLICY_MAX_LENGTH );

		if ( '' === $policy ) {
			return '';
		}

		// Must look like directives: at least one
		// "name value" or bare-name directive separated
		// by semicolons, names in kebab-case.
		foreach ( explode( ';', $policy ) as $directive ) {
			$directive = trim( $directive );
			if ( '' === $directive ) {
				continue;
			}
			if ( 1 !== preg_match( '/^[a-z][a-z0-9-]*(\s+\S+)*$/', $directive ) ) {
				return '';
			}
		}

		return $policy;
	}

	/**
	 * Validate/normalise a custom Permissions-Policy value.
	 *
	 * Grammar: comma-separated name=(allowlist) items,
	 * where allowlist tokens are *, self, src or a quoted
	 * https origin. Anything else is rejected (empty
	 * string, meaning no header is sent).
	 *
	 * @param string $value Raw value.
	 * @return string Normalised value, or '' when invalid.
	 */
	public static function sanitize_permissions_policy( $value ) {
		$value = self::normalize_header_value( (string) $value, self::PERMISSIONS_POLICY_MAX_LENGTH );

		if ( '' === $value ) {
			return '';
		}

		$items = array();
		foreach ( explode( ',', $value ) as $item ) {
			$item = trim( $item );
			if ( 1 !== preg_match( '/^([a-z][a-z0-9-]*)=\(([^)]*)\)$/', $item, $matches ) ) {
				return '';
			}
			$tokens = '' === trim( $matches[2] ) ? array() : preg_split( '/\s+/', trim( $matches[2] ) );
			foreach ( $tokens as $token ) {
				if ( ! in_array( $token, array( '*', 'self', 'src' ), true )
					&& 1 !== preg_match( '#^"https://[A-Za-z0-9.-]+(:\d+)?"$#', $token ) ) {
					return '';
				}
			}
			$items[] = $matches[1] . '=(' . implode( ' ', $tokens ) . ')';
		}

		return implode( ', ', $items );
	}

	/**
	 * Collapse whitespace and reject unsafe header bytes.
	 *
	 * @param string $value      Raw value.
	 * @param int    $max_length Length cap in characters.
	 * @return string Normalised value, or '' when invalid.
	 */
	private static function normalize_header_value( $value, $max_length ) {
		// Printable ASCII only: no controls, no DEL, no
		// non-ASCII. Whitespace (space, tab, CR, LF) is
		// collapsed below, so it is allowed here.
		if ( 1 === preg_match( '/[^\x09\x0A\x0D\x20-\x7E]/', $value ) ) {
			return '';
		}

		$collapsed = preg_replace( '/\s+/', ' ', $value );
		$value     = trim( null !== $collapsed ? $collapsed : '' );

		if ( strlen( $value ) > $max_length ) {
			return '';
		}

		return $value;
	}

	/**
	 * Headers this plugin wants to send, from current settings.
	 *
	 * Permissions-Policy and Cross-Origin-Opener-Policy are
	 * part of the security-headers master toggle. CSP is
	 * independent of it (as the old report-only toggle was).
	 *
	 * CSP enforce applies to the front end only by default:
	 * wp-admin and the login page receive the same policy as
	 * report-only (visible in the console, blocks nothing),
	 * because an enforcing policy that breaks wp-admin can
	 * lock the owner out of the settings needed to fix it.
	 * The hardening_csp_enforce_admin toggle opts admin and
	 * login into enforcement too; ABSS_DISABLE_CSP in
	 * wp-config.php is the recovery bypass either way.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @param string              $context  'frontend', 'admin' or 'login'.
	 * @param bool                $is_https Whether this request is HTTPS.
	 * @return array<string,string> Header name => value.
	 */
	public static function headers_to_send( array $settings, $context = 'frontend', $is_https = false ) {
		$headers = array();

		if ( ! empty( $settings['hardening_security_headers'] ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
			$headers['Referrer-Policy']        = 'strict-origin-when-cross-origin';

			if ( isset( $settings['hardening_frame_options'] ) && 'sameorigin' === $settings['hardening_frame_options'] ) {
				$headers['X-Frame-Options'] = 'SAMEORIGIN';
			} elseif ( isset( $settings['hardening_frame_options'] ) && 'deny' === $settings['hardening_frame_options'] ) {
				$headers['X-Frame-Options'] = 'DENY';
			}

			$permissions_policy = isset( $settings['hardening_permissions_policy'] )
				? (string) $settings['hardening_permissions_policy']
				: 'conservative';
			if ( 'conservative' === $permissions_policy ) {
				$headers['Permissions-Policy'] = self::PERMISSIONS_POLICY_CONSERVATIVE;
			} elseif ( 'custom' === $permissions_policy ) {
				// Re-validate at send time: stored values
				// could have been tampered with in the DB.
				$custom = isset( $settings['hardening_permissions_policy_custom'] )
					? self::sanitize_permissions_policy( (string) $settings['hardening_permissions_policy_custom'] )
					: '';
				if ( '' !== $custom ) {
					$headers['Permissions-Policy'] = $custom;
				}
			}

			$coop = isset( $settings['hardening_coop'] ) ? (string) $settings['hardening_coop'] : 'off';
			if ( in_array( $coop, array( 'same-origin', 'same-origin-allow-popups', 'unsafe-none' ), true ) ) {
				$headers['Cross-Origin-Opener-Policy'] = $coop;
			}
		}

		// HSTS: independent of the security-headers master
		// toggle (like CSP), HTTPS only — browsers ignore it
		// over HTTP anyway, and sending it there only creates
		// a false sense of coverage. Preload is emitted only
		// when the preload-list requirements are actually met
		// (max-age >= 1 year and includeSubDomains); claiming
		// preload without them is invalid.
		if ( $is_https && ! empty( $settings['hsts_enabled'] ) ) {
			$max_age = isset( $settings['hsts_max_age'] ) && is_numeric( $settings['hsts_max_age'] )
				? max( 0, min( 63072000, (int) $settings['hsts_max_age'] ) )
				: 31536000;
			$hsts    = 'max-age=' . $max_age;
			if ( ! empty( $settings['hsts_include_subdomains'] ) ) {
				$hsts .= '; includeSubDomains';
				if ( ! empty( $settings['hsts_preload'] ) && $max_age >= 31536000 ) {
					$hsts .= '; preload';
				}
			}
			$headers['Strict-Transport-Security'] = $hsts;
		}

		$csp_mode = isset( $settings['hardening_csp_mode'] )
			? (string) $settings['hardening_csp_mode']
			: ( ! empty( $settings['hardening_csp_report_only'] ) ? 'report-only' : 'off' );

		if ( ! self::csp_is_bypassed() && in_array( $csp_mode, array( 'report-only', 'enforce' ), true ) ) {
			$policy = isset( $settings['hardening_csp_policy'] )
				? self::sanitize_csp_policy( (string) $settings['hardening_csp_policy'] )
				: '';
			if ( '' === $policy ) {
				$policy = self::STARTER_CSP_POLICY;
			}

			$enforce_here = 'enforce' === $csp_mode
				&& ( 'frontend' === $context || ! empty( $settings['hardening_csp_enforce_admin'] ) );

			/*
			 * Report-only blocks nothing and has no report
			 * endpoint, so violations appear only in the
			 * browser console — use them to learn what an
			 * enforcing policy would break before enforcing.
			 */
			$headers[ $enforce_here ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only' ] = $policy;
		}

		return $headers;
	}

	/**
	 * Remove headers that are already present, so the plugin never
	 * duplicates a header set by the server or another plugin.
	 *
	 * @param array<string,string> $headers        Desired headers.
	 * @param string[]             $existing_lines Raw headers_list() lines.
	 * @return array<string,string>
	 */
	public static function filter_new_headers( array $headers, array $existing_lines ) {
		$existing = array();

		foreach ( $existing_lines as $line ) {
			$parts = explode( ':', (string) $line, 2 );
			if ( count( $parts ) === 2 ) {
				$existing[] = strtolower( trim( $parts[0] ) );
			}
		}

		foreach ( array_keys( $headers ) as $name ) {
			if ( in_array( strtolower( $name ), $existing, true ) ) {
				unset( $headers[ $name ] );
			}
		}

		return $headers;
	}

	/**
	 * Send security headers once per request.
	 *
	 * @return void
	 */
	public function send_security_headers() {
		if ( $this->headers_sent ) {
			return;
		}

		// With an injected sender (tests) there are no real headers.
		if ( null === $this->header_sender && headers_sent() ) {
			return;
		}

		$settings = Settings::all();

		// HSTS keys may not be known to the settings sanitiser
		// yet; fall back to the raw stored values (validated
		// in headers_to_send()) until they are.
		$raw = get_option( Settings::OPTION_NAME, array() );
		if ( is_array( $raw ) ) {
			foreach ( array( 'hsts_enabled', 'hsts_max_age', 'hsts_include_subdomains', 'hsts_preload' ) as $key ) {
				if ( ! array_key_exists( $key, $settings ) && array_key_exists( $key, $raw ) ) {
					$settings[ $key ] = $raw[ $key ];
				}
			}
		}

		$is_https = function_exists( 'is_ssl' ) && is_ssl();

		$headers = self::filter_new_headers(
			self::headers_to_send( $settings, self::request_context(), $is_https ),
			headers_list()
		);

		foreach ( $headers as $name => $value ) {
			$this->send_header( $name . ': ' . $value );
		}

		$this->headers_sent = true;
	}

	/**
	 * Which surface this request belongs to, for CSP
	 * enforce scoping. wp-login.php is not an admin screen
	 * (is_admin() is false there), so it is detected by
	 * page name; admin-ajax counts as admin.
	 *
	 * @return string 'frontend', 'admin' or 'login'.
	 */
	public static function request_context() {
		if ( is_admin() ) {
			return 'admin';
		}

		global $pagenow;

		return 'wp-login.php' === $pagenow ? 'login' : 'frontend';
	}

	/**
	 * Send one header line (injectable for tests).
	 *
	 * @param string $line Full header line.
	 * @return void
	 */
	private function send_header( $line ) {
		if ( null !== $this->header_sender ) {
			call_user_func( $this->header_sender, $line );
			return;
		}

		header( $line );
	}

	// ------------------------------------------------------------------
	// XML-RPC, file editor, application passwords.
	// ------------------------------------------------------------------

	/**
	 * XML-RPC mode: 'default', 'disable_pingback' or
	 * 'disable_all'.
	 *
	 * Compatibility: the legacy hardening_disable_xmlrpc
	 * toggle still means disable_all. An explicit
	 * disable_pingback/disable_all mode wins; 'default' with
	 * the legacy toggle on stays disable_all, so upgrading
	 * can never silently re-enable XML-RPC. Settings
	 * integration should keep the two in sync on save.
	 *
	 * @return string
	 */
	public function xmlrpc_mode() {
		$mode = WafRateLimit::setting( 'xmlrpc_mode', 'default' );
		$mode = is_string( $mode ) ? sanitize_key( $mode ) : 'default';

		if ( in_array( $mode, array( 'disable_pingback', 'disable_all' ), true ) ) {
			return $mode;
		}

		return $this->enabled( 'hardening_disable_xmlrpc' ) ? 'disable_all' : 'default';
	}

	/**
	 * Disable XML-RPC authentication in disable_all mode.
	 * Pingback-only mode keeps authenticated methods working
	 * (Jetpack, mobile apps) while removing the pingback
	 * amplification surface.
	 *
	 * @param bool $enabled Whether XML-RPC is enabled.
	 * @return bool
	 */
	public function filter_xmlrpc_enabled( $enabled ) {
		return 'disable_all' === $this->xmlrpc_mode() ? false : $enabled;
	}

	/**
	 * XML-RPC methods for the current mode: none in
	 * disable_all, pingback methods removed in
	 * disable_pingback, untouched otherwise.
	 *
	 * @param array<string,mixed> $methods XML-RPC methods.
	 * @return array<string,mixed>
	 */
	public function filter_xmlrpc_methods( $methods ) {
		$mode = $this->xmlrpc_mode();

		if ( 'disable_all' === $mode ) {
			return array();
		}

		if ( 'disable_pingback' === $mode && is_array( $methods ) ) {
			unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		}

		return $methods;
	}

	/**
	 * File editor state, stated honestly for the UI/readme.
	 *
	 * @param bool $setting_on       Toggle value.
	 * @param bool $constant_defined Whether DISALLOW_FILE_EDIT is defined.
	 * @param bool $constant_value   Its value when defined.
	 * @return string One of: disabled_by_constant, blocked_by_constant,
	 *                disabled_by_plugin, enabled.
	 */
	public static function file_editor_state( $setting_on, $constant_defined, $constant_value ) {
		if ( $constant_defined ) {
			return $constant_value ? 'disabled_by_constant' : 'blocked_by_constant';
		}

		return $setting_on ? 'disabled_by_plugin' : 'enabled';
	}

	/**
	 * Remove editor menu items when the toggle is on. The constant
	 * defined in register() does the real blocking; this keeps the
	 * admin menu honest even if the constant was pre-defined false.
	 *
	 * @return void
	 */
	public function maybe_remove_editor_menus() {
		if ( ! $this->enabled( 'hardening_disable_file_editor' ) ) {
			return;
		}

		remove_submenu_page( 'themes.php', 'theme-editor.php' );
		remove_submenu_page( 'plugins.php', 'plugin-editor.php' );
	}

	/**
	 * Disable application passwords when the toggle is on.
	 *
	 * @param bool $available Whether application passwords are available.
	 * @return bool
	 */
	public function filter_app_passwords_available( $available ) {
		return $this->enabled( 'hardening_disable_app_passwords' ) ? false : $available;
	}

	// ------------------------------------------------------------------
	// HSTS warnings, sensitive files, directory browsing.
	// ------------------------------------------------------------------

	/**
	 * Warnings about an HSTS configuration, for the settings UI.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @param bool                $is_https Whether the site is served over HTTPS.
	 * @return string[]
	 */
	public static function hsts_warnings( array $settings, $is_https ) {
		$warnings = array();

		if ( empty( $settings['hsts_enabled'] ) ) {
			return $warnings;
		}

		if ( ! $is_https ) {
			$warnings[] = __( 'HSTS is enabled but this site is not served over HTTPS, so the header will not be sent. Enable HTTPS (with a valid certificate) first.', 'ab-security-shield' );
		}

		$max_age = isset( $settings['hsts_max_age'] ) && is_numeric( $settings['hsts_max_age'] )
			? (int) $settings['hsts_max_age'] : 31536000;

		if ( 0 === $max_age ) {
			$warnings[] = __( 'HSTS max-age is 0, which tells browsers to forget the policy. That removes HSTS protection instead of adding it.', 'ab-security-shield' );
		} elseif ( $max_age < 86400 ) {
			$warnings[] = __( 'HSTS max-age is under a day, so protection lapses quickly between visits. Start short while testing, then raise it to a year.', 'ab-security-shield' );
		}

		if ( ! empty( $settings['hsts_include_subdomains'] ) ) {
			$warnings[] = __( 'includeSubDomains forces HTTPS on every subdomain. Any subdomain without a valid certificate (mail, staging, legacy tools) will become unreachable in browsers that have seen this header.', 'ab-security-shield' );
		}

		if ( ! empty( $settings['hsts_preload'] ) ) {
			if ( empty( $settings['hsts_include_subdomains'] ) || $max_age < 31536000 ) {
				$warnings[] = __( 'Preload requires includeSubDomains and a max-age of at least one year, so the preload directive will not be sent until both are set.', 'ab-security-shield' );
			} else {
				$warnings[] = __( 'Preload is effectively permanent: once the domain is on browser preload lists, removing it takes months. Only enable it when HTTPS is certain for the domain and all subdomains, and submit the domain at hstspreload.org to complete it.', 'ab-security-shield' );
			}
		}

		return $warnings;
	}

	/**
	 * Whether a request path targets a sensitive file that
	 * must never be served: wp-config (and backups), .env,
	 * .git/.svn internals, .htaccess, debug.log, SQL dumps.
	 *
	 * Anchored to real file names at a path-segment boundary,
	 * so a blog slug like /blog/fix-wp-config-php-errors/ or
	 * a search for "wp-config.php" does not match.
	 *
	 * @param string $path Lowercased request path.
	 * @return bool
	 */
	public static function is_sensitive_file_request( $path ) {
		$path = strtolower( (string) $path );

		return 1 === preg_match(
			'#(?:^|/)(?:wp-config\.php(?:\.\w+)?|wp-config\.bak|\.env(?:\.\w+)?|\.htaccess|\.user\.ini|debug\.log|[^/]+\.sql(?:\.gz)?)$#',
			$path
		) || 1 === preg_match( '#(?:^|/)\.(?:git|svn|hg)(?:/|$)#', $path );
	}

	/**
	 * Block sensitive-file requests that reach WordPress
	 * (pretty-permalink routing). Requests the web server
	 * serves as static files never load WordPress, so a
	 * plugin cannot stop those — the server must deny them;
	 * sensitive_files_status() reports what exists so the
	 * owner can check. Toggle: hardening_block_sensitive_files
	 * (default on).
	 *
	 * @return void
	 */
	public function maybe_block_sensitive_file() {
		if ( ! (bool) WafRateLimit::setting( 'hardening_block_sensitive_files', true ) ) {
			return;
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Path is matched against fixed sensitive-file patterns only; never output.
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		$path = wp_parse_url( $uri, PHP_URL_PATH );

		if ( is_string( $path ) && self::is_sensitive_file_request( urldecode( $path ) ) ) {
			wp_die(
				esc_html__( 'Not found.', 'ab-security-shield' ),
				esc_html__( 'Not Found', 'ab-security-shield' ),
				array( 'response' => 404 )
			);
		}
	}

	/**
	 * Sensitive-file status for the admin UI: which sensitive
	 * files exist under the site root and whether the WAF /
	 * hardening path check would block a request for them.
	 * File contents are never read.
	 *
	 * @param string|null $root Site root; null uses ABSPATH.
	 * @return array<string,array{exists:bool,blocked_by_plugin:bool,note:string}>
	 */
	public static function sensitive_files_status( $root = null ) {
		$root = null === $root ? ABSPATH : $root;
		$root = rtrim( (string) $root, '/\\' ) . '/';

		$files = array(
			'wp-config.php'        => 'WordPress configuration with database credentials. It must exist, but must never be downloadable; the server should deny it and ideally it lives one level above the web root.',
			'.env'                 => 'Environment file, often holding secrets. It should not be in the web root at all.',
			'.git'                 => 'Git repository directory. Deploy without it, or deny access at the server.',
			'.htaccess'            => 'Apache configuration. Normal on Apache; the server should never serve it as a download.',
			'wp-content/debug.log' => 'Debug log, can contain paths and errors. Disable WP_DEBUG_LOG in production or move the log outside the web root.',
		);

		$status = array();
		foreach ( $files as $relative => $note ) {
			$status[ $relative ] = array(
				'exists'            => file_exists( $root . $relative ),
				'blocked_by_plugin' => self::is_sensitive_file_request( '/' . $relative ),
				'note'              => $note,
			);
		}

		return $status;
	}

	/**
	 * Directory-browsing check: whether key directories
	 * contain an index file, which prevents a directory
	 * listing on servers with autoindex enabled.
	 *
	 * Honest limit: PHP cannot reliably detect whether the
	 * server would actually list a directory (that depends
	 * on server configuration), so this reports the index
	 * file mitigation only. The server should also have
	 * autoindex off (Apache: Options -Indexes).
	 *
	 * @param array<string,string>|null $dirs Label => directory; null uses site dirs.
	 * @return array<string,array{directory:string,index_file:string|null,protected:bool}>
	 */
	public static function check_directory_browsing( $dirs = null ) {
		if ( null === $dirs ) {
			$dirs = array(
				'site_root'  => ABSPATH,
				'wp_content' => defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content',
				'plugins'    => defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : ABSPATH . 'wp-content/plugins',
				'themes'     => ABSPATH . 'wp-content/themes',
				'uploads'    => ABSPATH . 'wp-content/uploads',
			);

			if ( function_exists( 'wp_upload_dir' ) ) {
				$uploads = wp_upload_dir( null, false );
				if ( is_array( $uploads ) && ! empty( $uploads['basedir'] ) ) {
					$dirs['uploads'] = $uploads['basedir'];
				}
			}
		}

		$result = array();
		foreach ( $dirs as $label => $directory ) {
			$directory  = rtrim( (string) $directory, '/\\' ) . '/';
			$index_file = null;
			foreach ( array( 'index.php', 'index.html', 'index.htm' ) as $candidate ) {
				if ( file_exists( $directory . $candidate ) ) {
					$index_file = $candidate;
					break;
				}
			}
			$result[ (string) $label ] = array(
				'directory'  => $directory,
				'index_file' => $index_file,
				'protected'  => null !== $index_file,
			);
		}

		return $result;
	}
}
