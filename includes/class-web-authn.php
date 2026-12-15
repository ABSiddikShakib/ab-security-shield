<?php
/**
 * WebAuthn passkeys as a second factor.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * WebAuthn passkeys as a second factor.
 *
 * Scope decision: a passkey SATISFIES the two-factor check
 * after the password; it is not a passwordless login. The
 * login form still asks for username + password (core checks
 * the password, LoginProtection lockouts/CAPTCHA apply as
 * usual), and the passkey ceremony produces a single-use,
 * two-minute "verified" token bound to the account, which
 * the authenticate filter consumes atomically. Usernameless
 * (discoverable-credential-only) login is deliberately not
 * offered: password + passkey means a stolen passkey device
 * or a stolen password alone is not enough.
 *
 * Ceremony flow (login): the browser asks for assertion
 * options for the typed username, runs
 * navigator.credentials.get(), and posts the assertion back.
 * Options for unknown usernames / accounts without passkeys
 * carry deterministic fake credential IDs padded to the same
 * list size, so the response does not reveal whether the
 * account exists or how many passkeys it has. The challenge
 * is stored server-side (table, owner-bound, five minutes,
 * consumed by one atomic UPDATE) — never trusted from the
 * client beyond matching the issued value inside
 * clientDataJSON.
 *
 * Attestation: 'none' is requested. 'packed' self-attestation
 * (signature by the credential key itself, no x5c chain) is
 * also verified when an authenticator sends it. Packed with
 * an x5c certificate chain and the tpm / android-key /
 * android-safetynet / apple / fido-u2f formats are rejected:
 * verifying certificate chains to vendor roots is out of
 * scope for this plugin, and with attestation 'none'
 * browsers do not send them. COSE algorithms: ES256 (-7,
 * P-256) and RS256 (-257). EdDSA (-8) is not offered.
 *
 * Verification checks, both ceremonies: clientData type,
 * challenge (constant-time), origin exactly equal to the
 * site origin derived from home_url(), crossOrigin not set,
 * rpIdHash equal to SHA-256 of the RP ID (the home_url host),
 * user-presence flag set. User verification is requested as
 * 'preferred', not required: the password already proved
 * knowledge, the passkey proves possession; requiring UV
 * would lock out security keys without a PIN/biometric.
 * Sign-count regression (both counts non-zero and the new
 * one not greater) is treated as a cloned authenticator:
 * the assertion is rejected and an event is logged.
 * Authenticators that always report zero (most platform
 * passkeys) skip the check; challenge single-use still
 * prevents replay.
 *
 * Registration and deletion require the current password as
 * step-up authentication, so a stolen session alone cannot
 * add an attacker's passkey (which would survive a password
 * change) or remove the owner's. Adding or removing a
 * credential destroys the user's other sessions. An
 * administrator resetting another user's two-factor removes
 * all of that user's passkeys (see TwoFactorProfile).
 *
 * Passkeys need a secure context: HTTPS, or localhost for
 * development. On a plain-HTTP site the feature refuses to
 * issue ceremonies and the profile screen says why, instead
 * of showing a button browsers will reject.
 *
 * Storage: wp_abss_webauthn_credentials (one row per
 * credential; credential ID stored base64url plus its
 * SHA-256 hash under a unique key, public key as PEM) and
 * wp_abss_webauthn_challenges (register/assert challenges
 * and verified tokens, token stored only as SHA-256).
 */

use Throwable;
use WP_Error;
use WP_User;


/**
 * WebAuthn passkey registration and assertion verification.
 */
class WebAuthn {

	/**
	 * Schema version option for the WebAuthn tables.
	 */
	const DB_VERSION_OPTION = 'abss_webauthn_db_version';

	/**
	 * Current schema version.
	 */
	const DB_VERSION = 1;

	/**
	 * Challenge lifetime in seconds.
	 */
	const CHALLENGE_TTL = 300;

	/**
	 * Verified-token lifetime in seconds (assertion done,
	 * password form not yet submitted).
	 */
	const VERIFIED_TTL = 120;

	/**
	 * Maximum passkeys per user. Also the padded size of
	 * every assertion allowCredentials list.
	 */
	const MAX_CREDENTIALS = 8;

	/**
	 * COSE algorithm identifiers offered.
	 */
	const ALG_ES256 = -7;
	const ALG_RS256 = -257;

	/**
	 * Transports an authenticator may report.
	 *
	 * @var string[]
	 */
	const TRANSPORTS = array( 'usb', 'nfc', 'ble', 'internal', 'hybrid', 'smart-card' );

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Random-bytes callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $random_bytes;

	/**
	 * Site URL override (tests). Null derives from home_url().
	 *
	 * @var string|null
	 */
	private $site_url;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock        Optional clock for tests.
	 * @param callable|null $random_bytes Optional random source for tests.
	 * @param string|null   $site_url     Optional site URL override for tests.
	 */
	public function __construct( $clock = null, $random_bytes = null, $site_url = null ) {
		$this->clock        = $clock;
		$this->random_bytes = $random_bytes;
		$this->site_url     = $site_url;
	}

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function register() {
		self::ensure_tables_if_needed();

		add_action( 'wp_ajax_abss_passkey_register_options', array( $this, 'ajax_register_options' ) );
		add_action( 'wp_ajax_abss_passkey_register_verify', array( $this, 'ajax_register_verify' ) );
		add_action( 'wp_ajax_abss_passkey_assert_options', array( $this, 'ajax_assert_options' ) );
		add_action( 'wp_ajax_nopriv_abss_passkey_assert_options', array( $this, 'ajax_assert_options' ) );
		add_action( 'wp_ajax_abss_passkey_assert_verify', array( $this, 'ajax_assert_verify' ) );
		add_action( 'wp_ajax_nopriv_abss_passkey_assert_verify', array( $this, 'ajax_assert_verify' ) );

		add_action( 'deleted_user', array( $this, 'cleanup_deleted_user' ) );
		// After the 2FA field (10), before CAPTCHA layers (30/40).
		add_action( 'login_form', array( $this, 'render_login_button' ), 20 );
		add_action( 'woocommerce_login_form', array( $this, 'render_login_button' ), 20 );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_script' ) );
		add_action( 'wp_enqueue_scripts', array( $this, 'maybe_enqueue_frontend_script' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'maybe_enqueue_profile_script' ) );
	}

	/**
	 * Whether passkeys are switched on site-wide.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'passkeys_enabled', false );
	}

	/**
	 * RP ID: the host of the site URL. Passkeys are bound
	 * to this host (and usable on its subdomains by the
	 * browser, though this plugin only accepts assertions
	 * whose origin is exactly the site origin).
	 *
	 * @return string Lowercase host, or empty when unknown.
	 */
	public function rp_id() {
		$host = wp_parse_url( $this->site_url(), PHP_URL_HOST );
		return is_string( $host ) ? strtolower( trim( $host, '[]' ) ) : '';
	}

	/**
	 * Expected clientData origin: scheme://host[:port] of
	 * the site URL, exactly as browsers serialise it
	 * (default ports omitted).
	 *
	 * @return string Origin, or empty when unknown.
	 */
	public function expected_origin() {
		$parts = wp_parse_url( $this->site_url() );

		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return '';
		}

		$scheme = strtolower( $parts['scheme'] );
		$host   = strtolower( $parts['host'] );
		$origin = $scheme . '://' . $host;

		if ( ! empty( $parts['port'] )
			&& ! ( 'https' === $scheme && 443 === (int) $parts['port'] )
			&& ! ( 'http' === $scheme && 80 === (int) $parts['port'] ) ) {
			$origin .= ':' . (int) $parts['port'];
		}

		return $origin;
	}

	/**
	 * Whether WebAuthn can run here: HTTPS, or a loopback
	 * host (browsers treat localhost as a secure context).
	 *
	 * @return bool
	 */
	public function is_secure_context() {
		$scheme = wp_parse_url( $this->site_url(), PHP_URL_SCHEME );
		$host   = $this->rp_id();

		if ( 'https' === strtolower( (string) $scheme ) ) {
			return '' !== $host;
		}

		return in_array( $host, array( 'localhost', '127.0.0.1', '::1' ), true );
	}

	/**
	 * Site URL ceremonies are bound to.
	 *
	 * @return string
	 */
	private function site_url() {
		if ( null !== $this->site_url ) {
			return $this->site_url;
		}

		return function_exists( 'home_url' ) ? (string) home_url( '/' ) : '';
	}

	// ------------------------------------------------------------------
	// Tables.
	// ------------------------------------------------------------------

	/**
	 * Credentials table name.
	 *
	 * @return string
	 */
	public static function credentials_table() {
		global $wpdb;

		return $wpdb->prefix . 'abss_webauthn_credentials';
	}

	/**
	 * Challenges table name.
	 *
	 * @return string
	 */
	public static function challenges_table() {
		global $wpdb;

		return $wpdb->prefix . 'abss_webauthn_challenges';
	}

	/**
	 * Create the tables when the schema version is behind.
	 * Migration-safe: runs on activation, plugin load and
	 * lazily before first use; one option read when current.
	 *
	 * @return void
	 */
	public static function ensure_tables_if_needed() {
		if ( (int) get_option( self::DB_VERSION_OPTION, 0 ) >= self::DB_VERSION ) {
			return;
		}

		self::create_tables();
		update_option( self::DB_VERSION_OPTION, self::DB_VERSION, false );
	}

	/**
	 * Create both tables via dbDelta.
	 *
	 * The credential_id_hash column is unique across all users: one
	 * authenticator credential can belong to exactly one
	 * account, and the unique key is what makes concurrent
	 * registration of the same credential race-safe.
	 * token_hash is the challenges primary key for the same
	 * reason (atomic consume by affected rows).
	 *
	 * @return void
	 */
	public static function create_tables() {
		global $wpdb;

		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return;
		}

		if ( ! function_exists( 'dbDelta' ) && defined( 'ABSPATH' )
			&& file_exists( ABSPATH . 'wp-admin/includes/upgrade.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		}

		if ( ! function_exists( 'dbDelta' ) ) {
			return;
		}

		$charset     = $wpdb->get_charset_collate();
		$credentials = self::credentials_table();
		$challenges  = self::challenges_table();

		$sql = "CREATE TABLE {$credentials} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			user_id bigint(20) unsigned NOT NULL,
			credential_id_hash char(64) NOT NULL,
			credential_id varchar(2048) NOT NULL,
			public_key_pem text NOT NULL,
			cose_alg int(11) NOT NULL DEFAULT 0,
			sign_count bigint(20) unsigned NOT NULL DEFAULT 0,
			transports varchar(191) NOT NULL DEFAULT '',
			label varchar(191) NOT NULL DEFAULT '',
			user_handle varchar(191) NOT NULL DEFAULT '',
			created_at bigint(20) unsigned NOT NULL DEFAULT 0,
			last_used_at bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			UNIQUE KEY credential_id_hash (credential_id_hash),
			KEY user_id (user_id)
		) {$charset};";

		dbDelta( $sql );

		$sql = "CREATE TABLE {$challenges} (
			token_hash char(64) NOT NULL,
			purpose varchar(20) NOT NULL,
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			challenge varchar(191) NOT NULL DEFAULT '',
			expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
			consumed tinyint(1) NOT NULL DEFAULT 0,
			created_at bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (token_hash),
			KEY expires_at (expires_at),
			KEY user_purpose (user_id, purpose)
		) {$charset};";

		dbDelta( $sql );
	}

	// ------------------------------------------------------------------
	// Credential storage.
	// ------------------------------------------------------------------

	/**
	 * A user's credentials, oldest first, bounded.
	 *
	 * @param int $user_id User ID.
	 * @return array<int,object> Rows (no public key needed by callers
	 *                           other than verification, which reads
	 *                           its own row).
	 */
	public function credentials_for_user( $user_id ) {
		global $wpdb;

		self::ensure_tables_if_needed();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared, bounded.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, user_id, credential_id, cose_alg, sign_count, transports, label, created_at, last_used_at FROM %i WHERE user_id = %d ORDER BY created_at ASC, id ASC LIMIT %d',
				self::credentials_table(),
				(int) $user_id,
				self::MAX_CREDENTIALS
			)
		);

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * How many passkeys a user has.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public function credential_count( $user_id ) {
		global $wpdb;

		self::ensure_tables_if_needed();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE user_id = %d',
				self::credentials_table(),
				(int) $user_id
			)
		);

		return (int) $count;
	}

	/**
	 * Delete one credential, owner-scoped. Destroys the
	 * user's other sessions and logs the removal.
	 *
	 * @param int $user_id       Owner user ID.
	 * @param int $credential_id Credential row ID.
	 * @return bool Whether a row was deleted.
	 */
	public function delete_credential( $user_id, $credential_id ) {
		global $wpdb;

		self::ensure_tables_if_needed();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; values bound by $wpdb->delete(), owner-scoped.
		$deleted = $wpdb->delete(
			self::credentials_table(),
			array(
				'id'      => (int) $credential_id,
				'user_id' => (int) $user_id,
			),
			array( '%d', '%d' )
		);

		if ( false === $deleted || $deleted < 1 ) {
			return false;
		}

		$this->log_event( 'passkey_removed', (int) $user_id );
		$this->invalidate_sessions( (int) $user_id );

		return true;
	}

	/**
	 * Delete every credential for a user (administrator
	 * reset path). Destroys the user's other sessions
	 * (all of them when an administrator acts).
	 *
	 * @param int $user_id User ID.
	 * @return int Rows deleted.
	 */
	public function delete_all_credentials( $user_id ) {
		global $wpdb;

		self::ensure_tables_if_needed();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; values bound by $wpdb->delete(), owner-scoped.
		$deleted = $wpdb->delete(
			self::credentials_table(),
			array( 'user_id' => (int) $user_id ),
			array( '%d' )
		);

		$deleted = false === $deleted ? 0 : (int) $deleted;

		if ( $deleted > 0 ) {
			$this->log_event( 'passkey_removed', (int) $user_id );
			$this->invalidate_sessions( (int) $user_id );
		}

		return $deleted;
	}

	/**
	 * Remove a deleted user's credentials and challenges.
	 * Core deletes usermeta on user deletion, but custom
	 * tables are this plugin's responsibility; orphaned
	 * credential rows would otherwise outlive the account.
	 *
	 * @param int $user_id Deleted user ID.
	 * @return void
	 */
	public function cleanup_deleted_user( $user_id ) {
		global $wpdb;

		self::ensure_tables_if_needed();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; values bound by $wpdb->delete(), owner-scoped.
		$wpdb->delete( self::credentials_table(), array( 'user_id' => (int) $user_id ), array( '%d' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; values bound by $wpdb->delete(), owner-scoped.
		$wpdb->delete( self::challenges_table(), array( 'user_id' => (int) $user_id ), array( '%d' ) );
	}

	/**
	 * Opaque, stable user handle for registration. Derived
	 * from the user ID and site salts so it reveals neither
	 * the ID nor the username to authenticators, and stays
	 * the same across registrations for one account.
	 *
	 * @param int $user_id User ID.
	 * @return string Raw 32 bytes.
	 */
	public function user_handle( $user_id ) {
		return hash_hmac(
			'sha256',
			'abss-webauthn-user|' . (int) $user_id,
			wp_salt( 'auth' ) . '|' . wp_salt( 'secure_auth' ),
			true
		);
	}

	// ------------------------------------------------------------------
	// Registration ceremony.
	// ------------------------------------------------------------------

	/**
	 * Registration options for a logged-in user, plus the
	 * challenge token the verify step must present. The
	 * caller (AJAX handler) has already checked capability,
	 * nonce and the current password.
	 *
	 * @param WP_User $user User registering a passkey.
	 * @return array|WP_Error Options for navigator.credentials.create().
	 */
	public function registration_options( $user ) {
		if ( ! $this->is_enabled() ) {
			return new WP_Error( 'abss_passkey_disabled', __( 'Passkeys are not enabled on this site.', 'ab-security-shield' ) );
		}

		if ( ! $this->is_secure_context() ) {
			return new WP_Error( 'abss_passkey_insecure', __( 'Passkeys require HTTPS (or localhost). This site URL is not a secure context, so browsers will not offer passkeys here.', 'ab-security-shield' ) );
		}

		if ( $this->credential_count( $user->ID ) >= self::MAX_CREDENTIALS ) {
			return new WP_Error( 'abss_passkey_limit', __( 'You have reached the maximum number of passkeys for this account. Remove one before adding another.', 'ab-security-shield' ) );
		}

		$issued = $this->issue_challenge( 'register', (int) $user->ID );

		if ( null === $issued ) {
			return new WP_Error( 'abss_passkey_unavailable', __( 'Passkey registration is temporarily unavailable. Please try again.', 'ab-security-shield' ) );
		}

		$exclude = array();
		foreach ( $this->credentials_for_user( $user->ID ) as $credential ) {
			$exclude[] = array(
				'type'       => 'public-key',
				'id'         => (string) $credential->credential_id,
				'transports' => self::split_transports( (string) $credential->transports ),
			);
		}

		$site_name = trim( (string) get_bloginfo( 'name' ) );

		return array(
			'challenge_token'        => $issued['token'],
			'challenge'              => self::base64url_encode( $issued['challenge'] ),
			'rp'                     => array(
				'id'   => $this->rp_id(),
				'name' => '' !== $site_name ? $site_name : $this->rp_id(),
			),
			'user'                   => array(
				'id'          => self::base64url_encode( $this->user_handle( $user->ID ) ),
				'name'        => (string) $user->user_login,
				'displayName' => isset( $user->display_name ) && '' !== (string) $user->display_name
					? (string) $user->display_name : (string) $user->user_login,
			),
			'pubKeyCredParams'       => array(
				array(
					'type' => 'public-key',
					'alg'  => self::ALG_ES256,
				),
				array(
					'type' => 'public-key',
					'alg'  => self::ALG_RS256,
				),
			),
			'timeout'                => self::CHALLENGE_TTL * 1000,
			'attestation'            => 'none',
			'authenticatorSelection' => array(
				'residentKey'      => 'preferred',
				'userVerification' => 'preferred',
			),
			'excludeCredentials'     => $exclude,
		);
	}

	/**
	 * Verify a registration response and store the credential.
	 *
	 * @param int    $user_id        Registering user (challenge owner).
	 * @param string $token          Challenge token from options.
	 * @param array  $response       Raw fields: client_data_json (string),
	 *                               attestation_object (bytes),
	 *                               transports (string[]).
	 * @param string $label          User-supplied label.
	 * @return array|WP_Error {credential_id:int, recovery_codes:string[]|null}
	 *                        Recovery codes are issued (and returned once)
	 *                        when this is the user's first second factor
	 *                        and none exist yet.
	 */
	public function verify_registration( $user_id, $token, array $response, $label ) {
		global $wpdb;

		$user_id = (int) $user_id;

		if ( ! $this->is_enabled() || ! $this->is_secure_context() ) {
			return new WP_Error( 'abss_passkey_disabled', __( 'Passkeys are not available on this site.', 'ab-security-shield' ) );
		}

		$challenge = $this->consume_challenge( $token, 'register', $user_id );

		if ( null === $challenge ) {
			return new WP_Error( 'abss_passkey_challenge', __( 'This passkey request has expired or was already used. Please try again.', 'ab-security-shield' ) );
		}

		$client_data = isset( $response['client_data_json'] ) ? (string) $response['client_data_json'] : '';

		if ( ! $this->verify_client_data( $client_data, 'webauthn.create', $challenge ) ) {
			return new WP_Error( 'abss_passkey_client_data', __( 'Passkey registration could not be verified.', 'ab-security-shield' ) );
		}

		$attestation_object = isset( $response['attestation_object'] ) ? (string) $response['attestation_object'] : '';
		$decoded            = Cbor::decode( $attestation_object );

		if ( ! $decoded['ok'] || ! is_array( $decoded['value'] ) ) {
			return new WP_Error( 'abss_passkey_attestation', __( 'Passkey registration could not be verified.', 'ab-security-shield' ) );
		}

		$attestation = $decoded['value'];

		foreach ( array_keys( $attestation ) as $key ) {
			if ( ! in_array( $key, array( 'fmt', 'attStmt', 'authData' ), true ) ) {
				return new WP_Error( 'abss_passkey_attestation', __( 'Passkey registration could not be verified.', 'ab-security-shield' ) );
			}
		}

		$format    = isset( $attestation['fmt'] ) && is_string( $attestation['fmt'] ) ? $attestation['fmt'] : '';
		$statement = isset( $attestation['attStmt'] ) && is_array( $attestation['attStmt'] ) ? $attestation['attStmt'] : null;
		$auth_data = isset( $attestation['authData'] ) && is_string( $attestation['authData'] ) ? $attestation['authData'] : '';

		if ( null === $statement || '' === $auth_data ) {
			return new WP_Error( 'abss_passkey_attestation', __( 'Passkey registration could not be verified.', 'ab-security-shield' ) );
		}

		$parsed = $this->parse_authenticator_data( $auth_data, true );

		if ( null === $parsed ) {
			return new WP_Error( 'abss_passkey_auth_data', __( 'Passkey registration could not be verified.', 'ab-security-shield' ) );
		}

		$key = self::parse_cose_key( $parsed['cose_key'] );

		if ( null === $key ) {
			return new WP_Error( 'abss_passkey_key', __( 'This passkey type is not supported. Use a passkey or security key that supports ES256 or RS256.', 'ab-security-shield' ) );
		}

		if ( ! $this->verify_attestation_statement( $format, $statement, $auth_data, $client_data, $key ) ) {
			return new WP_Error( 'abss_passkey_attestation', __( 'Passkey registration could not be verified.', 'ab-security-shield' ) );
		}

		if ( $this->credential_count( $user_id ) >= self::MAX_CREDENTIALS ) {
			return new WP_Error( 'abss_passkey_limit', __( 'You have reached the maximum number of passkeys for this account. Remove one before adding another.', 'ab-security-shield' ) );
		}

		$label      = substr( sanitize_text_field( (string) $label ), 0, 100 );
		$transports = self::sanitize_transports(
			isset( $response['transports'] ) && is_array( $response['transports'] ) ? $response['transports'] : array()
		);

		self::ensure_tables_if_needed();

		// Duplicate-key failure is an expected outcome here
		// (atomic claim/race), not an error to display/log.
		$abss_suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert(). Unique credential hash makes a duplicate/concurrent registration fail here.
		$inserted = $wpdb->insert(
			self::credentials_table(),
			array(
				'user_id'            => $user_id,
				'credential_id_hash' => hash( 'sha256', $parsed['credential_id'] ),
				'credential_id'      => self::base64url_encode( $parsed['credential_id'] ),
				'public_key_pem'     => $key['pem'],
				'cose_alg'           => $key['alg'],
				'sign_count'         => $parsed['sign_count'],
				'transports'         => implode( ',', $transports ),
				'label'              => '' !== $label ? $label : __( 'Passkey', 'ab-security-shield' ),
				'user_handle'        => self::base64url_encode( $this->user_handle( $user_id ) ),
				'created_at'         => $this->now(),
				'last_used_at'       => 0,
			),
			array( '%d', '%s', '%s', '%s', '%d', '%d', '%s', '%s', '%s', '%d', '%d' )
		);
		$wpdb->suppress_errors( $abss_suppress );

		if ( false === $inserted ) {
			return new WP_Error( 'abss_passkey_duplicate', __( 'This passkey is already registered, or could not be saved. If it belongs to another account, remove it there first.', 'ab-security-shield' ) );
		}

		$credential_row_id = isset( $wpdb->insert_id ) ? (int) $wpdb->insert_id : 0;

		$this->log_event( 'passkey_registered', $user_id );

		// First second factor with no recovery codes yet:
		// issue a set so a lost passkey is not a lockout.
		// They are shown once by the profile screen.
		$recovery_codes = null;
		try {
			$recovery_codes = ( new TwoFactor( $this->clock ) )->issue_recovery_codes_if_none( $user_id );
		} catch ( Throwable $e ) {
			$recovery_codes = null;
		}

		$this->invalidate_sessions( $user_id );

		return array(
			'credential_id'  => $credential_row_id,
			'recovery_codes' => $recovery_codes,
		);
	}

	/**
	 * Verify the attestation statement for the formats this
	 * plugin accepts: 'none' (empty statement) and 'packed'
	 * self-attestation (signature by the credential key, no
	 * certificate chain). Everything else is rejected.
	 *
	 * @param string $format      Attestation format.
	 * @param array  $statement   attStmt map.
	 * @param string $auth_data   Raw authenticator data.
	 * @param string $client_data Raw clientDataJSON.
	 * @param array  $key         Parsed COSE key {pem, alg}.
	 * @return bool
	 */
	private function verify_attestation_statement( $format, array $statement, $auth_data, $client_data, array $key ) {
		if ( 'none' === $format ) {
			return array() === $statement;
		}

		if ( 'packed' !== $format ) {
			return false;
		}

		// Certificate-chain attestation is out of scope (see
		// file header); only self-attestation is verified.
		if ( isset( $statement['x5c'] ) || isset( $statement['ecdaaKeyId'] ) ) {
			return false;
		}

		$alg       = isset( $statement['alg'] ) && is_int( $statement['alg'] ) ? $statement['alg'] : null;
		$signature = isset( $statement['sig'] ) && is_string( $statement['sig'] ) ? $statement['sig'] : '';

		if ( null === $alg || $alg !== $key['alg'] || '' === $signature ) {
			return false;
		}

		return self::verify_signature(
			$key['pem'],
			$auth_data . hash( 'sha256', $client_data, true ),
			$signature
		);
	}

	// ------------------------------------------------------------------
	// Assertion ceremony (login second factor).
	// ------------------------------------------------------------------

	/**
	 * Assertion options for a typed username. Unknown
	 * usernames and accounts without passkeys get the same
	 * response shape with deterministic fake credential IDs,
	 * padded to MAX_CREDENTIALS entries either way, so the
	 * endpoint reveals neither account existence nor how
	 * many passkeys an account has.
	 *
	 * @param string $username Submitted username or email.
	 * @return array|WP_Error Options for navigator.credentials.get().
	 */
	public function assertion_options( $username ) {
		if ( ! $this->is_enabled() ) {
			return new WP_Error( 'abss_passkey_disabled', __( 'Passkeys are not enabled on this site.', 'ab-security-shield' ) );
		}

		if ( ! $this->is_secure_context() ) {
			return new WP_Error( 'abss_passkey_insecure', __( 'Passkeys require HTTPS (or localhost).', 'ab-security-shield' ) );
		}

		if ( ! $this->throttle_ok() ) {
			return new WP_Error( 'abss_passkey_throttled', __( 'Too many passkey attempts. Please wait and try again, or enter a two-factor code.', 'ab-security-shield' ) );
		}

		$user    = $this->resolve_user( $username );
		$user_id = $user ? (int) $user->ID : 0;

		// A locked-out pair/IP gets no ceremony: the passkey
		// must not become a way around login lockouts. The
		// error is the same generic shape either way.
		if ( $user_id > 0 && $this->login_locked( $user ) ) {
			return new WP_Error( 'abss_passkey_locked', __( 'Too many failed login attempts. Please try again later.', 'ab-security-shield' ) );
		}

		$issued = $this->issue_challenge( 'assert', $user_id );

		if ( null === $issued ) {
			return new WP_Error( 'abss_passkey_unavailable', __( 'Passkey sign-in is temporarily unavailable. Please enter a two-factor code instead.', 'ab-security-shield' ) );
		}

		$allow = array();
		if ( $user_id > 0 ) {
			foreach ( $this->credentials_for_user( $user_id ) as $credential ) {
				$allow[] = array(
					'type'       => 'public-key',
					'id'         => (string) $credential->credential_id,
					'transports' => self::split_transports( (string) $credential->transports ),
				);
			}
		}

		// Pad with deterministic fakes to a fixed size.
		$seed = strtolower( trim( (string) $username ) );
		for ( $i = count( $allow ); $i < self::MAX_CREDENTIALS; $i++ ) {
			$allow[] = array(
				'type'       => 'public-key',
				'id'         => self::base64url_encode(
					hash_hmac( 'sha256', 'abss-fake-credential|' . $seed . '|' . $i, wp_salt( 'auth' ), true )
				),
				'transports' => array( 'internal', 'hybrid' ),
			);
		}

		return array(
			'challenge_token'  => $issued['token'],
			'challenge'        => self::base64url_encode( $issued['challenge'] ),
			'rpId'             => $this->rp_id(),
			'timeout'          => self::CHALLENGE_TTL * 1000,
			'userVerification' => 'preferred',
			'allowCredentials' => $allow,
		);
	}

	/**
	 * Verify an assertion. On success returns a single-use
	 * verified token bound to the account; the login form
	 * submits it with the password and TwoFactor consumes
	 * it in the authenticate filter.
	 *
	 * Failures for a real account count toward login
	 * lockouts exactly like a wrong two-factor code.
	 *
	 * @param string $token    Challenge token from options.
	 * @param array  $response Raw fields: credential_id (bytes),
	 *                         client_data_json (string),
	 *                         authenticator_data (bytes),
	 *                         signature (bytes),
	 *                         user_handle (bytes, optional).
	 * @return array|WP_Error {user_id:int, verified_token:string}
	 */
	public function verify_assertion( $token, array $response ) {
		global $wpdb;

		if ( ! $this->is_enabled() || ! $this->is_secure_context() ) {
			return new WP_Error( 'abss_passkey_disabled', __( 'Passkeys are not available on this site.', 'ab-security-shield' ) );
		}

		$row = $this->consume_challenge_row( $token, 'assert' );

		if ( null === $row ) {
			return new WP_Error( 'abss_passkey_challenge', __( 'This passkey request has expired or was already used. Please try again.', 'ab-security-shield' ) );
		}

		$user_id   = (int) $row->user_id;
		$challenge = self::base64url_decode( (string) $row->challenge );

		$fail = function () use ( $user_id ) {
			if ( $user_id > 0 ) {
				$this->count_assertion_failure( $user_id );
			}
			return new WP_Error( 'abss_passkey_assertion', __( 'Passkey verification failed. Please try again, or enter a two-factor code.', 'ab-security-shield' ) );
		};

		if ( $user_id <= 0 || null === $challenge ) {
			return $fail();
		}

		$client_data = isset( $response['client_data_json'] ) ? (string) $response['client_data_json'] : '';

		if ( ! $this->verify_client_data( $client_data, 'webauthn.get', $challenge ) ) {
			return $fail();
		}

		$credential_id = isset( $response['credential_id'] ) ? (string) $response['credential_id'] : '';

		if ( '' === $credential_id || strlen( $credential_id ) > 1023 ) {
			return $fail();
		}

		self::ensure_tables_if_needed();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$credential = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT id, user_id, credential_id, public_key_pem, cose_alg, sign_count, user_handle FROM %i WHERE credential_id_hash = %s',
				self::credentials_table(),
				hash( 'sha256', $credential_id )
			)
		);

		// The credential must belong to the account the
		// challenge was issued for, and the stored ID must
		// match byte-for-byte (hash lookup alone is not the
		// comparison).
		if ( ! $credential || (int) $credential->user_id !== $user_id
			|| ! hash_equals( (string) $credential->credential_id, self::base64url_encode( $credential_id ) ) ) {
			return $fail();
		}

		// When the authenticator returns a user handle it
		// must be this account's handle.
		$user_handle = isset( $response['user_handle'] ) ? (string) $response['user_handle'] : '';
		if ( '' !== $user_handle
			&& ! hash_equals( (string) $credential->user_handle, self::base64url_encode( $user_handle ) ) ) {
			return $fail();
		}

		$auth_data = isset( $response['authenticator_data'] ) ? (string) $response['authenticator_data'] : '';
		$parsed    = $this->parse_authenticator_data( $auth_data, false );

		if ( null === $parsed ) {
			return $fail();
		}

		$signature = isset( $response['signature'] ) ? (string) $response['signature'] : '';

		if ( '' === $signature || strlen( $signature ) > 2048
			|| ! self::verify_signature(
				(string) $credential->public_key_pem,
				$auth_data . hash( 'sha256', $client_data, true ),
				$signature
			) ) {
			return $fail();
		}

		// Sign-count clone detection. Zero means the
		// authenticator does not support counters (most
		// platform passkeys); only last-used moves then.
		if ( $parsed['sign_count'] > 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared atomic guard, affected rows decide.
			$updated = $wpdb->query(
				$wpdb->prepare(
					'UPDATE %i SET sign_count = %d, last_used_at = %d WHERE id = %d AND sign_count < %d',
					self::credentials_table(),
					$parsed['sign_count'],
					$this->now(),
					(int) $credential->id,
					$parsed['sign_count']
				)
			);

			if ( false === $updated || (int) $updated < 1 ) {
				if ( (int) $credential->sign_count > 0 ) {
					$this->log_event( 'passkey_clone_suspected', $user_id );
				}
				return $fail();
			}
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$wpdb->query(
				$wpdb->prepare(
					'UPDATE %i SET last_used_at = %d WHERE id = %d',
					self::credentials_table(),
					$this->now(),
					(int) $credential->id
				)
			);
		}

		$verified = $this->issue_verified_token( $user_id );

		if ( null === $verified ) {
			return new WP_Error( 'abss_passkey_unavailable', __( 'Passkey sign-in is temporarily unavailable. Please enter a two-factor code instead.', 'ab-security-shield' ) );
		}

		return array(
			'user_id'        => $user_id,
			'verified_token' => $verified,
		);
	}

	/**
	 * Consume a verified token for an account, atomically.
	 * Called from TwoFactor::verify_login() after core has
	 * verified the password.
	 *
	 * @param string $token   Token from the login form.
	 * @param int    $user_id Account the password authenticated.
	 * @return bool Whether this request consumed the token.
	 */
	public function consume_verified_token( $token, $user_id ) {
		global $wpdb;

		$token = (string) $token;

		if ( '' === $token || strlen( $token ) > 128 || (int) $user_id <= 0 ) {
			return false;
		}

		self::ensure_tables_if_needed();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared atomic consume, affected rows decide.
		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET consumed = 1 WHERE token_hash = %s AND purpose = %s AND user_id = %d AND consumed = 0 AND expires_at >= %d',
				self::challenges_table(),
				hash( 'sha256', $token ),
				'verified',
				(int) $user_id,
				$this->now()
			)
		);

		return false !== $updated && (int) $updated >= 1;
	}

	// ------------------------------------------------------------------
	// Challenge / token storage.
	// ------------------------------------------------------------------

	/**
	 * Issue a challenge row. The client receives a random
	 * token (only its SHA-256 is stored) and the challenge
	 * bytes to hand to the authenticator.
	 *
	 * @param string $purpose 'register' or 'assert'.
	 * @param int    $user_id Owner account (0 = unknown username).
	 * @return array{token:string,challenge:string}|null
	 */
	private function issue_challenge( $purpose, $user_id ) {
		global $wpdb;

		try {
			$token     = bin2hex( $this->secure_random_bytes( 32 ) );
			$challenge = $this->secure_random_bytes( 32 );
		} catch ( Throwable $e ) {
			return null;
		}

		self::ensure_tables_if_needed();
		$this->cleanup_expired_challenges();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
		$inserted = $wpdb->insert(
			self::challenges_table(),
			array(
				'token_hash' => hash( 'sha256', $token ),
				'purpose'    => $purpose,
				'user_id'    => (int) $user_id,
				'challenge'  => self::base64url_encode( $challenge ),
				'expires_at' => $this->now() + self::CHALLENGE_TTL,
				'consumed'   => 0,
				'created_at' => $this->now(),
			),
			array( '%s', '%s', '%d', '%s', '%d', '%d', '%d' )
		);

		if ( false === $inserted ) {
			return null;
		}

		return array(
			'token'     => $token,
			'challenge' => $challenge,
		);
	}

	/**
	 * Issue a verified token after a successful assertion.
	 *
	 * @param int $user_id Account that proved possession.
	 * @return string|null Token for the login form, or null.
	 */
	private function issue_verified_token( $user_id ) {
		global $wpdb;

		try {
			$token = bin2hex( $this->secure_random_bytes( 32 ) );
		} catch ( Throwable $e ) {
			return null;
		}

		self::ensure_tables_if_needed();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
		$inserted = $wpdb->insert(
			self::challenges_table(),
			array(
				'token_hash' => hash( 'sha256', $token ),
				'purpose'    => 'verified',
				'user_id'    => (int) $user_id,
				'challenge'  => '',
				'expires_at' => $this->now() + self::VERIFIED_TTL,
				'consumed'   => 0,
				'created_at' => $this->now(),
			),
			array( '%s', '%s', '%d', '%s', '%d', '%d', '%d' )
		);

		return false === $inserted ? null : $token;
	}

	/**
	 * Consume a challenge atomically and return its bytes.
	 * Owner-bound: the row must belong to $user_id.
	 *
	 * @param string $token   Client-presented token.
	 * @param string $purpose Expected purpose.
	 * @param int    $user_id Expected owner.
	 * @return string|null Challenge bytes, or null.
	 */
	private function consume_challenge( $token, $purpose, $user_id ) {
		$row = $this->consume_challenge_row( $token, $purpose, $user_id );

		if ( null === $row ) {
			return null;
		}

		return self::base64url_decode( (string) $row->challenge );
	}

	/**
	 * Consume a challenge row atomically: one UPDATE guarded
	 * by consumed = 0 and expiry, so two concurrent verify
	 * requests with the same token cannot both proceed.
	 * The row is read first (for its challenge/user), but
	 * only the request whose UPDATE affects the row wins.
	 *
	 * @param string   $token   Client-presented token.
	 * @param string   $purpose Expected purpose.
	 * @param int|null $user_id Expected owner, or null for any
	 *                          (assertion: the row names the account).
	 * @return object|null The consumed row, or null.
	 */
	private function consume_challenge_row( $token, $purpose, $user_id = null ) {
		global $wpdb;

		$token = (string) $token;

		if ( '' === $token || strlen( $token ) > 128 ) {
			return null;
		}

		self::ensure_tables_if_needed();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT token_hash, purpose, user_id, challenge, expires_at, consumed FROM %i WHERE token_hash = %s AND purpose = %s',
				self::challenges_table(),
				hash( 'sha256', $token ),
				$purpose
			)
		);

		if ( ! $row || 0 !== (int) $row->consumed
			|| (int) $row->expires_at < $this->now()
			|| ( null !== $user_id && (int) $row->user_id !== (int) $user_id ) ) {
			return null;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared atomic consume, affected rows decide.
		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET consumed = 1 WHERE token_hash = %s AND purpose = %s AND consumed = 0 AND expires_at >= %d',
				self::challenges_table(),
				hash( 'sha256', $token ),
				$purpose,
				$this->now()
			)
		);

		if ( false === $updated || (int) $updated < 1 ) {
			return null;
		}

		return $row;
	}

	/**
	 * Delete expired challenge/token rows in a bounded batch.
	 * Runs on issue so the table cannot grow without limit
	 * from the unauthenticated assertion endpoint.
	 *
	 * @return void
	 */
	private function cleanup_expired_challenges() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared, bounded.
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE expires_at < %d LIMIT 500',
				self::challenges_table(),
				$this->now()
			)
		);
	}

	/**
	 * Per-IP throttle for unauthenticated ceremony issuance:
	 * 60 options requests per 10 minutes. Transient
	 * read-modify-write is acceptable here — this bounds
	 * abuse, it is not an authentication decision.
	 *
	 * @return bool Whether issuance may proceed.
	 */
	private function throttle_ok() {
		$ip = ClientIp::current_ip();

		if ( '' === $ip ) {
			return true;
		}

		$key    = 'abss_pk_throttle_' . hash( 'sha256', $ip );
		$stored = get_transient( $key );
		$now    = $this->now();

		if ( ! is_array( $stored ) || ! isset( $stored['count'], $stored['window'] )
			|| $now - (int) $stored['window'] >= 600 ) {
			set_transient(
				$key,
				array(
					'count'  => 1,
					'window' => $now,
				),
				600
			);
			return true;
		}

		if ( (int) $stored['count'] >= 60 ) {
			return false;
		}

		$stored['count'] = (int) $stored['count'] + 1;
		set_transient( $key, $stored, 600 );

		return true;
	}

	// ------------------------------------------------------------------
	// Parsing and cryptography.
	// ------------------------------------------------------------------

	/**
	 * Verify clientDataJSON: ceremony type, issued challenge
	 * (constant-time) and exact site origin.
	 *
	 * @param string $client_data Raw clientDataJSON.
	 * @param string $type        Expected type.
	 * @param string $challenge   Issued challenge bytes.
	 * @return bool
	 */
	private function verify_client_data( $client_data, $type, $challenge ) {
		if ( '' === $client_data || strlen( $client_data ) > 8192 ) {
			return false;
		}

		$decoded = json_decode( $client_data, true );

		if ( ! is_array( $decoded )
			|| ! isset( $decoded['type'], $decoded['challenge'], $decoded['origin'] )
			|| ! is_string( $decoded['type'] )
			|| ! is_string( $decoded['challenge'] )
			|| ! is_string( $decoded['origin'] ) ) {
			return false;
		}

		if ( $type !== $decoded['type'] ) {
			return false;
		}

		// This plugin never runs ceremonies inside a
		// cross-origin iframe.
		if ( isset( $decoded['crossOrigin'] ) && true === $decoded['crossOrigin'] ) {
			return false;
		}

		$presented = self::base64url_decode( $decoded['challenge'] );

		if ( null === $presented || ! hash_equals( (string) $challenge, $presented ) ) {
			return false;
		}

		return hash_equals( $this->expected_origin(), $decoded['origin'] );
	}

	/**
	 * Parse and validate authenticator data.
	 *
	 * Layout: rpIdHash (32) | flags (1) | signCount (4 BE) |
	 * [attested credential data] | [extensions CBOR].
	 * User presence is required; user verification is
	 * reported but not required (see file header).
	 *
	 * @param string $auth_data       Raw authenticator data.
	 * @param bool   $expect_attested Registration (attested data
	 *                                required) vs assertion (must
	 *                                not be present).
	 * @return array|null {flags, user_verified, sign_count,
	 *                    credential_id, cose_key} or null.
	 */
	private function parse_authenticator_data( $auth_data, $expect_attested ) {
		$length = strlen( (string) $auth_data );

		if ( $length < 37 || $length > 16384 ) {
			return null;
		}

		$rp_id_hash = substr( $auth_data, 0, 32 );

		if ( ! hash_equals( hash( 'sha256', $this->rp_id(), true ), $rp_id_hash ) ) {
			return null;
		}

		$flags = ord( $auth_data[32] );

		// User presence (bit 0) is mandatory in both ceremonies.
		if ( 0 === ( $flags & 0x01 ) ) {
			return null;
		}

		$has_attested  = 0 !== ( $flags & 0x40 );
		$has_extension = 0 !== ( $flags & 0x80 );
		$sign_count    = unpack( 'N', substr( $auth_data, 33, 4 ) );
		$sign_count    = isset( $sign_count[1] ) ? (int) $sign_count[1] : 0;
		$offset        = 37;
		$credential_id = '';
		$cose_key      = null;

		if ( $expect_attested !== $has_attested ) {
			return null;
		}

		if ( $has_attested ) {
			// AAGUID (16) + credential ID length (2 BE) + ID + COSE key.
			if ( $length < $offset + 18 ) {
				return null;
			}

			$id_length = unpack( 'n', substr( $auth_data, $offset + 16, 2 ) );
			$id_length = isset( $id_length[1] ) ? (int) $id_length[1] : 0;
			$offset   += 18;

			if ( $id_length < 1 || $id_length > 1023
				|| $length < $offset + $id_length ) {
				return null;
			}

			$credential_id = substr( $auth_data, $offset, $id_length );
			$offset       += $id_length;

			$decoded = Cbor::decode_prefix( substr( $auth_data, $offset ) );

			if ( ! $decoded['ok'] || ! is_array( $decoded['value'] ) ) {
				return null;
			}

			$cose_key = $decoded['value'];
			$offset  += $decoded['consumed'];
		}

		if ( $has_extension ) {
			// Extensions are parsed (bounded) and ignored:
			// this plugin requests none, so none may change
			// the meaning of the ceremony.
			$decoded = Cbor::decode_prefix( substr( $auth_data, $offset ) );

			if ( ! $decoded['ok'] || ! is_array( $decoded['value'] ) ) {
				return null;
			}

			$offset += $decoded['consumed'];
		}

		if ( $offset !== $length ) {
			return null;
		}

		return array(
			'flags'         => $flags,
			'user_verified' => 0 !== ( $flags & 0x04 ),
			'sign_count'    => $sign_count,
			'credential_id' => $credential_id,
			'cose_key'      => $cose_key,
		);
	}

	/**
	 * Turn a COSE public key map into a PEM SubjectPublicKeyInfo.
	 *
	 * ES256: kty 2 (EC2), alg -7, crv 1 (P-256), x/y 32 bytes.
	 * RS256: kty 3 (RSA), alg -257, n 256-512 bytes, e odd
	 * and at least 3. The built PEM must parse as a public
	 * key of the expected type in OpenSSL (which also
	 * rejects EC points that are not on the curve).
	 *
	 * @param mixed $cose Decoded COSE map.
	 * @return array{pem:string,alg:int}|null
	 */
	public static function parse_cose_key( $cose ) {
		if ( ! is_array( $cose )
			|| ! isset( $cose[1], $cose[3], $cose[-1], $cose[-2] )
			|| ! is_int( $cose[1] ) || ! is_int( $cose[3] ) ) {
			return null;
		}

		if ( 2 === $cose[1] && self::ALG_ES256 === $cose[3] ) {
			if ( ! isset( $cose[-3] )
				|| 1 !== $cose[-1]
				|| ! is_string( $cose[-2] ) || 32 !== strlen( $cose[-2] )
				|| ! is_string( $cose[-3] ) || 32 !== strlen( $cose[-3] ) ) {
				return null;
			}

			// Fixed SPKI prefix for EC P-256, then the
			// uncompressed point 0x04 || x || y.
			$der = hex2bin( '3059301306072a8648ce3d020106082a8648ce3d03010703420004' )
				. $cose[-2] . $cose[-3];
			$pem = self::pem_encode( $der );

			return self::pem_is_key_type( $pem, OPENSSL_KEYTYPE_EC )
				? array(
					'pem' => $pem,
					'alg' => self::ALG_ES256,
				)
				: null;
		}

		if ( 3 === $cose[1] && self::ALG_RS256 === $cose[3] ) {
			$modulus  = $cose[-1];
			$exponent = $cose[-2];

			if ( ! is_string( $modulus ) || ! is_string( $exponent ) ) {
				return null;
			}

			// Strip a single leading zero byte some
			// authenticators include; then bound the size
			// (2048-4096 bit modulus, small exponent).
			$modulus  = ltrim( $modulus, "\x00" );
			$exponent = ltrim( $exponent, "\x00" );

			if ( strlen( $modulus ) < 256 || strlen( $modulus ) > 512
				|| strlen( $exponent ) < 1 || strlen( $exponent ) > 8
				|| 0 === ( ord( $modulus[ strlen( $modulus ) - 1 ] ) & 1 )
				|| 0 === ( ord( $exponent[ strlen( $exponent ) - 1 ] ) & 1 )
				|| "\x01" === $exponent ) {
				return null;
			}

			$rsa_public_key = self::der_sequence(
				self::der_integer( $modulus ) . self::der_integer( $exponent )
			);
			$algorithm      = self::der_sequence(
				hex2bin( '06092a864886f70d0101010500' ) // rsaEncryption OID + NULL.
			);
			$der            = self::der_sequence(
				$algorithm . self::der_bit_string( $rsa_public_key )
			);
			$pem            = self::pem_encode( $der );

			return self::pem_is_key_type( $pem, OPENSSL_KEYTYPE_RSA )
				? array(
					'pem' => $pem,
					'alg' => self::ALG_RS256,
				)
				: null;
		}

		return null;
	}

	/**
	 * Verify an ES256/RS256 signature (both are SHA-256
	 * based; ECDSA signatures arrive DER-encoded, RSA is
	 * PKCS#1 v1.5 — exactly what openssl_verify expects).
	 *
	 * @param string $pem       Public key PEM.
	 * @param string $data      Signed data.
	 * @param string $signature Signature bytes.
	 * @return bool
	 */
	public static function verify_signature( $pem, $data, $signature ) {
		if ( ! function_exists( 'openssl_verify' ) || ! function_exists( 'openssl_pkey_get_public' ) ) {
			return false;
		}

		$key = openssl_pkey_get_public( (string) $pem );

		if ( false === $key ) {
			return false;
		}

		return 1 === openssl_verify( (string) $data, (string) $signature, $key, OPENSSL_ALGO_SHA256 );
	}

	/**
	 * Whether a PEM parses as a public key of a given type.
	 *
	 * @param string $pem  Public key PEM.
	 * @param int    $type OPENSSL_KEYTYPE_* constant.
	 * @return bool
	 */
	private static function pem_is_key_type( $pem, $type ) {
		if ( ! function_exists( 'openssl_pkey_get_public' )
			|| ! function_exists( 'openssl_pkey_get_details' ) ) {
			return false;
		}

		$key = openssl_pkey_get_public( $pem );

		if ( false === $key ) {
			return false;
		}

		$details = openssl_pkey_get_details( $key );

		return is_array( $details ) && isset( $details['type'] )
			&& $type === $details['type'];
	}

	/**
	 * PEM-encode DER bytes.
	 *
	 * @param string $der DER bytes.
	 * @return string
	 */
	private static function pem_encode( $der ) {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- PEM encoding of a public key, not obfuscation.
		$encoded = base64_encode( $der );
		return "-----BEGIN PUBLIC KEY-----\n"
			. chunk_split( $encoded, 64, "\n" )
			. "-----END PUBLIC KEY-----\n";
	}

	/**
	 * DER SEQUENCE wrapper.
	 *
	 * @param string $contents Encoded contents.
	 * @return string
	 */
	private static function der_sequence( $contents ) {
		return "\x30" . self::der_length( strlen( $contents ) ) . $contents;
	}

	/**
	 * DER BIT STRING wrapper (no unused bits).
	 *
	 * @param string $contents Encoded contents.
	 * @return string
	 */
	private static function der_bit_string( $contents ) {
		$contents = "\x00" . $contents;
		return "\x03" . self::der_length( strlen( $contents ) ) . $contents;
	}

	/**
	 * DER INTEGER for an unsigned big-endian byte string.
	 *
	 * @param string $bytes Unsigned bytes, no leading zeros.
	 * @return string
	 */
	private static function der_integer( $bytes ) {
		if ( '' === $bytes ) {
			$bytes = "\x00";
		}

		if ( 0 !== ( ord( $bytes[0] ) & 0x80 ) ) {
			$bytes = "\x00" . $bytes;
		}

		return "\x02" . self::der_length( strlen( $bytes ) ) . $bytes;
	}

	/**
	 * DER length encoding (short and long form).
	 *
	 * @param int $length Content length.
	 * @return string
	 */
	private static function der_length( $length ) {
		if ( $length < 128 ) {
			return chr( $length );
		}

		$bytes = '';
		while ( $length > 0 ) {
			$bytes  = chr( $length & 0xff ) . $bytes;
			$length = intdiv( $length, 256 );
		}

		return chr( 0x80 | strlen( $bytes ) ) . $bytes;
	}

	/**
	 * Base64url-encode (RFC 4648, no padding).
	 *
	 * @param string $bytes Raw bytes.
	 * @return string
	 */
	public static function base64url_encode( $bytes ) {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- WebAuthn wire encoding, not obfuscation.
		return rtrim( strtr( base64_encode( (string) $bytes ), '+/', '-_' ), '=' );
	}

	/**
	 * Strict base64url-decode. Padding optional; any other
	 * character, or a length that cannot be valid, fails.
	 *
	 * @param string $encoded Base64url text.
	 * @return string|null Raw bytes, or null.
	 */
	public static function base64url_decode( $encoded ) {
		$encoded = (string) $encoded;

		if ( '' === $encoded || strlen( $encoded ) > 131072
			|| 1 !== preg_match( '/^[A-Za-z0-9_-]+={0,2}$/', $encoded ) ) {
			return null;
		}

		$unpadded = rtrim( $encoded, '=' );

		if ( 1 === strlen( $unpadded ) % 4 ) {
			return null;
		}

		$padded = str_pad( $unpadded, (int) ( ceil( strlen( $unpadded ) / 4 ) * 4 ), '=', STR_PAD_RIGHT );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- WebAuthn wire decoding, strictly validated above.
		$decoded = base64_decode( strtr( $padded, '-_', '+/' ), true );

		return false === $decoded ? null : $decoded;
	}

	/**
	 * Whitelist authenticator transports.
	 *
	 * @param array $transports Raw transport values.
	 * @return string[]
	 */
	public static function sanitize_transports( array $transports ) {
		$clean = array();

		foreach ( $transports as $transport ) {
			if ( is_string( $transport )
				&& in_array( $transport, self::TRANSPORTS, true )
				&& ! in_array( $transport, $clean, true ) ) {
				$clean[] = $transport;
			}
		}

		return $clean;
	}

	/**
	 * Split a stored transports string.
	 *
	 * @param string $stored Comma-separated transports.
	 * @return string[]
	 */
	private static function split_transports( $stored ) {
		return '' === $stored ? array() : self::sanitize_transports( explode( ',', $stored ) );
	}

	// ------------------------------------------------------------------
	// AJAX handlers (capability + nonce; assertion endpoints
	// are unauthenticated by necessity and nonce-checked).
	// ------------------------------------------------------------------

	/**
	 * AJAX: registration options. Logged-in, nonce, and the
	 * current password as step-up authentication.
	 *
	 * @return void
	 */
	public function ajax_register_options() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_send_json_error( array( 'message' => __( 'You must be logged in.', 'ab-security-shield' ) ), 403 );
		}

		if ( ! $this->verify_nonce( 'abss_passkey_register' ) ) {
			wp_send_json_error( array( 'message' => __( 'Security check failed. Reload the page and try again.', 'ab-security-shield' ) ), 403 );
		}

		$user = get_userdata( get_current_user_id() );

		if ( ! $user || ! $this->verify_current_password( $user ) ) {
			wp_send_json_error( array( 'message' => __( 'Enter your current password to add a passkey.', 'ab-security-shield' ) ), 403 );
		}

		$options = $this->registration_options( $user );

		if ( $options instanceof WP_Error ) {
			wp_send_json_error( array( 'message' => $options->get_error_message() ), 400 );
		}

		wp_send_json_success( $options );
	}

	/**
	 * AJAX: verify a registration response. Logged-in and
	 * nonce-checked; the challenge is owner-bound, so the
	 * password step-up at options time covers the ceremony.
	 *
	 * @return void
	 */
	public function ajax_register_verify() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_send_json_error( array( 'message' => __( 'You must be logged in.', 'ab-security-shield' ) ), 403 );
		}

		if ( ! $this->verify_nonce( 'abss_passkey_register' ) ) {
			wp_send_json_error( array( 'message' => __( 'Security check failed. Reload the page and try again.', 'ab-security-shield' ) ), 403 );
		}

		$client_data = $this->posted_base64url( 'client_data_json', 8192 );
		$attestation = $this->posted_base64url( 'attestation_object', 65536 );

		if ( null === $client_data || null === $attestation ) {
			wp_send_json_error( array( 'message' => __( 'Passkey registration could not be verified.', 'ab-security-shield' ) ), 400 );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above.
		$label = isset( $_POST['label'] ) ? sanitize_text_field( wp_unslash( $_POST['label'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above.
		$transports = isset( $_POST['transports'] ) ? sanitize_text_field( wp_unslash( $_POST['transports'] ) ) : '';

		$result = $this->verify_registration(
			get_current_user_id(),
			$this->posted_text( 'challenge_token' ),
			array(
				'client_data_json'   => $client_data,
				'attestation_object' => $attestation,
				'transports'         => '' !== $transports ? explode( ',', $transports ) : array(),
			),
			$label
		);

		if ( $result instanceof WP_Error ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ), 400 );
		}

		wp_send_json_success( $result );
	}

	/**
	 * AJAX (unauthenticated): assertion options for the
	 * typed username. Enumeration-safe; see
	 * assertion_options().
	 *
	 * @return void
	 */
	public function ajax_assert_options() {
		if ( ! $this->verify_nonce( 'abss_passkey_assert' ) ) {
			wp_send_json_error( array( 'message' => __( 'Security check failed. Reload the page and try again.', 'ab-security-shield' ) ), 403 );
		}

		$options = $this->assertion_options( $this->posted_text( 'username' ) );

		if ( $options instanceof WP_Error ) {
			wp_send_json_error( array( 'message' => $options->get_error_message() ), 400 );
		}

		wp_send_json_success( $options );
	}

	/**
	 * AJAX (unauthenticated): verify an assertion and return
	 * the verified token for the login form.
	 *
	 * @return void
	 */
	public function ajax_assert_verify() {
		if ( ! $this->verify_nonce( 'abss_passkey_assert' ) ) {
			wp_send_json_error( array( 'message' => __( 'Security check failed. Reload the page and try again.', 'ab-security-shield' ) ), 403 );
		}

		$credential_id = $this->posted_base64url( 'credential_id', 1023 );
		$client_data   = $this->posted_base64url( 'client_data_json', 8192 );
		$auth_data     = $this->posted_base64url( 'authenticator_data', 16384 );
		$signature     = $this->posted_base64url( 'signature', 2048 );
		$user_handle   = $this->posted_base64url( 'user_handle', 256 );

		if ( null === $credential_id || null === $client_data
			|| null === $auth_data || null === $signature ) {
			wp_send_json_error( array( 'message' => __( 'Passkey verification failed. Please try again, or enter a two-factor code.', 'ab-security-shield' ) ), 400 );
		}

		$result = $this->verify_assertion(
			$this->posted_text( 'challenge_token' ),
			array(
				'credential_id'      => $credential_id,
				'client_data_json'   => $client_data,
				'authenticator_data' => $auth_data,
				'signature'          => $signature,
				'user_handle'        => null === $user_handle ? '' : $user_handle,
			)
		);

		if ( $result instanceof WP_Error ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ), 400 );
		}

		wp_send_json_success( array( 'verified_token' => $result['verified_token'] ) );
	}

	/**
	 * Verify the AJAX nonce from POST.
	 *
	 * @param string $action Nonce action.
	 * @return bool
	 */
	private function verify_nonce( $action ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- This is the nonce verification.
		$nonce = isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';

		return '' !== $nonce && function_exists( 'wp_verify_nonce' )
			&& false !== wp_verify_nonce( $nonce, $action );
	}

	/**
	 * Step-up check: the posted current password must match
	 * the account's password. The value is never logged or
	 * stored, and is not sanitised (passwords may contain
	 * characters a sanitiser would alter).
	 *
	 * @param WP_User $user Current user.
	 * @return bool
	 */
	private function verify_current_password( $user ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified by caller; passwords must not be sanitised.
		$password = isset( $_POST['current_password'] ) ? (string) wp_unslash( $_POST['current_password'] ) : '';

		return '' !== $password && isset( $user->user_pass )
			&& wp_check_password( $password, $user->user_pass, $user->ID );
	}

	/**
	 * Posted text field, sanitised. Callers verify the nonce.
	 *
	 * @param string $field Field name.
	 * @return string
	 */
	private function posted_text( $field ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Callers verify the nonce first.
		return isset( $_POST[ $field ] ) ? sanitize_text_field( wp_unslash( $_POST[ $field ] ) ) : '';
	}

	/**
	 * Posted base64url field decoded to raw bytes, length-capped.
	 *
	 * @param string $field     Field name.
	 * @param int    $max_bytes Maximum decoded length.
	 * @return string|null Raw bytes, or null when absent/invalid.
	 *                     An absent optional field also returns null;
	 *                     callers decide whether that is an error.
	 */
	private function posted_base64url( $field, $max_bytes ) {
		$encoded = $this->posted_text( $field );

		if ( '' === $encoded ) {
			return null;
		}

		$decoded = self::base64url_decode( $encoded );

		if ( null === $decoded || strlen( $decoded ) > $max_bytes ) {
			return null;
		}

		return $decoded;
	}

	// ------------------------------------------------------------------
	// Login-form button and script.
	// ------------------------------------------------------------------

	/**
	 * "Use a passkey" button plus the hidden verified-token
	 * field, on the core and WooCommerce login forms. Shown
	 * to everyone when the feature is on, so it never
	 * reveals who has a passkey. The password is still
	 * required; see the file header.
	 *
	 * @return void
	 */
	public function render_login_button() {
		if ( ! $this->is_enabled() || ! $this->is_secure_context() ) {
			return;
		}
		?>
		<p class="abss-passkey-login">
			<button type="button" class="button abss-passkey-button">
				<?php echo esc_html__( 'Use a passkey instead of a code', 'ab-security-shield' ); ?>
			</button>
			<input type="hidden" name="abss_passkey_token" value="" />
			<span class="abss-passkey-status" role="status" aria-live="polite"></span>
		</p>
		<?php
	}

	/**
	 * Enqueue the passkey script (login screen).
	 *
	 * @return void
	 */
	public function enqueue_script() {
		if ( ! $this->is_enabled() || ! $this->is_secure_context() ) {
			return;
		}

		$this->enqueue_passkey_script();
	}

	/**
	 * Enqueue on WooCommerce account/checkout pages, where
	 * the WooCommerce login form can appear.
	 *
	 * @return void
	 */
	public function maybe_enqueue_frontend_script() {
		if ( ! $this->is_enabled() || ! $this->is_secure_context() ) {
			return;
		}

		$woo_page = ( function_exists( 'is_account_page' ) && is_account_page() )
			|| ( function_exists( 'is_checkout' ) && is_checkout() );

		if ( $woo_page ) {
			$this->enqueue_passkey_script();
		}
	}

	/**
	 * Enqueue on profile screens (registration UI).
	 *
	 * @param string $hook_suffix Current admin page hook.
	 * @return void
	 */
	public function maybe_enqueue_profile_script( $hook_suffix ) {
		if ( ! $this->is_enabled()
			|| ! in_array( $hook_suffix, array( 'profile.php', 'user-edit.php' ), true ) ) {
			return;
		}

		$this->enqueue_passkey_script();
	}

	/**
	 * Enqueue assets/js/passkey.js with its AJAX config.
	 * Vanilla JS, no external libraries.
	 *
	 * @return void
	 */
	private function enqueue_passkey_script() {
		$js_file = ABSS_PLUGIN_DIR . 'assets/js/passkey.js';

		wp_enqueue_script(
			'abss-passkey',
			ABSS_PLUGIN_URL . 'assets/js/passkey.js',
			array(),
			file_exists( $js_file ) ? (string) filemtime( $js_file ) : ABSS_VERSION,
			true
		);

		wp_localize_script(
			'abss-passkey',
			'abssPasskey',
			array(
				'ajaxUrl'       => admin_url( 'admin-ajax.php' ),
				'assertNonce'   => wp_create_nonce( 'abss_passkey_assert' ),
				'registerNonce' => wp_create_nonce( 'abss_passkey_register' ),
				'strings'       => array(
					'unsupported'     => __( 'This browser does not support passkeys. Enter a two-factor code instead.', 'ab-security-shield' ),
					'usernameFirst'   => __( 'Enter your username first, then use your passkey.', 'ab-security-shield' ),
					'waiting'         => __( 'Waiting for your passkey…', 'ab-security-shield' ),
					'verified'        => __( 'Passkey verified. Enter your password and sign in.', 'ab-security-shield' ),
					'completeCaptcha' => __( 'Passkey verified. Complete the CAPTCHA, then sign in.', 'ab-security-shield' ),
					'failed'          => __( 'Passkey verification failed. Please try again, or enter a two-factor code.', 'ab-security-shield' ),
					'passwordFirst'   => __( 'Enter your current password to add a passkey.', 'ab-security-shield' ),
					'added'           => __( 'Passkey added.', 'ab-security-shield' ),
					'recoveryIntro'   => __( 'Save these recovery codes now. Each works once, they will not be shown again, and they are your way back in if you lose your passkey.', 'ab-security-shield' ),
				),
			)
		);
	}

	// ------------------------------------------------------------------
	// Internals.
	// ------------------------------------------------------------------

	/**
	 * Resolve a submitted username/email to an account.
	 *
	 * @param string $username Submitted identifier.
	 * @return WP_User|null
	 */
	private function resolve_user( $username ) {
		$username = trim( (string) $username );

		if ( '' === $username || strlen( $username ) > 191 ) {
			return null;
		}

		$user = false;

		if ( is_email( $username ) ) {
			$user = get_user_by( 'email', $username );
		}

		if ( ! $user ) {
			$user = get_user_by( 'login', $username );
		}

		return $user instanceof WP_User ? $user : null;
	}

	/**
	 * Whether login lockouts currently refuse this account
	 * from this IP (pair or whole-IP lockout).
	 *
	 * @param WP_User $user Account.
	 * @return bool
	 */
	private function login_locked( $user ) {
		$ip = ClientIp::current_ip();

		if ( '' === $ip ) {
			return false;
		}

		$protection = new LoginProtection( $this->clock );

		if ( ! $protection->is_enabled() || $protection->is_allowlisted( $ip ) ) {
			return false;
		}

		return $protection->is_locked( $ip, (string) $user->user_login )
			|| $protection->is_ip_locked( $ip );
	}

	/**
	 * Count a failed assertion toward login lockouts, like a
	 * wrong two-factor code. Never fatal.
	 *
	 * @param int $user_id Account the challenge was issued for.
	 * @return void
	 */
	private function count_assertion_failure( $user_id ) {
		try {
			$user = get_userdata( $user_id );

			if ( $user && isset( $user->user_login ) ) {
				( new LoginProtection( $this->clock ) )->record_failure(
					(string) $user->user_login,
					new WP_Error( 'abss_two_factor_failed', 'Passkey assertion failed.' )
				);
			}
		} catch ( Throwable $e ) {
			return;
		}
	}

	/**
	 * Destroy the user's other sessions after a credential
	 * change. Never fatal.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	private function invalidate_sessions( $user_id ) {
		try {
			( new SessionManager( $this->clock ) )->destroy_other_sessions( (int) $user_id );
		} catch ( Throwable $e ) {
			return;
		}
	}

	/**
	 * Record a passkey event in the activity log. Label and
	 * credential IDs are never logged.
	 *
	 * @param string $event_type Event type key.
	 * @param int    $user_id    User ID.
	 * @return void
	 */
	private function log_event( $event_type, $user_id ) {
		try {
			$user  = get_userdata( $user_id );
			$login = $user ? $user->user_login : (string) $user_id;

			$descriptions = array(
				/* translators: %s: username. */
				'passkey_registered'      => __( 'Passkey added for user %s.', 'ab-security-shield' ),
				/* translators: %s: username. */
				'passkey_removed'         => __( 'Passkey removed for user %s.', 'ab-security-shield' ),
				/* translators: %s: username. */
				'passkey_clone_suspected' => __( 'Possible cloned passkey detected for user %s: the authenticator sign count went backwards. The sign-in was rejected; if this was not a new device, remove the passkey and review sessions.', 'ab-security-shield' ),
			);

			( new ActivityLog( $this->clock ) )->log(
				$event_type,
				sprintf(
					isset( $descriptions[ $event_type ] ) ? $descriptions[ $event_type ] : $event_type,
					$login
				),
				array(
					'user_id'    => (int) $user_id,
					'user_login' => (string) $login,
				)
			);
		} catch ( Throwable $e ) {
			return;
		}
	}

	/**
	 * Cryptographically secure random bytes. Throws when no
	 * secure source is available; callers fail closed.
	 *
	 * @param int $length Number of bytes.
	 * @return string
	 * @throws Throwable When random_bytes() fails.
	 */
	private function secure_random_bytes( $length ) {
		if ( null !== $this->random_bytes ) {
			return call_user_func( $this->random_bytes, $length );
		}

		return random_bytes( $length );
	}

	/**
	 * Current Unix timestamp (injectable clock for tests).
	 *
	 * @return int
	 */
	private function now() {
		return null !== $this->clock ? (int) call_user_func( $this->clock ) : time();
	}
}
