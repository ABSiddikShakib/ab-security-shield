<?php
/**
 * TOTP two-factor authentication (RFC 6238).
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * TOTP two-factor authentication (RFC 6238).
 *
 * Per-user opt-in enrolment from the profile screen. Secrets are
 * encrypted at rest with AES-256-GCM using a key derived from the
 * site salts; recovery codes are stored only as password hashes
 * and each works once. Codes are single-use: the last accepted
 * time step is remembered, so a captured code cannot be replayed
 * inside its validity window.
 *
 * Login flow: the code is entered on the normal login form next
 * to the password and verified in the authenticate filter after
 * core credential checks, so failed codes count toward login
 * lockouts. Authentication that genuinely succeeded via an
 * application password (core fires
 * application_password_did_authenticate) is not challenged:
 * those are separate revocable credentials. The mere presence
 * of a Basic-auth header never exempts anyone — a stolen main
 * password plus a bogus header must still face the code check,
 * and XML-RPC with the main password is rejected for enrolled
 * users (use an application password there instead).
 *
 * A trusted-device cookie (SessionManager) never exempts
 * anyone here either: it suppresses a suspicious-login alert
 * only, and is deliberately not consulted in verify_login().
 *
 * Duplicate user-meta rows (direct DB writes, crashed
 * migrations, imports) are handled defensively: reads use
 * the first row only, writes delete-then-write so exactly
 * one row remains. A second row must never resurrect an old
 * secret or spent recovery codes.
 *
 * WebAuthn/passkeys live in WebAuthn (class-web-authn.php):
 * a passkey satisfies this same second-factor check after
 * the password via a single-use verified token consumed
 * here. A user counts as enrolled with a TOTP secret, a
 * passkey, or both; recovery codes work in all cases.
 *
 * Replay protection storage: the last accepted step lives
 * in the dedicated wp_abss_totp_replay table (user_id
 * primary key), claimed by one guarded UPDATE
 * (last_step < step) with an insert-retry for the first
 * claim, so concurrent reuse of one code cannot both win
 * on MySQL or SQLite. Existing usermeta last-step values
 * are migrated in a bounded batch when the table is
 * created and lazily per user after that (the usermeta
 * value seeds the table row and a code at or below it is
 * refused); the table is authoritative once a row exists.
 * Each successful claim also mirrors the step back to
 * usermeta, purely so a plugin downgrade does not reopen
 * a replay window; if the table itself is unavailable
 * (database error), the previous atomic usermeta claim is
 * the fallback rather than locking every enrolled user
 * out.
 *
 */

use Throwable;
use WP_Error;
use WP_User;


/**
 * TOTP two-factor authentication.
 */
class TwoFactor {

	const META_SECRET        = 'abss_2fa_secret';
	const META_ENABLED       = 'abss_2fa_enabled';
	const META_RECOVERY      = 'abss_2fa_recovery';
	const META_LAST_STEP     = 'abss_2fa_last_step';
	const META_PENDING       = 'abss_2fa_pending_secret';
	const META_PENDING_UNTIL = 'abss_2fa_pending_until';

	/**
	 * Schema version option for the TOTP replay table.
	 */
	const REPLAY_DB_VERSION_OPTION = 'abss_totp_replay_db_version';

	/**
	 * Current replay-table schema version.
	 */
	const REPLAY_DB_VERSION = 1;

	/**
	 * Legacy usermeta rows migrated per table creation;
	 * the rest migrate lazily per user (see claim_last_step()).
	 */
	const REPLAY_MIGRATION_BATCH = 500;

	/**
	 * Pending enrolments expire after 15 minutes.
	 */
	const PENDING_TTL = 900;

	/**
	 * Recovery codes issued per enrolment.
	 */
	const RECOVERY_COUNT = 8;

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Random-bytes callback. Injectable for tests so the
	 * failure path (no weak fallback) can be exercised.
	 *
	 * @var callable|null
	 */
	private $random_bytes;

	/**
	 * User ID authenticated via an application password during
	 * this request, set only by core's
	 * application_password_did_authenticate action.
	 *
	 * @var int
	 */
	private $app_password_user_id = 0;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock        Optional clock for tests.
	 * @param callable|null $random_bytes Optional random source for tests.
	 */
	public function __construct( $clock = null, $random_bytes = null ) {
		$this->clock        = $clock;
		$this->random_bytes = $random_bytes;
	}

	/**
	 * Cryptographically secure random bytes.
	 *
	 * Throws when no secure source is available; callers must
	 * fail closed rather than fall back to predictable values.
	 *
	 * @param int $length Number of bytes.
	 * @return string
	 * @throws \Throwable When random_bytes() fails.
	 */
	private function secure_random_bytes( $length ) {
		if ( null !== $this->random_bytes ) {
			return call_user_func( $this->random_bytes, $length );
		}

		return random_bytes( $length );
	}

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function register() {
		self::ensure_replay_table_if_needed();
		add_filter( 'authenticate', array( $this, 'verify_login' ), 50, 3 );
		add_action( 'deleted_user', array( $this, 'cleanup_deleted_user' ) );
		add_action( 'application_password_did_authenticate', array( $this, 'note_app_password_auth' ) );
		// Login-form order: username/password (core), then 2FA (10), passkey (20), CAPTCHA layers (30/40).
		add_action( 'login_form', array( $this, 'render_login_field' ), 10 );
		add_action( 'woocommerce_login_form', array( $this, 'render_woocommerce_login_field' ), 10 );
		add_action( 'admin_init', array( $this, 'enforce_admin_enrolment' ) );
		add_filter( 'rest_pre_dispatch', array( $this, 'enforce_admin_enrolment_rest' ), 10, 3 );
	}

	/**
	 * Whether authenticator-app two-factor is switched on.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'two_factor_enabled', false );
	}

	/**
	 * Whether passkeys are switched on.
	 *
	 * @return bool
	 */
	public function passkeys_enabled() {
		return (bool) Settings::get( 'passkeys_enabled', false );
	}

	/**
	 * Whether any second factor is switched on site-wide.
	 *
	 * @return bool
	 */
	public function any_factor_enabled() {
		return $this->is_enabled() || $this->passkeys_enabled();
	}

	/**
	 * Whether this user has completed TOTP enrolment.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public function user_enrolled( $user_id ) {
		return (bool) $this->meta_first( $user_id, self::META_ENABLED )
			&& '' !== (string) $this->meta_first( $user_id, self::META_SECRET );
	}

	/**
	 * Whether this user has any usable second factor: a
	 * TOTP secret (when TOTP is on) or a passkey (when
	 * passkeys are on). This is the enrolment test for the
	 * login challenge and require-admins enforcement, so a
	 * passkey-only administrator counts as enrolled.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public function has_second_factor( $user_id ) {
		if ( $this->is_enabled() && $this->user_enrolled( $user_id ) ) {
			return true;
		}

		if ( $this->passkeys_enabled() ) {
			try {
				return ( new WebAuthn( $this->clock ) )->credential_count( (int) $user_id ) > 0;
			} catch ( Throwable $e ) {
				return false;
			}
		}

		return false;
	}

	/**
	 * Verify the two-factor code during login.
	 *
	 * @param WP_User|WP_Error|null $user     Authenticated user or error.
	 * @param string                $username Submitted username.
	 * @param string                $password Submitted password.
	 * @return WP_User|WP_Error|null
	 */
	public function verify_login( $user, $username, $password ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Filter signature; credentials already verified by core.
		if ( ! $user instanceof WP_User || ! $this->any_factor_enabled() ) {
			return $user;
		}

		if ( ! $this->has_second_factor( $user->ID ) || $this->app_password_user_id === (int) $user->ID ) {
			return $user;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Login form is core's; the code itself is the credential being verified.
		$code = isset( $_POST['abss_2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_2fa_code'] ) ) : '';

		if ( '' !== $code && $this->verify_code( $user->ID, $code ) ) {
			return $user;
		}

		// Passkey path: the assertion ceremony already ran
		// (WebAuthn::verify_assertion) and left a single-use
		// token bound to this account. It is consumed only
		// here, after core verified the password, so a wrong
		// password does not burn it and a token alone (no
		// password) never authenticates anyone.
		if ( $this->passkeys_enabled() ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Login form is core's; the token itself is the credential being consumed.
			$token = isset( $_POST['abss_passkey_token'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_passkey_token'] ) ) : '';

			if ( '' !== $token
				&& ( new WebAuthn( $this->clock ) )->consume_verified_token( $token, (int) $user->ID ) ) {
				return $user;
			}
		}

		if ( $this->is_enabled() && $this->passkeys_enabled() ) {
			$message = __( '<strong>Error:</strong> Enter the two-factor code from your authenticator app or a recovery code, or use your passkey.', 'ab-security-shield' );
		} elseif ( $this->passkeys_enabled() ) {
			$message = __( '<strong>Error:</strong> Use your passkey, or enter a recovery code.', 'ab-security-shield' );
		} else {
			$message = __( '<strong>Error:</strong> Enter the two-factor code from your authenticator app, or a recovery code.', 'ab-security-shield' );
		}

		return new WP_Error( 'abss_two_factor_failed', $message );
	}

	/**
	 * Record that core authenticated this request with an
	 * application password. This is the ONLY exemption from the
	 * code check; header presence alone proves nothing.
	 *
	 * @param WP_User $user Authenticated user.
	 * @return void
	 */
	public function note_app_password_auth( $user ) {
		if ( $user instanceof WP_User ) {
			$this->app_password_user_id = (int) $user->ID;
		}
	}

	/**
	 * Label + input hints for the login code field, or null
	 * when no factor is on. With TOTP on it is the usual
	 * two-factor field. In passkey-only mode authenticator
	 * codes are not accepted (see verify_code()), so the
	 * field is labelled for what it actually is there: the
	 * recovery-code fallback for a lost passkey, without
	 * the numeric keyboard hint recovery codes do not fit.
	 *
	 * @return array{label:string,autocomplete:string,inputmode:string}|null
	 */
	private function login_code_field() {
		if ( $this->is_enabled() ) {
			return array(
				'label'        => __( 'Two-factor code (if enabled for your account)', 'ab-security-shield' ),
				'autocomplete' => 'one-time-code',
				'inputmode'    => 'numeric',
			);
		}

		if ( $this->passkeys_enabled() ) {
			return array(
				'label'        => __( 'Recovery code (only if you cannot use your passkey)', 'ab-security-shield' ),
				'autocomplete' => 'off',
				'inputmode'    => 'text',
			);
		}

		return null;
	}

	/**
	 * Code field on the login form. Shown to everyone when a
	 * factor is on, so it never reveals who is enrolled.
	 *
	 * @return void
	 */
	public function render_login_field() {
		$field = $this->login_code_field();
		if ( null === $field ) {
			return;
		}
		?>
		<p>
			<label for="abss_2fa_code"><?php echo esc_html( $field['label'] ); ?></label>
			<input type="text" name="abss_2fa_code" id="abss_2fa_code" class="input" autocomplete="<?php echo esc_attr( $field['autocomplete'] ); ?>" inputmode="<?php echo esc_attr( $field['inputmode'] ); ?>" />
		</p>
		<?php
	}

	/**
	 * Code field on the WooCommerce My Account / checkout login
	 * form, so enrolled users can actually sign in there. Only
	 * fires when WooCommerce renders its login form.
	 *
	 * @return void
	 */
	public function render_woocommerce_login_field() {
		$field = $this->login_code_field();
		if ( null === $field ) {
			return;
		}
		?>
		<p class="form-row form-row-wide">
			<label for="abss_2fa_code"><?php echo esc_html( $field['label'] ); ?></label>
			<input type="text" name="abss_2fa_code" id="abss_2fa_code" class="input-text" autocomplete="<?php echo esc_attr( $field['autocomplete'] ); ?>" inputmode="<?php echo esc_attr( $field['inputmode'] ); ?>" />
		</p>
		<?php
	}

	/**
	 * Whether require-admins enforcement currently applies
	 * to the signed-in user: feature on, requirement on,
	 * administrator, no second factor yet. A passkey counts
	 * as enrolled exactly like a TOTP secret.
	 *
	 * Application-password authentication is exempt, as at
	 * login: those are separate revocable credentials, and
	 * the exemption is recognised only when core actually
	 * authenticated with one during this request.
	 *
	 * @return bool
	 */
	private function admin_enrolment_required() {
		if ( ! $this->any_factor_enabled()
			|| ! Settings::get( 'two_factor_require_admins', false ) ) {
			return false;
		}

		if ( ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
			return false;
		}

		if ( (int) get_current_user_id() === $this->app_password_user_id ) {
			return false;
		}

		return ! $this->has_second_factor( get_current_user_id() );
	}

	/**
	 * Whether forced enrolment currently applies to the
	 * signed-in user. The profile handlers consult this so
	 * the whitelist below can never be used to act on
	 * another account: while enrolment is required, the
	 * disable/passkey-delete actions may only target the
	 * signed-in user themselves.
	 *
	 * @return bool
	 */
	public function enrolment_required_for_current_user() {
		return $this->admin_enrolment_required();
	}

	/**
	 * When required, administrators without a second factor
	 * are sent to their profile until they enrol. Only the
	 * profile screen and the enrolment actions themselves
	 * stay reachable: a blanket admin-ajax/admin-post
	 * exemption would let an unenrolled administrator use
	 * every AJAX and admin-post handler on the site (plugin
	 * installs, settings changes) without ever enrolling,
	 * which is exactly what the requirement exists to stop.
	 * Heartbeat stays allowed so the profile screen does
	 * not report a spurious session expiry. The whitelisted
	 * disable/passkey-delete actions are forced to the
	 * signed-in user: a constrained administrator must not
	 * strip another account's factors (for example a
	 * super-admin's) before enrolling themselves. The
	 * handlers enforce the same rule again, so this is
	 * defence in depth, not the only barrier.
	 *
	 * @return void
	 */
	public function enforce_admin_enrolment() {
		if ( ! $this->admin_enrolment_required() ) {
			return;
		}

		if ( wp_doing_ajax() ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Action name only selects the whitelist; handlers verify their own nonce/capability.
			$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';

			if ( in_array( $action, array( 'heartbeat', 'abss_passkey_register_options', 'abss_passkey_register_verify' ), true ) ) {
				return;
			}

			if ( function_exists( 'wp_send_json_error' ) ) {
				wp_send_json_error(
					array( 'message' => __( 'Enrol in two-factor authentication from your profile before using wp-admin.', 'ab-security-shield' ) ),
					403
				);
			}
			exit;
		}

		global $pagenow;

		if ( 'profile.php' === $pagenow ) {
			return;
		}

		if ( 'admin-post.php' === $pagenow ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Action name only selects the whitelist; handlers verify their own nonce/capability.
			$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';

			if ( in_array( $action, array( 'abss_2fa_start', 'abss_2fa_confirm', 'abss_2fa_disable', 'abss_2fa_recovery', 'abss_passkey_delete', 'abss_2fa_cancel_pending', 'abss_2fa_turn_off_requirement' ), true ) ) {
				if ( in_array( $action, array( 'abss_2fa_disable', 'abss_passkey_delete' ), true ) ) {
					// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Target only narrows the whitelist; the handler verifies nonce/capability/step-up.
					$target = isset( $_REQUEST['abss_2fa_user'] ) ? (int) $_REQUEST['abss_2fa_user'] : get_current_user_id();

					if ( get_current_user_id() !== $target ) {
						// Cross-user action while enrolment is
						// required: not whitelisted. Fall
						// through to the profile redirect.
						wp_safe_redirect( add_query_arg( 'abss_2fa_required', '1', admin_url( 'profile.php' ) ) );
						exit;
					}
				}

				return;
			}
		}

		wp_safe_redirect( add_query_arg( 'abss_2fa_required', '1', admin_url( 'profile.php' ) ) );
		exit;
	}

	/**
	 * REST counterpart of enforce_admin_enrolment(): an
	 * unenrolled administrator's cookie-authenticated REST
	 * requests are refused until they enrol. Anonymous and
	 * non-admin requests are untouched.
	 *
	 * @param mixed $result  Pre-dispatch result.
	 * @param mixed $server  REST server (unused).
	 * @param mixed $request REST request (unused).
	 * @return mixed Result, or WP_Error when enrolment is required.
	 */
	public function enforce_admin_enrolment_rest( $result, $server = null, $request = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Filter signature.
		if ( null !== $result || ! $this->admin_enrolment_required() ) {
			return $result;
		}

		return new WP_Error(
			'abss_two_factor_required',
			__( 'Enrol in two-factor authentication from your profile before using the REST API.', 'ab-security-shield' ),
			array( 'status' => 403 )
		);
	}

	/**
	 * Start enrolment: create a pending secret for the user.
	 *
	 * @param int $user_id User ID.
	 * @return string Base32 secret to show the user, or empty on failure.
	 */
	public function start_enrolment( $user_id ) {
		try {
			$secret    = self::base32_encode( $this->secure_random_bytes( 20 ) );
			$encrypted = $this->encrypt( $secret );

			if ( '' === $encrypted ) {
				return '';
			}

			$this->meta_write( $user_id, self::META_PENDING, $encrypted );
			$this->meta_write( $user_id, self::META_PENDING_UNTIL, $this->now() + self::PENDING_TTL );

			return $secret;
		} catch ( Throwable $e ) {
			return '';
		}
	}

	/**
	 * Pending secret for display, if still valid.
	 *
	 * @param int $user_id User ID.
	 * @return string Base32 secret or empty.
	 */
	public function pending_secret( $user_id ) {
		$until = (int) $this->meta_first( $user_id, self::META_PENDING_UNTIL );

		if ( $until < $this->now() ) {
			return '';
		}

		return $this->decrypt( (string) $this->meta_first( $user_id, self::META_PENDING ) );
	}

	/**
	 * Cancel a pending (unconfirmed) enrolment: delete the
	 * pending secret so the setup key shown earlier can
	 * never be confirmed later. Enrolled factors are
	 * untouched. This is the "go back" path from the
	 * scan-the-QR step.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public function cancel_pending_enrolment( $user_id ) {
		delete_user_meta( $user_id, self::META_PENDING );
		delete_user_meta( $user_id, self::META_PENDING_UNTIL );
	}

	/**
	 * Confirm enrolment with a code from the pending secret.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Submitted code.
	 * @return string[]|false Recovery codes to show once, or false.
	 */
	public function confirm_enrolment( $user_id, $code ) {
		$secret = $this->pending_secret( $user_id );

		if ( '' === $secret || ! $this->verify_totp( $secret, $code, $user_id ) ) {
			return false;
		}

		// Generate recovery codes BEFORE enabling: if secure
		// randomness is unavailable, enrolment fails honestly
		// instead of enabling 2FA with predictable codes.
		$generated = $this->generate_recovery_codes();

		if ( false === $generated ) {
			return false;
		}

		list( $codes, $hashes ) = $generated;

		$this->meta_write( $user_id, self::META_SECRET, $this->encrypt( $secret ) );
		$this->meta_write( $user_id, self::META_ENABLED, 1 );
		$this->meta_write( $user_id, self::META_RECOVERY, $hashes );
		delete_user_meta( $user_id, self::META_PENDING );
		delete_user_meta( $user_id, self::META_PENDING_UNTIL );

		$this->log_event( 'two_factor_enabled', $user_id );
		$this->invalidate_sessions( $user_id );

		return $codes;
	}

	/**
	 * Disable authenticator-app two-factor for a user and
	 * wipe its data, including the replay-table row.
	 *
	 * Passkeys are separate credentials and are not removed
	 * here (the administrator reset path removes them
	 * explicitly). While passkeys remain, recovery codes
	 * are kept: they are the fallback if the passkey is
	 * lost, and wiping them would leave a passkey-only
	 * account with no way back in.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public function disable( $user_id ) {
		global $wpdb;

		$keep_recovery = false;
		if ( $this->passkeys_enabled() ) {
			try {
				$keep_recovery = ( new WebAuthn( $this->clock ) )->credential_count( (int) $user_id ) > 0;
			} catch ( Throwable $e ) {
				$keep_recovery = false;
			}
		}

		$keys = array( self::META_SECRET, self::META_ENABLED, self::META_LAST_STEP, self::META_PENDING, self::META_PENDING_UNTIL );
		if ( ! $keep_recovery ) {
			$keys[] = self::META_RECOVERY;
		}

		foreach ( $keys as $key ) {
			delete_user_meta( $user_id, $key );
		}

		self::ensure_replay_table_if_needed();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; values bound by $wpdb->delete().
		$wpdb->delete(
			self::replay_table_name(),
			array( 'user_id' => (int) $user_id ),
			array( '%d' )
		);

		$this->log_event( 'two_factor_disabled', $user_id );
		$this->invalidate_sessions( $user_id );
	}

	/**
	 * Remove a deleted user's TOTP replay row. Core deletes
	 * usermeta on user deletion; the custom replay table is
	 * this plugin's responsibility.
	 *
	 * @param int $user_id Deleted user ID.
	 * @return void
	 */
	public function cleanup_deleted_user( $user_id ) {
		global $wpdb;

		self::ensure_replay_table_if_needed();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; values bound by $wpdb->delete(), owner-scoped.
		$wpdb->delete( self::replay_table_name(), array( 'user_id' => (int) $user_id ), array( '%d' ) );
	}

	/**
	 * Verify a submitted code: TOTP first (when TOTP is on), then recovery codes (always, as the passkey fallback).
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Submitted code.
	 * @return bool
	 */
	public function verify_code( $user_id, $code ) {
		// Authenticator codes count only while TOTP is
		// switched on site-wide: in passkey-only mode a
		// leftover TOTP secret must not remain a working
		// factor the admin believes is disabled. Recovery
		// codes stay valid in every mode -- they are the
		// fallback when a passkey is lost.
		if ( $this->is_enabled() ) {
			$secret = $this->decrypt( (string) $this->meta_first( $user_id, self::META_SECRET ) );

			if ( '' !== $secret && $this->verify_totp( $secret, $code, $user_id ) ) {
				return true;
			}
		}

		return $this->verify_recovery_code( $user_id, $code );
	}

	/**
	 * Verify a code against the currently enrolled TOTP
	 * secret only (step-up proof of the existing factor
	 * before re-enrolment). Recovery codes are deliberately
	 * not accepted here, so checking never consumes one.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Submitted code.
	 * @return bool
	 */
	public function verify_existing_totp( $user_id, $code ) {
		if ( ! $this->is_enabled() || ! $this->user_enrolled( $user_id ) ) {
			return false;
		}
		$secret = $this->decrypt( (string) $this->meta_first( $user_id, self::META_SECRET ) );
		return '' !== $secret && $this->verify_totp( $secret, $code, $user_id );
	}

	/**
	 * Generate fresh recovery codes, replacing any existing set.
	 *
	 * @param int $user_id User ID.
	 * @return string[]|false Plain codes to show the user once,
	 *                        or false when secure randomness is
	 *                        unavailable (existing codes are then
	 *                        left untouched).
	 */
	public function issue_recovery_codes( $user_id ) {
		$generated = $this->generate_recovery_codes();

		if ( false === $generated ) {
			return false;
		}

		list( $codes, $hashes ) = $generated;

		$this->meta_write( $user_id, self::META_RECOVERY, $hashes );
		$this->invalidate_sessions( $user_id );

		return $codes;
	}

	/**
	 * Generate a recovery-code set without storing it.
	 *
	 * No weak fallback: if random_bytes() fails, this returns
	 * false. A predictable recovery code (the old time-based
	 * fallback) would be worse than no code at all.
	 *
	 * @return array{0:string[],1:string[]}|false Plain codes and hashes.
	 */
	private function generate_recovery_codes() {
		$codes  = array();
		$hashes = array();

		for ( $i = 0; $i < self::RECOVERY_COUNT; $i++ ) {
			try {
				$raw = strtoupper( bin2hex( $this->secure_random_bytes( 5 ) ) );
			} catch ( Throwable $e ) {
				return false;
			}

			$code     = substr( $raw, 0, 5 ) . '-' . substr( $raw, 5, 5 );
			$codes[]  = $code;
			$hashes[] = wp_hash_password( $code );
		}

		return array( $codes, $hashes );
	}

	/**
	 * Issue recovery codes only when none exist yet. Used
	 * when a passkey becomes the user's first second factor:
	 * the codes are shown once by the profile screen.
	 *
	 * @param int $user_id User ID.
	 * @return string[]|null Plain codes to show once, or null
	 *                       when codes already exist or secure
	 *                       randomness is unavailable.
	 */
	public function issue_recovery_codes_if_none( $user_id ) {
		if ( $this->recovery_remaining( $user_id ) > 0 ) {
			return null;
		}

		$codes = $this->issue_recovery_codes( $user_id );

		return false === $codes ? null : $codes;
	}

	/**
	 * Remaining recovery code count.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public function recovery_remaining( $user_id ) {
		$hashes = $this->meta_first( $user_id, self::META_RECOVERY );

		return is_array( $hashes ) ? count( $hashes ) : 0;
	}

	/**
	 * Build the otpauth:// URI for authenticator apps.
	 *
	 * @param WP_User $user   User enrolling.
	 * @param string  $secret Base32 secret.
	 * @return string
	 */
	public function otpauth_uri( $user, $secret ) {
		$issuer = trim( (string) get_bloginfo( 'name' ) );
		$label  = rawurlencode( ( '' !== $issuer ? $issuer : 'WordPress' ) . ':' . $user->user_login );

		return 'otpauth://totp/' . $label
			. '?secret=' . $secret
			. '&issuer=' . rawurlencode( '' !== $issuer ? $issuer : 'WordPress' )
			. '&algorithm=SHA1&digits=6&period=30';
	}

	/**
	 * TOTP code for a secret at a timestamp (RFC 6238, SHA1).
	 *
	 * @param string $secret    Base32 secret.
	 * @param int    $timestamp Unix timestamp.
	 * @return string Six-digit code, or empty for a bad secret.
	 */
	public static function totp( $secret, $timestamp ) {
		$key = self::base32_decode( $secret );

		if ( '' === $key ) {
			return '';
		}

		$counter = intdiv( (int) $timestamp, 30 );
		$binary  = pack( 'J', $counter );
		$hash    = hash_hmac( 'sha1', $binary, $key, true );
		$offset  = ord( $hash[19] ) & 0x0f;
		$value   = ( ( ord( $hash[ $offset ] ) & 0x7f ) << 24 )
			| ( ( ord( $hash[ $offset + 1 ] ) & 0xff ) << 16 )
			| ( ( ord( $hash[ $offset + 2 ] ) & 0xff ) << 8 )
			| ( ord( $hash[ $offset + 3 ] ) & 0xff );

		return str_pad( (string) ( $value % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Base32-encode raw bytes (RFC 4648, no padding).
	 *
	 * @param string $data Raw bytes.
	 * @return string
	 */
	public static function base32_encode( $data ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits     = 0;
		$value    = 0;
		$output   = '';
		$length   = strlen( $data );

		for ( $i = 0; $i < $length; $i++ ) {
			$value = ( $value << 8 ) | ord( $data[ $i ] );
			$bits += 8;
			while ( $bits >= 5 ) {
				$output .= $alphabet[ ( $value >> ( $bits - 5 ) ) & 31 ];
				$bits   -= 5;
			}
		}

		if ( $bits > 0 ) {
			$output .= $alphabet[ ( $value << ( 5 - $bits ) ) & 31 ];
		}

		return $output;
	}

	/**
	 * Base32-decode, tolerating spaces, case and padding.
	 *
	 * @param string $secret Base32 secret.
	 * @return string Raw bytes or empty.
	 */
	public static function base32_decode( $secret ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$secret   = strtoupper( preg_replace( '/[^A-Za-z2-7]/', '', (string) $secret ) );
		$bits     = 0;
		$value    = 0;
		$output   = '';
		$length   = strlen( $secret );

		for ( $i = 0; $i < $length; $i++ ) {
			$position = strpos( $alphabet, $secret[ $i ] );
			if ( false === $position ) {
				return '';
			}
			$value = ( $value << 5 ) | $position;
			$bits += 5;
			if ( $bits >= 8 ) {
				$output .= chr( ( $value >> ( $bits - 8 ) ) & 0xff );
				$bits   -= 8;
			}
		}

		return $output;
	}

	/**
	 * Verify a TOTP code with ±1 step window and replay protection.
	 *
	 * @param string $secret  Base32 secret.
	 * @param string $code    Submitted code.
	 * @param int    $user_id User ID for replay tracking.
	 * @return bool
	 */
	private function verify_totp( $secret, $code, $user_id ) {
		$code = preg_replace( '/\D/', '', (string) $code );

		if ( 6 !== strlen( $code ) ) {
			return false;
		}

		$step = intdiv( $this->now(), 30 );

		foreach ( array( $step - 1, $step, $step + 1 ) as $candidate ) {
			if ( hash_equals( self::totp( $secret, $candidate * 30 ), $code ) ) {
				// The code is correct; claim its step atomically.
				// Two concurrent requests with the same captured
				// code cannot both win: only the UPDATE that
				// moves last_step forward affects a row.
				return $this->claim_last_step( $user_id, $candidate );
			}
		}

		return false;
	}

	/**
	 * TOTP replay table name.
	 *
	 * @return string
	 */
	public static function replay_table_name() {
		global $wpdb;

		return $wpdb->prefix . 'abss_totp_replay';
	}

	/**
	 * Create the replay table when the schema version is
	 * behind. Migration-safe: runs on activation, plugin
	 * load and lazily before a claim; one option read when
	 * current.
	 *
	 * @return void
	 */
	public static function ensure_replay_table_if_needed() {
		if ( (int) get_option( self::REPLAY_DB_VERSION_OPTION, 0 ) >= self::REPLAY_DB_VERSION ) {
			return;
		}

		self::create_replay_table();
		update_option( self::REPLAY_DB_VERSION_OPTION, self::REPLAY_DB_VERSION, false );
	}

	/**
	 * Create the replay table via dbDelta and migrate legacy
	 * usermeta last-step values in one bounded batch. Any
	 * users beyond the batch migrate lazily on their next
	 * claim (see claim_last_step()), so a large site never
	 * pays an unbounded migration on one request.
	 *
	 * The user_id column is the primary key: one row per account is
	 * what makes the insert-retry claim race-safe.
	 *
	 * @return void
	 */
	public static function create_replay_table() {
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

		$table   = self::replay_table_name();
		$charset = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table} (
			user_id bigint(20) unsigned NOT NULL,
			last_step bigint(20) unsigned NOT NULL DEFAULT 0,
			updated_at bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (user_id)
		) {$charset};";

		dbDelta( $sql );

		self::migrate_legacy_last_steps();
	}

	/**
	 * Bounded migration of legacy usermeta last-step values
	 * into the replay table. First row wins for duplicate
	 * meta rows, matching every other read in this class.
	 * Existing table rows are never overwritten (the insert
	 * fails on the primary key and is ignored).
	 *
	 * @return void
	 */
	private static function migrate_legacy_last_steps() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Core usermeta table; prepared, bounded migration read.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT user_id, meta_value FROM %i WHERE meta_key = %s ORDER BY umeta_id ASC LIMIT %d',
				$wpdb->usermeta,
				self::META_LAST_STEP,
				self::REPLAY_MIGRATION_BATCH
			)
		);

		if ( ! is_array( $rows ) ) {
			return;
		}

		$seen = array();
		foreach ( $rows as $row ) {
			if ( ! isset( $row->user_id, $row->meta_value ) ) {
				continue;
			}

			$user_id = (int) $row->user_id;
			$step    = (int) $row->meta_value;

			if ( $user_id <= 0 || $step <= 0 || isset( $seen[ $user_id ] ) ) {
				continue;
			}
			$seen[ $user_id ] = true;

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
			$wpdb->insert(
				self::replay_table_name(),
				array(
					'user_id'    => $user_id,
					'last_step'  => $step,
					'updated_at' => time(),
				),
				array( '%d', '%d', '%d' )
			);
		}
	}

	/**
	 * Atomically claim a TOTP time step for replay protection.
	 *
	 * One guarded UPDATE on the replay table
	 * (last_step < step), checked by affected rows: two
	 * concurrent requests presenting the same captured code
	 * cannot both win. When no row exists yet, the legacy
	 * usermeta value decides first — a code at or below it
	 * is a replay of a pre-upgrade acceptance and is
	 * refused (seeding the table row at the legacy step);
	 * a newer code INSERTs its row, and a concurrent first
	 * claim loses on the primary key and retries the UPDATE
	 * once, where it now sees the winner's step. This
	 * UPDATE/INSERT-retry shape is portable across MySQL
	 * and SQLite; no vendor upsert syntax is used.
	 *
	 * If the table query itself errors (table missing or
	 * database failure), the previous atomic usermeta claim
	 * is the fallback: still replay-protected, rather than
	 * locking every enrolled user out over a storage fault.
	 *
	 * @param int $user_id User ID.
	 * @param int $step    Candidate time step.
	 * @return bool Whether this request claimed the step.
	 */
	private function claim_last_step( $user_id, $step ) {
		global $wpdb;

		$user_id = (int) $user_id;
		$step    = (int) $step;

		self::ensure_replay_table_if_needed();

		// The usermeta mirror is checked first: it records
		// claims made before the table existed, while the
		// table was unavailable (fallback), or by an older
		// plugin version after a downgrade/upgrade cycle.
		// A code at or below it is a replay, whatever the
		// table row says; sync the row up to it and refuse.
		$legacy = (int) $this->meta_first( $user_id, self::META_LAST_STEP );

		if ( $legacy >= $step ) {
			if ( $legacy > 0 ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
				$wpdb->query(
					$wpdb->prepare(
						'UPDATE %i SET last_step = %d, updated_at = %d WHERE user_id = %d AND last_step < %d',
						self::replay_table_name(),
						$legacy,
						$this->now(),
						$user_id,
						$legacy
					)
				);
				// Seed the row when none exists yet; a
				// duplicate-key failure just means the
				// UPDATE above already handled it.
				// Duplicate-key failure is an expected outcome here
				// (atomic claim/race), not an error to display/log.
				$abss_suppress = $wpdb->suppress_errors( true );
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
				$wpdb->insert(
					self::replay_table_name(),
					array(
						'user_id'    => $user_id,
						'last_step'  => $legacy,
						'updated_at' => $this->now(),
					),
					array( '%d', '%d', '%d' )
				);
				$wpdb->suppress_errors( $abss_suppress );
			}
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement, affected-rows check is the atomicity mechanism.
		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET last_step = %d, updated_at = %d WHERE user_id = %d AND last_step < %d',
				self::replay_table_name(),
				$step,
				$this->now(),
				$user_id,
				$step
			)
		);

		if ( false === $updated ) {
			return $this->claim_last_step_legacy( $user_id, $step );
		}

		if ( (int) $updated >= 1 ) {
			$this->mirror_last_step( $user_id, $step );
			return true;
		}

		// First claim for this account: insert the row.
		// Duplicate-key failure is an expected outcome here
		// (atomic claim/race), not an error to display/log.
		$abss_suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
		$inserted = $wpdb->insert(
			self::replay_table_name(),
			array(
				'user_id'    => $user_id,
				'last_step'  => $step,
				'updated_at' => $this->now(),
			),
			array( '%d', '%d', '%d' )
		);
		$wpdb->suppress_errors( $abss_suppress );

		if ( false !== $inserted ) {
			$this->mirror_last_step( $user_id, $step );
			return true;
		}

		// Lost the insert race (or a row appeared): retry
		// the guarded UPDATE once. It wins only if the
		// existing step is older than this code's step.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement, affected-rows check is the atomicity mechanism.
		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET last_step = %d, updated_at = %d WHERE user_id = %d AND last_step < %d',
				self::replay_table_name(),
				$step,
				$this->now(),
				$user_id,
				$step
			)
		);

		if ( false !== $updated && (int) $updated >= 1 ) {
			$this->mirror_last_step( $user_id, $step );
			return true;
		}

		return false;
	}

	/**
	 * Mirror a claimed step back to usermeta. Compatibility
	 * only (downgrade safety, and the legacy fallback claim
	 * reads it); the replay table is authoritative.
	 *
	 * @param int $user_id User ID.
	 * @param int $step    Claimed step.
	 * @return void
	 */
	private function mirror_last_step( $user_id, $step ) {
		$this->meta_write( $user_id, self::META_LAST_STEP, $step );
	}

	/**
	 * Fallback claim on usermeta, used only when the replay
	 * table query errors. One guarded UPDATE
	 * ((meta_value + 0) < step); when no meta row exists,
	 * INSERT ... SELECT ... WHERE NOT EXISTS creates it.
	 * usermeta has no unique key on (user_id, meta_key), so
	 * that first-claim race is narrowed to a single
	 * statement rather than eliminated — acceptable for a
	 * fallback that runs only while the table is broken.
	 *
	 * @param int $user_id User ID.
	 * @param int $step    Candidate time step.
	 * @return bool Whether this request claimed the step.
	 */
	private function claim_last_step_legacy( $user_id, $step ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Core usermeta table; prepared statement, affected-rows check is the atomicity mechanism.
		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET meta_value = %s WHERE user_id = %d AND meta_key = %s AND (meta_value + 0) < %d',
				$wpdb->usermeta,
				(string) $step,
				$user_id,
				self::META_LAST_STEP,
				$step
			)
		);

		if ( (int) $updated >= 1 ) {
			$this->forget_meta_cache( $user_id );
			return true;
		}

		if ( false === $updated ) {
			// Database error: fail closed, never accept a code
			// whose replay claim could not be recorded.
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Core usermeta table; prepared statement, affected-rows check is the atomicity mechanism.
		$inserted = $wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i (user_id, meta_key, meta_value) SELECT %d, %s, %s WHERE NOT EXISTS (SELECT 1 FROM %i WHERE user_id = %d AND meta_key = %s)',
				$wpdb->usermeta,
				$user_id,
				self::META_LAST_STEP,
				(string) $step,
				$wpdb->usermeta,
				$user_id,
				self::META_LAST_STEP
			)
		);

		if ( (int) $inserted >= 1 ) {
			$this->forget_meta_cache( $user_id );
			return true;
		}

		return false;
	}

	/**
	 * Drop the cached user-meta entry after a direct usermeta
	 * write, so later reads in this request see the new step.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	private function forget_meta_cache( $user_id ) {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( (int) $user_id, 'user_meta' );
		}
	}

	/**
	 * Verify and consume a recovery code, atomically.
	 *
	 * Consumption is a compare-and-swap: one UPDATE guarded
	 * by the exact previously stored value. Two concurrent
	 * requests presenting the same code cannot both win —
	 * the loser's UPDATE matches no row, it re-reads, finds
	 * the code gone, and fails. The read-modify-write this
	 * replaces let both requests read the same hash list
	 * and both accept. A database error fails closed.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Submitted code.
	 * @return bool
	 */
	private function verify_recovery_code( $user_id, $code ) {
		global $wpdb;

		$code = strtoupper( trim( (string) $code ) );

		if ( '' === $code ) {
			return false;
		}

		for ( $attempt = 0; $attempt < 3; $attempt++ ) {
			$hashes = $this->meta_first( $user_id, self::META_RECOVERY );

			if ( ! is_array( $hashes ) || empty( $hashes ) ) {
				return false;
			}

			$matched = null;
			foreach ( $hashes as $index => $hash ) {
				if ( is_string( $hash ) && wp_check_password( $code, $hash, $user_id ) ) {
					$matched = $index;
					break;
				}
			}

			if ( null === $matched ) {
				return false;
			}

			$remaining = array_values( array_diff_key( $hashes, array( $matched => true ) ) );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Core usermeta table; prepared compare-and-swap, affected rows are the atomicity mechanism.
			$updated = $wpdb->query(
				$wpdb->prepare(
					'UPDATE %i SET meta_value = %s WHERE user_id = %d AND meta_key = %s AND meta_value = %s',
					$wpdb->usermeta,
					// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize -- Matching core maybe_serialize() storage format for the CAS guard; value is our own hash list.
					serialize( $remaining ),
					(int) $user_id,
					self::META_RECOVERY,
					// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize -- Matching core maybe_serialize() storage format for the CAS guard; value is our own hash list.
					serialize( array_values( $hashes ) )
				)
			);

			if ( false === $updated ) {
				return false;
			}

			if ( (int) $updated >= 1 ) {
				$this->forget_meta_cache( $user_id );
				return true;
			}

			// Lost the race or duplicate rows disagree:
			// drop the cache and re-read before retrying.
			$this->forget_meta_cache( $user_id );
		}

		return false;
	}

	/**
	 * First value of a user-meta key, duplicate-row safe.
	 *
	 * The get_user_meta(..., false) call returns one entry per stored
	 * row; only the first is authoritative. A stored array
	 * value (recovery hashes) arrives as the first entry.
	 *
	 * @param int    $user_id User ID.
	 * @param string $key     Meta key.
	 * @return mixed First value, or '' when absent.
	 */
	private function meta_first( $user_id, $key ) {
		$values = get_user_meta( (int) $user_id, $key, false );

		if ( is_array( $values ) && array_key_exists( 0, $values )
			&& ! $this->is_hash_list( $values ) ) {
			return $values[0];
		}

		return $values;
	}

	/**
	 * Whether a value is itself a recovery-hash list (as
	 * opposed to a list of meta rows wrapping one).
	 *
	 * @param mixed $value Candidate value.
	 * @return bool
	 */
	private function is_hash_list( $value ) {
		return is_array( $value ) && isset( $value[0] ) && is_string( $value[0] )
			&& 0 === strpos( $value[0], '$' );
	}

	/**
	 * Write a user-meta key leaving exactly one row:
	 * delete (all rows) then update, so duplicate rows from
	 * earlier corruption cannot resurrect old values.
	 *
	 * @param int    $user_id User ID.
	 * @param string $key     Meta key.
	 * @param mixed  $value   Value to store.
	 * @return void
	 */
	private function meta_write( $user_id, $key, $value ) {
		delete_user_meta( (int) $user_id, $key );
		update_user_meta( (int) $user_id, $key, $value );
	}

	/**
	 * Destroy the user's other sessions after a two-factor
	 * change. Never fatal: enrolment must not break because
	 * session cleanup failed.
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
	 * Encrypt a secret for storage. Empty string on failure.
	 *
	 * @param string $plain Plain secret.
	 * @return string Hex-encoded iv|tag|ciphertext.
	 */
	private function encrypt( $plain ) {
		if ( ! function_exists( 'openssl_encrypt' ) ) {
			return '';
		}

		try {
			$iv     = $this->secure_random_bytes( 12 );
			$tag    = '';
			$cipher = openssl_encrypt( $plain, 'aes-256-gcm', $this->encryption_key(), OPENSSL_RAW_DATA, $iv, $tag );

			if ( false === $cipher ) {
				return '';
			}

			return bin2hex( $iv . $tag . $cipher );
		} catch ( Throwable $e ) {
			return '';
		}
	}

	/**
	 * Decrypt a stored secret. Empty string on any failure.
	 *
	 * @param string $stored Hex-encoded value.
	 * @return string
	 */
	private function decrypt( $stored ) {
		if ( '' === $stored || ! function_exists( 'openssl_decrypt' ) || ! ctype_xdigit( $stored ) ) {
			return '';
		}

		$raw = hex2bin( $stored );
		if ( false === $raw || strlen( $raw ) <= 28 ) {
			return '';
		}

		$plain = openssl_decrypt(
			substr( $raw, 28 ),
			'aes-256-gcm',
			$this->encryption_key(),
			OPENSSL_RAW_DATA,
			substr( $raw, 0, 12 ),
			substr( $raw, 12, 16 )
		);

		return false === $plain ? '' : $plain;
	}

	/**
	 * Encryption key derived from the site salts. Rotating salts
	 * invalidates stored secrets; users then re-enrol.
	 *
	 * @return string Raw 32-byte key.
	 */
	private function encryption_key() {
		return hash( 'sha256', wp_salt( 'auth' ) . '|' . wp_salt( 'secure_auth' ), true );
	}

	/**
	 * Record a 2FA event in the activity log.
	 *
	 * @param string $event_type Event type key.
	 * @param int    $user_id    User ID.
	 * @return void
	 */
	private function log_event( $event_type, $user_id ) {
		try {
			$user  = get_userdata( $user_id );
			$login = $user ? $user->user_login : (string) $user_id;

			( new ActivityLog( $this->clock ) )->log(
				$event_type,
				sprintf(
					/* translators: %s: username. */
					__( 'Two-factor authentication changed for user %s.', 'ab-security-shield' ),
					$login
				),
				array(
					'user_id'    => $user_id,
					'user_login' => $login,
				)
			);
		} catch ( Throwable $e ) {
			return;
		}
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
