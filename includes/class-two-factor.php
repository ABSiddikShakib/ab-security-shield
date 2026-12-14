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
 * WebAuthn/passkeys: NOT implemented, and no UI claims
 * otherwise. Architecture for a future phase: a provider
 * interface with register_options()/verify_attestation()
 * and assert_options()/verify_assertion() returning a
 * verified credential ID, credentials stored per user as
 * (credential_id, public_key, sign_count, transports) in
 * dedicated meta, challenges as short-lived signed
 * transients bound to the user, RP ID/origin validated
 * server-side, sign-count regression treated as cloning.
 * It needs a vetted CBOR/COSE implementation and real
 * browser/authenticator testing; hand-rolling attestation
 * parsing in this plugin would be worse than not offering
 * it. TOTP + recovery codes remain the only factors.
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
		add_filter( 'authenticate', array( $this, 'verify_login' ), 50, 3 );
		add_action( 'application_password_did_authenticate', array( $this, 'note_app_password_auth' ) );
		add_action( 'login_form', array( $this, 'render_login_field' ) );
		add_action( 'woocommerce_login_form', array( $this, 'render_woocommerce_login_field' ) );
		add_action( 'admin_init', array( $this, 'enforce_admin_enrolment' ) );
	}

	/**
	 * Whether two-factor is switched on site-wide.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'two_factor_enabled', false );
	}

	/**
	 * Whether this user has completed enrolment.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public function user_enrolled( $user_id ) {
		return (bool) $this->meta_first( $user_id, self::META_ENABLED )
			&& '' !== (string) $this->meta_first( $user_id, self::META_SECRET );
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
		if ( ! $user instanceof WP_User || ! $this->is_enabled() ) {
			return $user;
		}

		if ( ! $this->user_enrolled( $user->ID ) || $this->app_password_user_id === (int) $user->ID ) {
			return $user;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Login form is core's; the code itself is the credential being verified.
		$code = isset( $_POST['abss_2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_2fa_code'] ) ) : '';

		if ( '' !== $code && $this->verify_code( $user->ID, $code ) ) {
			return $user;
		}

		return new WP_Error(
			'abss_two_factor_failed',
			__( '<strong>Error:</strong> Enter the two-factor code from your authenticator app, or a recovery code.', 'ab-security-shield' )
		);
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
	 * Code field on the login form. Shown to everyone when the
	 * feature is on, so it never reveals who is enrolled.
	 *
	 * @return void
	 */
	public function render_login_field() {
		if ( ! $this->is_enabled() ) {
			return;
		}
		?>
		<p>
			<label for="abss_2fa_code"><?php echo esc_html__( 'Two-factor code (if enabled for your account)', 'ab-security-shield' ); ?></label>
			<input type="text" name="abss_2fa_code" id="abss_2fa_code" class="input" autocomplete="one-time-code" inputmode="numeric" />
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
		if ( ! $this->is_enabled() ) {
			return;
		}
		?>
		<p class="form-row form-row-wide">
			<label for="abss_2fa_code"><?php echo esc_html__( 'Two-factor code (if enabled for your account)', 'ab-security-shield' ); ?></label>
			<input type="text" name="abss_2fa_code" id="abss_2fa_code" class="input-text" autocomplete="one-time-code" inputmode="numeric" />
		</p>
		<?php
	}

	/**
	 * When required, administrators without enrolment are sent to
	 * their profile until they enrol. Profile, logout and AJAX
	 * stay reachable so nobody is trapped.
	 *
	 * @return void
	 */
	public function enforce_admin_enrolment() {
		if ( ! $this->is_enabled() || ! Settings::get( 'two_factor_require_admins', false ) ) {
			return;
		}

		if ( wp_doing_ajax() || ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		if ( $this->user_enrolled( get_current_user_id() ) ) {
			return;
		}

		global $pagenow;
		if ( in_array( $pagenow, array( 'profile.php', 'admin-post.php', 'admin-ajax.php' ), true ) ) {
			return;
		}

		wp_safe_redirect( add_query_arg( 'abss_2fa_required', '1', admin_url( 'profile.php' ) ) );
		exit;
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
	 * Disable two-factor for a user and wipe all its data.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public function disable( $user_id ) {
		foreach ( array( self::META_SECRET, self::META_ENABLED, self::META_RECOVERY, self::META_LAST_STEP, self::META_PENDING, self::META_PENDING_UNTIL ) as $key ) {
			delete_user_meta( $user_id, $key );
		}

		$this->log_event( 'two_factor_disabled', $user_id );
		$this->invalidate_sessions( $user_id );
	}

	/**
	 * Verify a submitted code: TOTP first, then recovery codes.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Submitted code.
	 * @return bool
	 */
	public function verify_code( $user_id, $code ) {
		$secret = $this->decrypt( (string) $this->meta_first( $user_id, self::META_SECRET ) );

		if ( '' !== $secret && $this->verify_totp( $secret, $code, $user_id ) ) {
			return true;
		}

		return $this->verify_recovery_code( $user_id, $code );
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
	 * Atomically claim a TOTP time step for replay protection.
	 *
	 * One prepared UPDATE on usermeta guarded by
	 * (meta_value + 0) < step, checked by affected rows — the
	 * read-then-write it replaces let two concurrent requests
	 * both read the old step and both accept the same code.
	 * When no meta row exists yet (legacy enrolment), an
	 * INSERT ... SELECT ... WHERE NOT EXISTS creates it;
	 * usermeta has no unique key on (user_id, meta_key), so
	 * that first-claim race is narrowed to a single statement
	 * rather than eliminated on MySQL — enrolment itself
	 * claims a step, so in practice the row exists before any
	 * login code is verified.
	 *
	 * @param int $user_id User ID.
	 * @param int $step    Candidate time step.
	 * @return bool Whether this request claimed the step.
	 */
	private function claim_last_step( $user_id, $step ) {
		global $wpdb;

		$user_id = (int) $user_id;
		$step    = (int) $step;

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
			// >= 1, not === 1: duplicate meta rows all move
			// together, and that still counts as this
			// request winning the claim.
			$this->forget_meta_cache( $user_id );
			return true;
		}

		if ( false === $updated ) {
			// Database error: fail closed, never accept a code
			// whose replay claim could not be recorded.
			return false;
		}

		// No row moved: either the step was already claimed
		// (replay) or the row does not exist yet. Try to create
		// it in one statement; affected rows decide.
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
