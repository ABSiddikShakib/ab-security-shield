<?php
/**
 * Login protection: failed-login counting and lockouts.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * Login protection: failed-login counting and lockouts.
 *
 * Lockouts are keyed by IP address + username, never username
 * alone, so an attacker cannot lock the real admin out from a
 * different IP. A second, per-IP limit counts failures across
 * ALL usernames (username-rotation / distributed guessing from
 * one address): login_ip_max_failures failures (default 20)
 * inside a fixed one-hour window locks the whole IP for the
 * lockout duration. A successful login clears only that
 * username's counter, never the per-IP counter — one valid
 * credential must not erase evidence of an ongoing attack from
 * the same address (shared/NAT addresses are what the allowlist
 * is for). The visitor IP comes from ClientIp: REMOTE_ADDR
 * only by default, forwarded headers only via an explicitly
 * configured trusted proxy.
 *
 * Progressive delay: each counted failure waits
 * min(failures, 5) seconds before the response completes
 * (login_progressive_delay, on by default). Trade-off: the
 * delay holds a PHP worker, so on tiny shared hosting an
 * attacker can tie up workers with slow failed logins;
 * owners there, or behind CDN rate limiting, should switch
 * it off. Attempts during a lockout are not delayed (the
 * lockout already refuses them) and allowlisted IPs never
 * wait. The delay function is injectable for tests.
 *
 * CAPTCHA: after login_captcha_after failures from an IP
 * (default 3, 0 disables), the login and WooCommerce login
 * forms show an accessible arithmetic question plus a
 * honeypot field. No external service: the answer is kept
 * as an HMAC in a short-lived transient, single-use. It is
 * enforced only on form submissions (log/username fields),
 * so application passwords and API auth from the same IP
 * are not challenged; lockouts still apply to those.
 * Distributed attacks get the same friction without an
 * account-global lockout (which would let anyone lock the
 * real admin out): when one account has failures from at
 * least CAPTCHA_DISTRIBUTED_IPS distinct IPs within an
 * hour, the CAPTCHA is required for that account from any
 * IP. The field appears on the re-rendered form after the
 * first refused attempt, when the username is known.
 *
 * Credential stuffing: many distinct usernames from one IP,
 * or many distinct IPs against one account, within an hour
 * raise a credential_stuffing event (bounded queries over
 * the attempts table, deduplicated per subject per hour).
 *
 * Suspicious logins: an administrator login from a new
 * IP + user-agent-hash combination raises a
 * suspicious_login event. The first combination seen seeds
 * silently. A trusted-device cookie (SessionManager)
 * suppresses the alert only; it never skips password or
 * two-factor checks. Raw user agents are never stored,
 * only their hash.
 *
 * Emergency bypass: define ABSS_DISABLE_LOGIN_PROTECTION as true
 * in wp-config.php and this module registers no auth hooks.
 *
 */

use WP_Error;


/**
 * Counts failed logins and enforces lockouts.
 */
class LoginProtection {

	/**
	 * Current database schema version for the login attempts table.
	 */
	const DB_VERSION = 1;

	/**
	 * Option storing the installed schema version.
	 */
	const DB_VERSION_OPTION = 'abss_db_version';

	/**
	 * Error codes that count toward a lockout.
	 *
	 * @var string[]
	 */
	const COUNTABLE_ERRORS = array(
		'invalid_username',
		'invalid_email',
		'incorrect_password',
		'empty_password',
		'abss_two_factor_failed',
	);

	/**
	 * Hard cap on stored rows, so rotating-IP attacks cannot grow
	 * the table without bound. Oldest unlocked rows go first.
	 */
	const MAX_ROWS = 5000;

	/**
	 * Rows older than this many days are pruned on write.
	 */
	const RETENTION_DAYS = 7;

	/**
	 * Sentinel username for the per-IP (all usernames) counter
	 * row in the attempts table. canonical_username() never
	 * returns this value for a real submission, so a user cannot
	 * collide with (or unlock) the per-IP row by name.
	 */
	const IP_LIMIT_USERNAME = '__abss_ip_limit__';

	/**
	 * Fixed window for the per-IP failure limit, in seconds.
	 * The window starts at the first counted failure; failures
	 * after it expires start a fresh window and count.
	 */
	const IP_LIMIT_WINDOW = HOUR_IN_SECONDS;

	/**
	 * Progressive-delay cap in seconds.
	 */
	const MAX_DELAY_SECONDS = 5;

	/**
	 * Credential-stuffing thresholds within one hour:
	 * distinct usernames per IP / distinct IPs per account.
	 */
	const STUFFING_USERNAMES_PER_IP = 10;
	const STUFFING_IPS_PER_ACCOUNT  = 10;

	/**
	 * Hard cap on rows fetched per stuffing check.
	 */
	const STUFFING_QUERY_LIMIT = 200;

	/**
	 * CAPTCHA challenge lifetime in seconds.
	 */
	const CAPTCHA_TTL = 600;

	/**
	 * Distinct IPs failing against one account within an
	 * hour that trigger the CAPTCHA for that account from
	 * any IP (distributed credential stuffing friction,
	 * deliberately not an account lockout).
	 */
	const CAPTCHA_DISTRIBUTED_IPS = 5;

	/**
	 * Known admin login combinations kept per user.
	 */
	const MAX_KNOWN_LOGINS = 20;

	/**
	 * Clock callback returning a Unix timestamp. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Delay callback receiving seconds to wait. Injectable
	 * for tests so no test ever really sleeps.
	 *
	 * @var callable|null
	 */
	private $delay;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock Optional clock for tests.
	 * @param callable|null $delay Optional delay function for tests.
	 */
	public function __construct( $clock = null, $delay = null ) {
		$this->clock = $clock;
		$this->delay = $delay;
	}

	/**
	 * Register auth hooks, unless the emergency bypass is set.
	 *
	 * The authenticate filter runs at priority 30, after core
	 * credential checks (priority 20): returning an error earlier
	 * would be overridden by core returning the user on a correct
	 * password. At 30 a lockout rejects even correct passwords.
	 *
	 * @return void
	 */
	public function register() {
		self::ensure_table_if_needed();

		if ( self::is_bypassed() ) {
			return;
		}

		add_filter( 'authenticate', array( $this, 'check_authentication' ), 30, 3 );
		add_action( 'wp_login_failed', array( $this, 'record_failure' ), 10, 2 );
		add_action( 'wp_login', array( $this, 'record_success' ), 10, 2 );
		// CAPTCHA last: after 2FA (10), passkey (20), bot fields (30).
		add_action( 'login_form', array( $this, 'render_captcha_field' ), 40 );
		add_action( 'woocommerce_login_form', array( $this, 'render_captcha_field' ), 40 );

		// Session invalidation / trusted-device handlers are
		// registered here so they are live even before the
		// main bootstrap lists SessionManager explicitly.
		( new SessionManager( $this->clock ) )->register();
	}

	/**
	 * Whether the emergency bypass constant is set.
	 *
	 * @return bool
	 */
	public static function is_bypassed() {
		return defined( 'ABSS_DISABLE_LOGIN_PROTECTION' ) && ABSS_DISABLE_LOGIN_PROTECTION;
	}

	/**
	 * Whether login protection is switched on in settings.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return ! self::is_bypassed() && (bool) Settings::get( 'login_protection_enabled', true );
	}

	/**
	 * Authenticate filter: enforce lockouts and generic errors.
	 *
	 * @param mixed  $user     WP_User, WP_Error or null from earlier handlers.
	 * @param string $username Submitted username or email.
	 * @param string $password Submitted password (never logged or stored).
	 * @return mixed WP_User on success, WP_Error on failure/lockout.
	 */
	public function check_authentication( $user, $username, $password ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Password is part of the authenticate filter signature; it is deliberately never read, logged or stored.
		if ( ! $this->is_enabled() || ! is_string( $username ) || '' === trim( $username ) ) {
			return $user;
		}

		$ip = self::current_ip();

		if ( '' === $ip || $this->is_allowlisted( $ip ) ) {
			return $user;
		}

		if ( $this->is_locked( $ip, $username ) || $this->is_ip_locked( $ip ) ) {
			return new WP_Error(
				'abss_login_locked',
				__( 'Too many failed login attempts. Please try again later.', 'ab-security-shield' )
			);
		}

		// CAPTCHA gate for form submissions once this IP has
		// failed enough times. A wrong/missing answer is not
		// a countable credential failure (see
		// COUNTABLE_ERRORS), so math mistakes alone cannot
		// lock an account; each challenge is single-use.
		// When bot protection covers the login form it owns
		// this gate (same failure threshold, plus risk
		// signals and provider choice), so skip here to avoid
		// consuming a single-use challenge twice.
		$bot_owns_captcha = ( new BotProtection() )->is_enabled()
			&& ( new BotProtection() )->form_covered( 'login' );
		if ( ! $bot_owns_captcha && $this->captcha_required( $ip, $username ) && $this->is_form_submission()
			&& ! $this->verify_captcha_submission( $ip ) ) {
			return new WP_Error(
				'abss_captcha_failed',
				__( 'Please answer the security question on the login form and try again.', 'ab-security-shield' )
			);
		}

		// Generic credential errors: never reveal whether the
		// username exists. The error code is preserved for counting.
		if ( $user instanceof WP_Error ) {
			$code = $user->get_error_code();

			if ( in_array( $code, array( 'invalid_username', 'invalid_email', 'incorrect_password' ), true ) ) {
				return new WP_Error(
					$code,
					__( 'Invalid username or password.', 'ab-security-shield' )
				);
			}
		}

		return $user;
	}

	/**
	 * Record a failed login (wp_login_failed action).
	 *
	 * Attempts during an active lockout are not counted, so an
	 * attacker cannot keep extending someone else's lockout.
	 *
	 * @param string $username Submitted username or email.
	 * @param mixed  $error    WP_Error from the failed authentication.
	 * @return bool Whether the failure was counted.
	 */
	public function record_failure( $username, $error = null ) {
		if ( ! $this->is_enabled() || ! is_string( $username ) || '' === trim( $username ) ) {
			return false;
		}

		if ( $error instanceof WP_Error && ! in_array( $error->get_error_code(), self::COUNTABLE_ERRORS, true ) ) {
			return false;
		}

		$ip = self::current_ip();

		if ( '' === $ip || $this->is_allowlisted( $ip ) ) {
			return false;
		}

		$canonical = self::canonical_username( $username );
		$now       = $this->now();
		$settings  = Settings::all();
		$max       = max( 1, (int) $settings['login_max_attempts'] );
		$window    = max( 60, (int) $settings['login_lockout_minutes'] * 60 );
		$lock_str  = gmdate( 'Y-m-d H:i:s', $now + ( (int) $settings['login_lockout_minutes'] * 60 ) );

		// Per-username counter. Attempts during that pair's
		// lockout are not counted, so the lockout cannot be
		// extended (counted = false in that case).
		$counted = $this->count_failure( $ip, $canonical, $max, $now, $window, $lock_str, $canonical );

		// Per-IP counter across all usernames. Counted even
		// when this username is already locked out — rotating
		// usernames, or hammering one locked account, is
		// exactly the pattern this limit exists for. Once the
		// IP itself is locked, its row is excluded by the
		// atomic update's WHERE clause, so the IP lockout
		// cannot be extended either. 0 disables this limit.
		$ip_max = (int) $settings['login_ip_max_failures'];
		if ( $ip_max > 0 ) {
			$this->count_failure(
				$ip,
				self::IP_LIMIT_USERNAME,
				$ip_max,
				$now,
				self::IP_LIMIT_WINDOW,
				$lock_str,
				'(all usernames from this IP)'
			);
		}

		$this->prune( $now );
		$this->detect_credential_stuffing( $ip, $canonical, $now );

		if ( $counted ) {
			$record = $this->get_record( $ip, $canonical );
			$this->apply_progressive_delay( $record ? (int) $record->attempts : 1 );
		}

		return $counted;
	}

	/**
	 * Progressive delay for a failure count: min(failures, 5)
	 * seconds, never negative.
	 *
	 * @param int $failures Counted failures for the pair.
	 * @return int Seconds to wait.
	 */
	public static function delay_seconds( $failures ) {
		return max( 0, min( self::MAX_DELAY_SECONDS, (int) $failures ) );
	}

	/**
	 * Wait the progressive delay when enabled.
	 *
	 * @param int $failures Counted failures for the pair.
	 * @return void
	 */
	private function apply_progressive_delay( $failures ) {
		if ( ! (bool) $this->setting_value( 'login_progressive_delay', true ) ) {
			return;
		}

		$seconds = self::delay_seconds( $failures );

		if ( $seconds <= 0 ) {
			return;
		}

		if ( null !== $this->delay ) {
			call_user_func( $this->delay, $seconds );
			return;
		}

		sleep( $seconds );
	}

	/**
	 * Read a setting that may not be in Settings::defaults()
	 * yet, with a fallback default. Once the settings screen
	 * exposes the key, Settings::get() wins; until then a
	 * directly stored value is honoured over the fallback.
	 *
	 * @param string $key      Setting key.
	 * @param mixed  $fallback Default when unset everywhere.
	 * @return mixed
	 */
	private function setting_value( $key, $fallback ) {
		$value = Settings::get( $key, null );

		if ( null !== $value ) {
			return $value;
		}

		$stored = get_option( Settings::OPTION_NAME, array() );

		return is_array( $stored ) && array_key_exists( $key, $stored )
			? $stored[ $key ]
			: $fallback;
	}

	/**
	 * Count one failure against a counter row, atomically.
	 *
	 * @param string $ip        IP address.
	 * @param string $row_key   Username, or IP_LIMIT_USERNAME.
	 * @param int    $max       Failures that trigger a lockout.
	 * @param int    $now       Current Unix timestamp.
	 * @param int    $window    Counting window in seconds.
	 * @param string $lock_str  Lockout expiry UTC datetime.
	 * @param string $label     Name used in the lockout action/log.
	 * @return bool Whether the failure was counted (false when
	 *              the row is already locked out).
	 */
	private function count_failure( $ip, $row_key, $max, $now, $window, $lock_str, $label ) {
		$now_str   = gmdate( 'Y-m-d H:i:s', $now );
		$stale_str = gmdate( 'Y-m-d H:i:s', $now - $window );

		// Atomic increment: one UPDATE statement computes the new
		// count in the database, so parallel failures cannot read
		// the same count and overwrite each other (the previous
		// read-modify-write let a concurrent burst exceed the
		// configured maximum). The WHERE clause excludes rows
		// under an active lockout, so attempts during a lockout
		// are not counted and cannot extend it. A row whose
		// window has expired starts a fresh count. This UPDATE
		// shape is portable across MySQL and SQLite; no vendor
		// upsert syntax is used.
		$updated = $this->atomic_increment( $ip, $row_key, $max, $now_str, $stale_str, $lock_str );

		if ( 0 === $updated ) {
			$record = $this->get_record( $ip, $row_key );

			if ( $record && $this->record_is_locked( $record, $now ) ) {
				return false;
			}

			if ( ! $record ) {
				// First failure for this row. A concurrent first
				// failure may win the insert; the unique key then
				// rejects ours and we retry the atomic update once.
				if ( ! $this->insert_record( $ip, $row_key, $max, $now_str, $lock_str ) ) {
					$updated = $this->atomic_increment( $ip, $row_key, $max, $now_str, $stale_str, $lock_str );

					if ( 0 === $updated ) {
						$record = $this->get_record( $ip, $row_key );
						return ! ( $record && $this->record_is_locked( $record, $now ) );
					}
				}
			}
		}

		$record = $this->get_record( $ip, $row_key );

		if ( $record && $this->record_is_locked( $record, $now )
			&& (int) $record->attempts >= $max ) {
			// Fire once, on the transition into lockout: the atomic
			// update caps attempts at the maximum (later attempts
			// are excluded by the lockout WHERE clause), so only
			// the request that reached the maximum sees this state
			// with a fresh locked_until. Guard with a short
			// transient so a same-second duplicate cannot re-fire.
			// The activity log and email alerts listen to this
			// action, so per-IP lockouts are logged and alerted
			// exactly like per-username ones.
			$fire_key = 'abss_lockout_fired_' . hash( 'sha256', $ip . '|' . $row_key . '|' . $record->locked_until );

			if ( false === get_transient( $fire_key ) ) {
				set_transient( $fire_key, 1, HOUR_IN_SECONDS );

				/**
				 * Fires when a new login lockout is created.
				 *
				 * @param string $ip       Locked IP address.
				 * @param string $label    Locked username, or
				 *                         '(all usernames from this IP)'
				 *                         for a per-IP lockout.
				 * @param int    $attempts Failure count that triggered it.
				 */
				do_action( 'abss_lockout_created', $ip, $label, (int) $record->attempts );
			}
		}

		return true;
	}

	/**
	 * Clear the username's failure count after a successful
	 * login. The per-IP counter is deliberately NOT cleared:
	 * see the file header.
	 *
	 * @param string $user_login Username that logged in.
	 * @param mixed  $user       WP_User object (unused).
	 * @return void
	 */
	public function record_success( $user_login, $user = null ) {
		if ( self::is_bypassed() || ! is_string( $user_login ) || '' === $user_login ) {
			return;
		}

		$ip = self::current_ip();

		if ( '' !== $ip ) {
			$this->unlock( $ip, $user_login );
		}

		$this->check_suspicious_login( $user_login, $user, $ip );
	}

	/**
	 * Alert when an administrator logs in from a new
	 * IP + user-agent-hash combination. The first known
	 * combination seeds silently; a trusted-device cookie
	 * suppresses the alert (only the alert — authentication
	 * already happened normally, password and two-factor
	 * included). The combination is remembered either way,
	 * capped, hashes only.
	 *
	 * @param string $user_login Username that logged in.
	 * @param mixed  $user       WP_User object.
	 * @param string $ip         Visitor IP.
	 * @return bool Whether a suspicious-login event fired.
	 */
	public function check_suspicious_login( $user_login, $user, $ip ) {
		if ( ! (bool) $this->setting_value( 'login_suspicious_alerts', true ) ) {
			return false;
		}

		if ( ! is_object( $user ) || ! isset( $user->ID ) || empty( $user->roles )
			|| ! in_array( 'administrator', (array) $user->roles, true ) || '' === (string) $ip ) {
			return false;
		}

		$user_id = (int) $user->ID;
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Reading the user agent to hash it; never stored raw, never output.
		$ua    = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		$combo = hash( 'sha256', (string) $ip . '|' . hash( 'sha256', $ua ) );

		$known = get_user_meta( $user_id, SessionManager::META_KNOWN_LOGINS, false );
		if ( is_array( $known ) && isset( $known[0] ) && is_array( $known[0] ) ) {
			$known = $known[0];
		}
		$known = is_array( $known ) ? array_values( array_filter( $known, 'is_string' ) ) : array();

		$is_new = ! empty( $known ) && ! in_array( $combo, $known, true );

		if ( ! in_array( $combo, $known, true ) ) {
			$known[] = $combo;
			if ( count( $known ) > self::MAX_KNOWN_LOGINS ) {
				$known = array_slice( $known, -self::MAX_KNOWN_LOGINS );
			}
			// Delete-then-write: duplicate meta rows must not
			// resurrect forgotten combinations.
			delete_user_meta( $user_id, SessionManager::META_KNOWN_LOGINS );
			update_user_meta( $user_id, SessionManager::META_KNOWN_LOGINS, $known );
		}

		if ( ! $is_new ) {
			return false;
		}

		if ( ( new SessionManager( $this->clock ) )->is_trusted_device( $user_id ) ) {
			return false;
		}

		( new ActivityLog( $this->clock ) )->log(
			'suspicious_login',
			sprintf(
				/* translators: 1: administrator username, 2: IP address. */
				__( 'Administrator %1$s logged in from a new IP address / browser combination (%2$s). If this was not you, change the password, review sessions and check two-factor settings.', 'ab-security-shield' ),
				$user_login,
				(string) $ip
			),
			array(
				'user_id'    => $user_id,
				'user_login' => (string) $user_login,
				'ip_address' => (string) $ip,
			)
		);

		/**
		 * Fires on a suspicious administrator login.
		 *
		 * @param int    $user_id    Administrator user ID.
		 * @param string $user_login Administrator username.
		 * @param string $ip         Login IP address.
		 */
		do_action( 'abss_suspicious_login', $user_id, (string) $user_login, (string) $ip );

		return true;
	}

	/**
	 * Whether the CAPTCHA is required for this IP/username:
	 * login_captcha_after failures (default 3, 0 disables)
	 * on the per-IP counter or the pair counter, whichever
	 * is higher.
	 *
	 * @param string $ip       Visitor IP.
	 * @param string $username Submitted username (may be empty on form render).
	 * @return bool
	 */
	public function captcha_required( $ip, $username = '' ) {
		$after = (int) $this->setting_value( 'login_captcha_after', 3 );

		if ( $after <= 0 || '' === (string) $ip || $this->is_allowlisted( $ip ) ) {
			return false;
		}

		$after   = min( 20, $after );
		$ip_row  = $this->get_record( $ip, self::IP_LIMIT_USERNAME );
		$highest = $ip_row ? (int) $ip_row->attempts : 0;

		if ( '' !== (string) $username ) {
			$pair    = $this->get_record( $ip, self::canonical_username( $username ) );
			$highest = max( $highest, $pair ? (int) $pair->attempts : 0 );
		}

		if ( $highest >= $after ) {
			return true;
		}

		// Distributed attack on one account: failures from
		// many IPs, none of which individually reaches the
		// threshold. Friction, not a lockout.
		return '' !== (string) $username
			&& $this->account_targeted_from_many_ips( self::canonical_username( $username ) );
	}

	/**
	 * Whether an account has recent failures from at least
	 * CAPTCHA_DISTRIBUTED_IPS distinct IPs. One bounded
	 * query over the attempts table; rows are re-filtered
	 * in PHP so the decision never depends on the query
	 * shape alone.
	 *
	 * @param string $canonical Canonical username.
	 * @return bool
	 */
	private function account_targeted_from_many_ips( $canonical ) {
		global $wpdb;

		$since = gmdate( 'Y-m-d H:i:s', $this->now() - HOUR_IN_SECONDS );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared, bounded.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT ip_address, username, last_attempt_at FROM %i WHERE username = %s AND last_attempt_at >= %s LIMIT %d',
				self::table_name(),
				$canonical,
				$since,
				self::STUFFING_QUERY_LIMIT
			)
		);

		$ips = array();
		foreach ( (array) $rows as $row ) {
			if ( isset( $row->ip_address, $row->username, $row->last_attempt_at )
				&& (string) $row->username === $canonical
				&& (string) $row->last_attempt_at >= $since ) {
				$ips[ (string) $row->ip_address ] = true;
			}
		}

		return count( $ips ) >= self::CAPTCHA_DISTRIBUTED_IPS;
	}

	/**
	 * Render the arithmetic CAPTCHA + honeypot on the login
	 * and WooCommerce login forms, only once required for
	 * this IP. Accessible: a real label, numeric input mode,
	 * no image, no external service. The answer lives only
	 * as an HMAC in a single-use transient.
	 *
	 * @return void
	 */
	public function render_captcha_field() {
		if ( ! $this->is_enabled() ) {
			return;
		}

		// Bot protection renders the login challenge (same
		// failure threshold) when it covers the login form.
		$bot = new BotProtection();
		if ( $bot->is_enabled() && $bot->form_covered( 'login' ) ) {
			return;
		}

		$ip = self::current_ip();

		// On a re-rendered form after a failed attempt the
		// username is known, which lets the distributed-
		// attack rule show the field for that account.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Reading the submitted username to decide whether to render the challenge; it is never output.
		$username = isset( $_POST['log'] ) ? sanitize_text_field( wp_unslash( $_POST['log'] ) ) : '';
		if ( '' === $username ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce username field, same purpose as above.
			$username = isset( $_POST['username'] ) ? sanitize_text_field( wp_unslash( $_POST['username'] ) ) : '';
		}

		if ( '' === $ip || ! $this->captcha_required( $ip, $username ) ) {
			return;
		}

		try {
			$first  = random_int( 11, 29 );
			$second = random_int( 3, 9 );
			$token  = bin2hex( random_bytes( 16 ) );
		} catch ( \Throwable $e ) {
			return;
		}

		set_transient(
			$this->captcha_transient_key( $token ),
			hash_hmac( 'sha256', (string) ( $first + $second ) . '|' . $ip, wp_salt( 'auth' ) . '|abss-captcha' ),
			self::CAPTCHA_TTL
		);
		?>
		<p>
			<label for="abss_captcha_answer">
				<?php
				echo esc_html(
					sprintf(
						/* translators: 1: first number, 2: second number. */
						__( 'Security question: what is %1$d + %2$d?', 'ab-security-shield' ),
						$first,
						$second
					)
				);
				?>
			</label>
			<input type="text" name="abss_captcha_answer" id="abss_captcha_answer" class="input" autocomplete="off" inputmode="numeric" required />
			<input type="hidden" name="abss_captcha_token" value="<?php echo esc_attr( $token ); ?>" />
			<input type="hidden" name="abss_captcha_signature" value="<?php echo esc_attr( $this->captcha_signature( $token ) ); ?>" />
		</p>
		<p style="display:none;" aria-hidden="true">
			<label for="abss_website"><?php echo esc_html__( 'Leave this field empty', 'ab-security-shield' ); ?></label>
			<input type="text" name="abss_website" id="abss_website" autocomplete="off" tabindex="-1" />
		</p>
		<?php
	}

	/**
	 * Whether this request looks like a login-form submission
	 * (core log field or WooCommerce username field), as
	 * opposed to API/application-password authentication.
	 *
	 * @return bool
	 */
	private function is_form_submission() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Detecting form shape only; credentials/CAPTCHA are verified separately.
		return isset( $_POST['log'] ) || isset( $_POST['username'] );
	}

	/**
	 * Verify a submitted CAPTCHA answer + honeypot. The
	 * challenge is consumed on any attempt, right or wrong,
	 * so answers cannot be guessed against one challenge.
	 *
	 * @param string $ip Visitor IP the challenge was issued to.
	 * @return bool
	 */
	public function verify_captcha_submission( $ip ) {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Login form is core's; the signed challenge itself is verified below.
		$honeypot  = isset( $_POST['abss_website'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_website'] ) ) : '';
		$token     = isset( $_POST['abss_captcha_token'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_captcha_token'] ) ) : '';
		$signature = isset( $_POST['abss_captcha_signature'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_captcha_signature'] ) ) : '';
		$answer    = isset( $_POST['abss_captcha_answer'] ) ? sanitize_text_field( wp_unslash( $_POST['abss_captcha_answer'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( '' !== $honeypot || '' === $token || '' === $answer
			|| ! hash_equals( $this->captcha_signature( $token ), $signature ) ) {
			return false;
		}

		$key    = $this->captcha_transient_key( $token );
		$stored = get_transient( $key );

		// Consume single-use, whatever happens next.
		set_transient( $key, '', 1 );
		delete_transient( $key );

		if ( ! is_string( $stored ) || '' === $stored ) {
			return false;
		}

		$expected = hash_hmac( 'sha256', trim( $answer ) . '|' . (string) $ip, wp_salt( 'auth' ) . '|abss-captcha' );

		return hash_equals( $stored, $expected );
	}

	/**
	 * Transient key for a CAPTCHA token (token itself is
	 * hashed so option names never carry it).
	 *
	 * @param string $token Challenge token.
	 * @return string
	 */
	private function captcha_transient_key( $token ) {
		return 'abss_captcha_' . hash( 'sha256', (string) $token );
	}

	/**
	 * Signature binding a CAPTCHA token to this site.
	 *
	 * @param string $token Challenge token.
	 * @return string
	 */
	private function captcha_signature( $token ) {
		return hash_hmac( 'sha256', (string) $token, wp_salt( 'auth' ) . '|abss-captcha-token' );
	}

	/**
	 * Credential-stuffing detection over the attempts table:
	 * distinct usernames per IP and distinct IPs per account
	 * within the last hour. Two bounded queries (hard row
	 * cap), deduplicated per subject for an hour, reporting
	 * only — lockouts remain the enforcement mechanism.
	 *
	 * @param string $ip        Visitor IP.
	 * @param string $canonical Canonical username.
	 * @param int    $now       Current Unix timestamp.
	 * @return void
	 */
	private function detect_credential_stuffing( $ip, $canonical, $now ) {
		global $wpdb;

		$since = gmdate( 'Y-m-d H:i:s', $now - HOUR_IN_SECONDS );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared, bounded.
		$by_ip = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT ip_address, username, last_attempt_at FROM %i WHERE ip_address = %s AND username <> %s AND last_attempt_at >= %s LIMIT %d',
				self::table_name(),
				$ip,
				self::IP_LIMIT_USERNAME,
				$since,
				self::STUFFING_QUERY_LIMIT
			)
		);

		$usernames = array();
		foreach ( (array) $by_ip as $row ) {
			if ( isset( $row->ip_address, $row->username, $row->last_attempt_at )
				&& (string) $row->ip_address === (string) $ip
				&& (string) $row->last_attempt_at >= $since
				&& self::IP_LIMIT_USERNAME !== $row->username ) {
				$usernames[ (string) $row->username ] = true;
			}
		}

		if ( count( $usernames ) >= self::STUFFING_USERNAMES_PER_IP ) {
			$this->report_stuffing(
				'ip:' . $ip,
				sprintf(
					/* translators: 1: distinct username count, 2: IP address. */
					__( 'Credential stuffing suspected: %1$d different usernames were tried from IP %2$s within one hour.', 'ab-security-shield' ),
					count( $usernames ),
					$ip
				),
				$ip,
				$canonical
			);
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared, bounded.
		$by_account = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT ip_address, username, last_attempt_at FROM %i WHERE username = %s AND last_attempt_at >= %s LIMIT %d',
				self::table_name(),
				$canonical,
				$since,
				self::STUFFING_QUERY_LIMIT
			)
		);

		$ips = array();
		foreach ( (array) $by_account as $row ) {
			if ( isset( $row->ip_address, $row->username, $row->last_attempt_at )
				&& (string) $row->last_attempt_at >= $since
				&& (string) $row->username === $canonical ) {
				$ips[ (string) $row->ip_address ] = true;
			}
		}

		if ( count( $ips ) >= self::STUFFING_IPS_PER_ACCOUNT ) {
			$this->report_stuffing(
				'account:' . $canonical,
				sprintf(
					/* translators: 1: username, 2: distinct IP count. */
					__( 'Credential stuffing suspected: account %1$s was tried from %2$d different IP addresses within one hour.', 'ab-security-shield' ),
					$canonical,
					count( $ips )
				),
				$ip,
				$canonical
			);
		}
	}

	/**
	 * Log + announce a stuffing detection, once per subject
	 * per hour. Usernames/IPs only, never passwords.
	 *
	 * @param string $subject     Dedupe subject.
	 * @param string $description Event description.
	 * @param string $ip          Visitor IP.
	 * @param string $canonical   Canonical username.
	 * @return void
	 */
	private function report_stuffing( $subject, $description, $ip, $canonical ) {
		$key = 'abss_stuffing_' . hash( 'sha256', $subject );

		if ( false !== get_transient( $key ) ) {
			return;
		}

		set_transient( $key, 1, HOUR_IN_SECONDS );

		( new ActivityLog( $this->clock ) )->log(
			'credential_stuffing',
			$description,
			array(
				'user_id'    => 0,
				'user_login' => (string) $canonical,
				'ip_address' => (string) $ip,
			)
		);

		/**
		 * Fires when credential stuffing is suspected.
		 *
		 * @param string $subject Dedupe subject (ip:... or account:...).
		 * @param string $ip      Visitor IP address.
		 */
		do_action( 'abss_credential_stuffing_detected', $subject, (string) $ip );
	}

	/**
	 * Whether this IP + username is currently locked out.
	 *
	 * @param string $ip       IP address.
	 * @param string $username Submitted username or email.
	 * @return bool
	 */
	public function is_locked( $ip, $username ) {
		$record = $this->get_record( $ip, self::canonical_username( $username ) );

		return null !== $record && $this->record_is_locked( $record, $this->now() );
	}

	/**
	 * Whether this IP is locked out across all usernames.
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public function is_ip_locked( $ip ) {
		if ( (int) Settings::get( 'login_ip_max_failures', 20 ) <= 0 ) {
			return false;
		}

		$record = $this->get_record( $ip, self::IP_LIMIT_USERNAME );

		return null !== $record && $this->record_is_locked( $record, $this->now() );
	}

	/**
	 * Remove a lockout/failure record (admin unlock, login success).
	 *
	 * @param string $ip       IP address.
	 * @param string $username Username or email.
	 * @return bool Whether a row was deleted.
	 */
	public function unlock( $ip, $username ) {
		global $wpdb;

		// The lockouts screen passes the raw sentinel for a
		// per-IP row; canonical_username() would rewrite it.
		$row_key = self::IP_LIMIT_USERNAME === $username
			? self::IP_LIMIT_USERNAME
			: self::canonical_username( $username );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; values are bound by $wpdb->delete().
		$deleted = $wpdb->delete(
			self::table_name(),
			array(
				'ip_address' => $ip,
				'username'   => $row_key,
			),
			array( '%s', '%s' )
		);

		return false !== $deleted && $deleted > 0;
	}

	/**
	 * Currently locked rows, soonest expiry first.
	 *
	 * @param int $limit Maximum rows to return.
	 * @return array<int,object>
	 */
	public function current_lockouts( $limit = 100 ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT ip_address, username, attempts, locked_until, last_attempt_at FROM %i WHERE locked_until > %s ORDER BY locked_until ASC LIMIT %d',
				self::table_name(),
				gmdate( 'Y-m-d H:i:s', $this->now() ),
				max( 1, min( 500, (int) $limit ) )
			)
		);

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Number of currently locked IP + username pairs.
	 *
	 * @return int
	 */
	public function count_current_lockouts() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE locked_until > %s',
				self::table_name(),
				gmdate( 'Y-m-d H:i:s', $this->now() )
			)
		);

		return (int) $count;
	}

	/**
	 * Whether an IP is on the admin allowlist.
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public function is_allowlisted( $ip ) {
		$allowlist = Settings::get( 'login_allowlist', array() );

		if ( ! is_array( $allowlist ) ) {
			return false;
		}

		// Compare canonical forms so IPv6 spelling variants and
		// IPv4-mapped addresses match however they were typed.
		$canonical = ClientIp::canonical_ip( (string) $ip );

		if ( '' === $canonical ) {
			return false;
		}

		foreach ( $allowlist as $entry ) {
			if ( is_string( $entry ) && ClientIp::canonical_ip( $entry ) === $canonical ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * The visitor IP address.
	 *
	 * Delegates to ClientIp: REMOTE_ADDR only by default;
	 * forwarded headers are trusted only when the owner has
	 * configured a trusted proxy mode that matches the real
	 * setup. Kept here because callers across the plugin use it.
	 *
	 * @return string Valid IPv4/IPv6 address, or empty string.
	 */
	public static function current_ip() {
		return ClientIp::current_ip();
	}

	/**
	 * Normalise a submitted identifier so alternating username/email
	 * or letter case cannot bypass the counter.
	 *
	 * Existing accounts resolve to their canonical user_login.
	 * Unknown identifiers are lowercased and length-capped.
	 *
	 * @param string $identifier Submitted username or email.
	 * @return string
	 */
	public static function canonical_username( $identifier ) {
		$identifier = trim( (string) $identifier );
		$user       = false;

		if ( is_email( $identifier ) ) {
			$user = get_user_by( 'email', $identifier );
		}

		if ( ! $user ) {
			$user = get_user_by( 'login', $identifier );
		}

		if ( $user && isset( $user->user_login ) ) {
			$login = strtolower( (string) $user->user_login );
			return self::IP_LIMIT_USERNAME === $login ? $login . '-user' : $login;
		}

		$canonical = substr( strtolower( sanitize_text_field( $identifier ) ), 0, 191 );

		// Never let a submission address the per-IP counter row.
		return self::IP_LIMIT_USERNAME === $canonical ? $canonical . '-user' : $canonical;
	}

	/**
	 * Login attempts table name.
	 *
	 * @return string
	 */
	public static function table_name() {
		global $wpdb;

		return $wpdb->prefix . 'abss_login_attempts';
	}

	/**
	 * Create/upgrade the table when the schema version is behind.
	 * Runs on activation and after plugin updates without reactivation.
	 *
	 * @return void
	 */
	public static function ensure_table_if_needed() {
		if ( (int) get_option( self::DB_VERSION_OPTION, 0 ) >= self::DB_VERSION ) {
			return;
		}

		self::create_table();
		update_option( self::DB_VERSION_OPTION, self::DB_VERSION, false );
	}

	/**
	 * Create the login attempts table via dbDelta.
	 *
	 * @return void
	 */
	public static function create_table() {
		global $wpdb;

		if ( ! function_exists( 'dbDelta' ) && file_exists( ABSPATH . 'wp-admin/includes/upgrade.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		}

		$table   = self::table_name();
		$charset = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			ip_address varchar(45) NOT NULL,
			username varchar(191) NOT NULL,
			attempts int(10) unsigned NOT NULL DEFAULT 0,
			locked_until datetime DEFAULT NULL,
			last_attempt_at datetime NOT NULL,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY ip_username (ip_address, username),
			KEY locked_until (locked_until),
			KEY last_attempt_at (last_attempt_at)
		) {$charset};";

		dbDelta( $sql );
	}

	/**
	 * Fetch one record by IP + canonical username.
	 *
	 * @param string $ip        IP address.
	 * @param string $canonical Canonical username.
	 * @return object|null
	 */
	private function get_record( $ip, $canonical ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT ip_address, username, attempts, locked_until, last_attempt_at FROM %i WHERE ip_address = %s AND username = %s',
				self::table_name(),
				$ip,
				$canonical
			)
		);

		return $row ? $row : null;
	}

	/**
	 * Atomically increment the failure count for an existing,
	 * unlocked row. Returns rows updated (0 or 1).
	 *
	 * @param string $ip        IP address.
	 * @param string $canonical Canonical username.
	 * @param int    $max       Maximum attempts before lockout.
	 * @param string $now_str   Current UTC datetime.
	 * @param string $stale_str Windows started before this are expired:
	 *                          the count and window restart. The
	 *                          window is fixed from the first
	 *                          failure (created_at), so a slow drip
	 *                          cannot accumulate forever.
	 * @param string $lock_str  Lockout expiry UTC datetime.
	 * @return int
	 */
	private function atomic_increment( $ip, $canonical, $max, $now_str, $stale_str, $lock_str ) {
		global $wpdb;

		// Assignment order matters: MySQL evaluates UPDATE
		// assignments left to right using already-updated
		// values, SQLite uses pre-update values throughout.
		// locked_until is therefore assigned FIRST, computed
		// from the pre-update attempts (+1 for this failure);
		// attempts is assigned after, and created_at (the
		// window start both CASEs read) after that, so no
		// assignment reads a value an earlier one changed.
		// With attempts first, MySQL would read the new count
		// and add 1 again, locking one attempt early.
		// CASE/UPDATE is portable.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET locked_until = CASE WHEN (CASE WHEN created_at < %s THEN 1 ELSE attempts + 1 END) >= %d THEN %s ELSE NULL END, attempts = CASE WHEN created_at < %s THEN 1 ELSE attempts + 1 END, created_at = CASE WHEN created_at < %s THEN %s ELSE created_at END, last_attempt_at = %s WHERE ip_address = %s AND username = %s AND (locked_until IS NULL OR locked_until <= %s)',
				self::table_name(),
				$stale_str,
				$max,
				$lock_str,
				$stale_str,
				$stale_str,
				$now_str,
				$now_str,
				$ip,
				$canonical,
				$now_str
			)
		);

		return false === $updated ? 0 : (int) $updated;
	}

	/**
	 * Insert the first failure row for an IP + username pair.
	 *
	 * @param string $ip        IP address.
	 * @param string $canonical Canonical username.
	 * @param int    $max       Maximum attempts before lockout.
	 * @param string $now_str   Current UTC datetime.
	 * @param string $lock_str  Lockout expiry UTC datetime.
	 * @return bool Whether the row was inserted.
	 */
	private function insert_record( $ip, $canonical, $max, $now_str, $lock_str ) {
		global $wpdb;

		// Duplicate-key failure is an expected outcome here
		// (atomic claim/race), not an error to display/log.
		$abss_suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
		$inserted = $wpdb->insert(
			self::table_name(),
			array(
				'ip_address'      => $ip,
				'username'        => $canonical,
				'attempts'        => 1,
				'locked_until'    => $max <= 1 ? $lock_str : null,
				'last_attempt_at' => $now_str,
				'created_at'      => $now_str,
			),
			array( '%s', '%s', '%d', '%s', '%s', '%s' )
		);
		$wpdb->suppress_errors( $abss_suppress );

		return false !== $inserted;
	}

	/**
	 * Delete stale rows and enforce the row cap. Runs on write,
	 * in bounded batches, so the table cannot grow without limit.
	 *
	 * @param int $now Current Unix timestamp.
	 * @return void
	 */
	private function prune( $now ) {
		global $wpdb;

		$stale_before = gmdate( 'Y-m-d H:i:s', $now - ( self::RETENTION_DAYS * DAY_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE last_attempt_at < %s LIMIT 500',
				self::table_name(),
				$stale_before
			)
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$total = (int) $wpdb->get_var(
			$wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::table_name() )
		);

		if ( $total > self::MAX_ROWS ) {
			$excess = min( 500, $total - self::MAX_ROWS );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement. Currently locked rows are never pruned by the cap.
			$wpdb->query(
				$wpdb->prepare(
					'DELETE FROM %i WHERE locked_until IS NULL OR locked_until < %s ORDER BY last_attempt_at ASC LIMIT %d',
					self::table_name(),
					gmdate( 'Y-m-d H:i:s', $now ),
					$excess
				)
			);
		}
	}

	/**
	 * Whether a record's lockout is still active.
	 *
	 * @param object $record Database row.
	 * @param int    $now    Current Unix timestamp.
	 * @return bool
	 */
	private function record_is_locked( $record, $now ) {
		if ( empty( $record->locked_until ) ) {
			return false;
		}

		$locked_until = strtotime( $record->locked_until . ' UTC' );

		return false !== $locked_until && $locked_until > $now;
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
