<?php
/**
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
 * Emergency bypass: define ABSS_DISABLE_LOGIN_PROTECTION as true
 * in wp-config.php and this module registers no auth hooks.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use WP_Error;

defined( 'ABSPATH' ) || exit;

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
	 * Clock callback returning a Unix timestamp. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock Optional clock for tests.
	 */
	public function __construct( $clock = null ) {
		$this->clock = $clock;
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

		return $counted;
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
	public function record_success( $user_login, $user = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP_User is part of the wp_login action signature.
		if ( self::is_bypassed() || ! is_string( $user_login ) || '' === $user_login ) {
			return;
		}

		$ip = self::current_ip();

		if ( '' !== $ip ) {
			$this->unlock( $ip, $user_login );
		}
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
