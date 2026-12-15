<?php
/**
 * Per-IP, per-endpoint-group request rate limiting for the WAF.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

defined( 'ABSPATH' ) || exit;

/*
Per-IP, per-endpoint-group request rate limiting for the WAF.

Counters are fixed one-minute windows stored in the
wp_abss_rate_limits table, keyed by a SHA-256 hash of
IP + endpoint group + window start, so no raw IP address
is stored. The increment is a single atomic UPDATE
(hit_count = hit_count + 1) computed by the database, so
concurrent requests — including requests served by
different PHP workers or different web servers sharing
one database ("distributed" in the only sense a plugin
can offer) — cannot read the same count and overwrite
each other the way the previous transient
read-modify-write counters could. The first request in a
window INSERTs the bucket; a concurrent first request
loses on the unique bucket key and retries the atomic
UPDATE once. This UPDATE/INSERT-retry shape is portable
across MySQL and SQLite (the WordPress SQLite integration
used on the test site); no vendor upsert syntax
(INSERT ... ON DUPLICATE KEY UPDATE / ON CONFLICT) is
used. The count is read back after the increment, so
under a simultaneous burst a request can observe a count
that includes a few later increments and be limited
marginally early — conservative, never late.

If the table cannot be created or written (database
error), counting falls back to the previous transient
counters rather than failing open silently, and the
result reports storage = 'transient_fallback' so the
degradation is visible to callers/tests. Expired buckets
are deleted in bounded batches by an hourly cron
(abss_rate_limit_cleanup); the same table also holds the
WAF daily coverage counters under 'coverage' buckets
with a 31-day expiry. Coverage is aggregated in the
object cache and flushed in batches (see
Waf::record_coverage()), so an ordinary frontend hit
does no database write for coverage; only the periodic
flush adds its accumulated delta here.

Defaults are deliberately conservative to avoid breaking
real sites (monitor mode is still the WAF default, so by
default an exceeded limit only logs):

- login and xmlrpc groups: 30 requests/minute/IP, counted
	on POST only (page views of wp-login.php are not counted,
	so a shared office NAT browsing the login page is safe).
- rest and general groups: off unless the owner sets
	waf_rate_limit_per_minute, because legitimate REST/admin
	traffic (Gutenberg autosave, WooCommerce AJAX) is bursty.
- waf_rate_limit_per_minute > 0 applies that limit to every
	group. waf_rate_limit_enabled = false disables all of it.
- Allowlisted IPs and (unless waf_inspect_admins is on)
	administrators are exempt; an unknown/empty IP fails open.
- Local recovery is never rate limited. A CLI process
	(php_sapi_name() === 'cli', or the WP_CLI constant) is
	exempt for every group: it already has local code
	execution, no remote request can become the CLI SAPI,
	and counting it only breaks WP-CLI/cron recovery when a
	low general limit is configured. Loopback HTTP is
	exempt for the general group only (wp-admin counts as
	general), and only when REMOTE_ADDR itself is exactly
	127.0.0.1 or ::1 AND the resolved client IP is also
	loopback — forwarded headers (X-Forwarded-For and
	friends) can therefore never grant the exemption, and
	a local reverse proxy forwarding a real visitor (whose
	resolved IP is public) does not exempt that visitor.
	Login/XML-RPC/REST limits still apply to loopback HTTP,
	so a local service or SSRF cannot brute-force
	credentials uncounted; true recovery belongs on CLI,
	which is exempt above.
*/

/**
 * Fixed-window atomic database rate limiter, grouped by endpoint.
 */
class WafRateLimit {

	/**
	 * Built-in per-minute limits used when
	 * waf_rate_limit_per_minute is 0 (the default).
	 *
	 * @var array<string,int>
	 */
	const DEFAULT_LIMITS = array(
		'login'   => 30,
		'xmlrpc'  => 30,
		'rest'    => 0,
		'general' => 0,
	);

	/**
	 * Window length in seconds.
	 */
	const WINDOW_SECONDS = 60;

	/**
	 * Hourly cleanup cron hook for expired buckets.
	 */
	const CLEANUP_CRON_HOOK = 'abss_rate_limit_cleanup';

	/**
	 * Option storing this table's schema version. Separate
	 * from the shared abss_db_version (login/activity) so
	 * this table can migrate independently.
	 */
	const DB_VERSION_OPTION = 'abss_rate_limit_db_version';

	/**
	 * Current schema version for the rate-limit table.
	 */
	const DB_VERSION = 1;

	/**
	 * Maximum expired rows deleted per cleanup run.
	 */
	const CLEANUP_BATCH = 1000;

	/**
	 * Clock callback returning a Unix timestamp. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Injected request context for the local-recovery
	 * exemption (sapi, wp_cli, remote_addr), or null to
	 * read the real process/request. Injectable because
	 * the unit tests themselves run under the CLI SAPI and
	 * must be able to simulate a web request; an injected
	 * context with missing keys fails closed (not CLI, no
	 * loopback), never open.
	 *
	 * @var array{sapi?:string,wp_cli?:bool,remote_addr?:string}|null
	 */
	private $context;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock   Optional clock for tests.
	 * @param array|null    $context Optional sapi/wp_cli/remote_addr context for tests.
	 */
	public function __construct( $clock = null, $context = null ) {
		$this->clock   = $clock;
		$this->context = is_array( $context ) ? $context : null;
	}

	/**
	 * Register the cleanup cron and keep its schedule in
	 * sync with the enabled setting. Table creation is
	 * migration-safe: it runs here (plugin load), on
	 * activation, and lazily before first use, gated by
	 * the schema-version option so it is a no-op once done.
	 *
	 * @return void
	 */
	public function register() {
		self::ensure_table_if_needed();
		add_action( self::CLEANUP_CRON_HOOK, array( $this, 'cleanup_expired' ) );
		$this->sync_cleanup_schedule();
	}

	/**
	 * Rate-limit table name.
	 *
	 * @return string
	 */
	public static function table_name() {
		global $wpdb;

		return $wpdb->prefix . 'abss_rate_limits';
	}

	/**
	 * Create the table when the schema version is behind.
	 * Safe on every load/activation: one option read when
	 * current, dbDelta only when behind.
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
	 * Create the rate-limit table via dbDelta.
	 *
	 * The bucket_key column is the primary key: one row per hashed
	 * IP+group+window (or coverage day+kind) bucket, which
	 * is what makes the insert-retry race safe.
	 *
	 * @return void
	 */
	public static function create_table() {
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

		$table   = self::table_name();
		$charset = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table} (
			bucket_key varchar(64) NOT NULL,
			endpoint_group varchar(20) NOT NULL DEFAULT 'general',
			window_start bigint(20) unsigned NOT NULL DEFAULT 0,
			hit_count int(10) unsigned NOT NULL DEFAULT 0,
			expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
			updated_at bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (bucket_key),
			KEY expires_at (expires_at),
			KEY endpoint_group (endpoint_group)
		) {$charset};";

		dbDelta( $sql );
	}

	/**
	 * Read a setting, tolerating keys the settings sanitiser
	 * does not know yet (pre-integration fallback): unknown
	 * keys fall back to the raw stored value, which every
	 * caller here validates/clamps before use.
	 *
	 * @param string $key      Setting key.
	 * @param mixed  $fallback Default when unset everywhere.
	 * @return mixed
	 */
	public static function setting( $key, $fallback ) {
		$value = Settings::get( $key, null );

		if ( null !== $value ) {
			return $value;
		}

		$raw = get_option( Settings::OPTION_NAME, array() );

		return is_array( $raw ) && array_key_exists( $key, $raw ) ? $raw[ $key ] : $fallback;
	}

	/**
	 * Effective per-minute limit for an endpoint group.
	 * 0 means the group is not rate limited.
	 *
	 * @param string $group Endpoint group (login/xmlrpc/rest/general).
	 * @return int
	 */
	public function limit_for_group( $group ) {
		if ( ! (bool) self::setting( 'waf_rate_limit_enabled', true ) ) {
			return 0;
		}

		$configured = self::setting( 'waf_rate_limit_per_minute', 0 );
		$configured = is_numeric( $configured ) ? max( 0, min( 10000, (int) $configured ) ) : 0;

		if ( $configured > 0 ) {
			return $configured;
		}

		return isset( self::DEFAULT_LIMITS[ $group ] ) ? self::DEFAULT_LIMITS[ $group ] : 0;
	}

	/**
	 * Whether this request is exempt from counting:
	 * allowlisted IP, unknown IP (an undetectable IP must
	 * fail open, never lock out a whole site behind one
	 * shared empty key), CLI process (every group), or
	 * loopback HTTP (general group only). See the file
	 * header for why the loopback scope is general-only
	 * and why headers can never grant it.
	 *
	 * @param string $ip    Resolved visitor IP.
	 * @param string $group Endpoint group.
	 * @return bool
	 */
	public function is_exempt( $ip, $group = 'general' ) {
		if ( ! is_string( $ip ) || '' === $ip ) {
			return true;
		}

		if ( ( new LoginProtection() )->is_allowlisted( $ip ) ) {
			return true;
		}

		$context = $this->request_context();

		// CLI recovery (WP-CLI, system cron, imports): a
		// local process with code execution already; exact
		// SAPI match only, so the built-in web server
		// ('cli-server') and every web SAPI still count.
		if ( 'cli' === $context['sapi'] || $context['wp_cli'] ) {
			return true;
		}

		// Loopback HTTP, general group only. REMOTE_ADDR is
		// the direct connection set by the server — never a
		// forwarded header — and the resolved client IP must
		// also be loopback, so a local reverse proxy
		// forwarding a public visitor does not exempt them,
		// and a spoofed X-Forwarded-For: 127.0.0.1 from a
		// remote address grants nothing.
		return 'general' === $group
			&& self::is_loopback_address( $context['remote_addr'] )
			&& self::is_loopback_address( $ip );
	}

	/**
	 * Whether an address is exactly IPv4 or IPv6 loopback.
	 * The wider 127.0.0.0/8 range is deliberately not
	 * exempt: only the two addresses a local recovery
	 * request actually arrives from.
	 *
	 * @param string $address Address to test.
	 * @return bool
	 */
	private static function is_loopback_address( $address ) {
		return is_string( $address )
			&& in_array( trim( $address ), array( '127.0.0.1', '::1' ), true );
	}

	/**
	 * SAPI / WP-CLI / REMOTE_ADDR context: the injected
	 * test context when given (missing keys fail closed),
	 * otherwise the real process and direct connection.
	 * Forwarded headers are never read here.
	 *
	 * @return array{sapi:string,wp_cli:bool,remote_addr:string}
	 */
	private function request_context() {
		if ( null !== $this->context ) {
			return array(
				'sapi'        => isset( $this->context['sapi'] ) && is_string( $this->context['sapi'] )
					? $this->context['sapi'] : '',
				'wp_cli'      => ! empty( $this->context['wp_cli'] ),
				'remote_addr' => isset( $this->context['remote_addr'] ) && is_string( $this->context['remote_addr'] )
					? $this->context['remote_addr'] : '',
			);
		}

		return array(
			'sapi'        => (string) php_sapi_name(),
			'wp_cli'      => defined( 'WP_CLI' ) && WP_CLI,
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared exactly to 127.0.0.1/::1 only; never output or stored.
			'remote_addr' => isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] )
				? trim( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- See above.
		);
	}

	/**
	 * Count one request and report whether it is over the limit.
	 *
	 * The counter increments even for over-limit requests, so
	 * a continuing flood stays over the limit until the window
	 * rolls over; retry_after is the seconds left in the window.
	 *
	 * @param string   $ip    Visitor IP.
	 * @param string   $group Endpoint group.
	 * @param int|null $limit Explicit limit; null reads settings.
	 * @return array{allowed:bool,count:int,limit:int,group:string,retry_after:int,exempt:bool,storage:string}
	 */
	public function check( $ip, $group, $limit = null ) {
		$group = isset( self::DEFAULT_LIMITS[ $group ] ) ? $group : 'general';
		$limit = null === $limit ? $this->limit_for_group( $group ) : max( 0, (int) $limit );

		$result = array(
			'allowed'     => true,
			'count'       => 0,
			'limit'       => $limit,
			'group'       => $group,
			'retry_after' => 0,
			'exempt'      => false,
			'storage'     => 'database',
		);

		if ( 0 === $limit ) {
			return $result;
		}

		if ( $this->is_exempt( $ip, $group ) ) {
			$result['exempt'] = true;
			return $result;
		}

		$now          = $this->now();
		$window_start = $now - ( $now % self::WINDOW_SECONDS );
		$bucket_key   = hash( 'sha256', $ip . '|' . $group . '|' . $window_start );
		$expires_at   = $window_start + self::WINDOW_SECONDS + 60;

		$count = self::atomic_increment_bucket( $bucket_key, $group, $window_start, $expires_at, $now );

		if ( null === $count ) {
			// Database unavailable: fall back to the old
			// transient counter instead of failing open.
			$count             = $this->transient_increment( $ip, $group, $window_start );
			$result['storage'] = 'transient_fallback';
		}

		$result['count']       = $count;
		$result['allowed']     = $count <= $limit;
		$result['retry_after'] = $result['allowed']
			? 0
			: self::WINDOW_SECONDS - ( $now % self::WINDOW_SECONDS );

		return $result;
	}

	/**
	 * Atomically increment one bucket by one and return
	 * its new count, or null when the database write
	 * failed.
	 *
	 * @param string $bucket_key   SHA-256 hex bucket key.
	 * @param string $group        Endpoint group label.
	 * @param int    $window_start Window start timestamp.
	 * @param int    $expires_at   Expiry timestamp for cleanup.
	 * @param int    $now          Current timestamp.
	 * @return int|null New count, or null on database failure.
	 */
	public static function atomic_increment_bucket( $bucket_key, $group, $window_start, $expires_at, $now ) {
		if ( ! self::atomic_add_bucket( $bucket_key, $group, $window_start, $expires_at, $now, 1 ) ) {
			return null;
		}

		global $wpdb;

		try {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$count = $wpdb->get_var(
				$wpdb->prepare(
					'SELECT hit_count FROM %i WHERE bucket_key = %s',
					self::table_name(),
					$bucket_key
				)
			);

			return null === $count ? null : max( 1, (int) $count );
		} catch ( Throwable $e ) {
			return null;
		}
	}

	/**
	 * Atomically add a delta to one bucket. Used by the
	 * periodic WAF coverage flush, which writes one
	 * accumulated delta per day/kind instead of one
	 * increment per request.
	 *
	 * Portable MySQL/SQLite shape: atomic UPDATE first
	 * (hit_count = hit_count + delta, computed by the
	 * database); on 0 rows, INSERT the bucket at the
	 * delta; if the INSERT loses a race on the primary
	 * key, retry the atomic UPDATE once. No vendor
	 * upsert syntax is used.
	 *
	 * @param string $bucket_key   SHA-256 hex bucket key.
	 * @param string $group        Endpoint group label.
	 * @param int    $window_start Window start timestamp.
	 * @param int    $expires_at   Expiry timestamp for cleanup.
	 * @param int    $now          Current timestamp.
	 * @param int    $delta        Amount to add (positive).
	 * @return bool True when the delta was recorded.
	 */
	public static function atomic_add_bucket( $bucket_key, $group, $window_start, $expires_at, $now, $delta ) {
		global $wpdb;

		$delta = (int) $delta;
		if ( $delta <= 0 ) {
			return true;
		}
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return false;
		}

		try {
			self::ensure_table_if_needed();

			$updated = self::atomic_update( $bucket_key, $now, $delta );

			if ( 0 === $updated ) {
				// First write in this bucket. A concurrent
				// first write may win the insert; the primary
				// key then rejects ours and we retry the
				// atomic update once.
				// Duplicate-key failure is an expected outcome here
				// (atomic claim/race), not an error to display/log.
				$abss_suppress = $wpdb->suppress_errors( true );
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
				$inserted = $wpdb->insert(
					self::table_name(),
					array(
						'bucket_key'     => $bucket_key,
						'endpoint_group' => substr( (string) $group, 0, 20 ),
						'window_start'   => (int) $window_start,
						'hit_count'      => $delta,
						'expires_at'     => (int) $expires_at,
						'updated_at'     => (int) $now,
					),
					array( '%s', '%s', '%d', '%d', '%d', '%d' )
				);
				$wpdb->suppress_errors( $abss_suppress );

				if ( false === $inserted ) {
					$updated = self::atomic_update( $bucket_key, $now, $delta );
					if ( 0 === $updated ) {
						return false;
					}
				}
			}

			return true;
		} catch ( Throwable $e ) {
			return false;
		}
	}

	/**
	 * Read bucket counts by key (coverage reporting).
	 *
	 * @param string[] $bucket_keys Bucket keys to read.
	 * @return array<string,int> Key => count (missing keys absent).
	 */
	public static function bucket_counts( array $bucket_keys ) {
		global $wpdb;

		$counts = array();

		if ( empty( $bucket_keys ) || ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return $counts;
		}

		try {
			// Chunked: 31 days of coverage is 124 keys, and
			// one unbounded IN (...) is not portable.
			foreach ( array_chunk( array_values( $bucket_keys ), 64 ) as $keys ) {
				$placeholders = implode( ', ', array_fill( 0, count( $keys ), '%s' ) );
				$args         = array_merge( array( self::table_name() ), $keys );

				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
				$rows = $wpdb->get_results(
					// phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- One %s placeholder per bucket key is generated above; sniff cannot count them.
					$wpdb->prepare(
						// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Only generated %s placeholders are interpolated; every value goes through prepare().
						"SELECT bucket_key, hit_count FROM %i WHERE bucket_key IN ({$placeholders})",
						$args
					)
				);

				foreach ( (array) $rows as $row ) {
					if ( isset( $row->bucket_key ) ) {
						$counts[ (string) $row->bucket_key ] = isset( $row->hit_count ) ? max( 0, (int) $row->hit_count ) : 0;
					}
				}
			}
		} catch ( Throwable $e ) {
			return array();
		}

		return $counts;
	}

	/**
	 * Delete expired buckets in one bounded batch.
	 *
	 * Select-then-delete by key keeps the statement
	 * portable: DELETE ... LIMIT is MySQL-only (SQLite
	 * needs a compile option), and DELETE with a same-table
	 * subquery is rejected by MySQL.
	 *
	 * @return int Rows deleted.
	 */
	public function cleanup_expired() {
		global $wpdb;

		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return 0;
		}

		try {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$keys = $wpdb->get_col(
				$wpdb->prepare(
					'SELECT bucket_key FROM %i WHERE expires_at < %d ORDER BY expires_at ASC LIMIT %d',
					self::table_name(),
					$this->now(),
					self::CLEANUP_BATCH
				)
			);

			$keys = is_array( $keys ) ? array_values( array_filter( $keys, 'is_string' ) ) : array();

			if ( empty( $keys ) ) {
				return 0;
			}

			$placeholders = implode( ', ', array_fill( 0, count( $keys ), '%s' ) );
			$args         = array_merge( array( self::table_name() ), $keys );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$deleted = $wpdb->query(
				// phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- One %s placeholder per expired key is generated above; sniff cannot count them.
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Only generated %s placeholders are interpolated; every value goes through prepare().
					"DELETE FROM %i WHERE bucket_key IN ({$placeholders})",
					$args
				)
			);

			return false === $deleted ? 0 : (int) $deleted;
		} catch ( Throwable $e ) {
			return 0;
		}
	}

	/**
	 * One atomic delta UPDATE. Returns rows updated.
	 *
	 * @param string $bucket_key Bucket key.
	 * @param int    $now        Current timestamp.
	 * @param int    $delta      Amount to add.
	 * @return int
	 */
	private static function atomic_update( $bucket_key, $now, $delta = 1 ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement. The addition is computed by the database, so concurrent requests cannot lose counts.
		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET hit_count = hit_count + %d, updated_at = %d WHERE bucket_key = %s',
				self::table_name(),
				max( 1, (int) $delta ),
				(int) $now,
				$bucket_key
			)
		);

		return false === $updated ? 0 : (int) $updated;
	}

	/**
	 * Transient fallback counter (database unavailable).
	 * Read-modify-write, therefore not atomic — used only
	 * when the table cannot be written, and reported as
	 * such in the result.
	 *
	 * @param string $ip           Visitor IP.
	 * @param string $group        Endpoint group.
	 * @param int    $window_start Window start timestamp.
	 * @return int
	 */
	private function transient_increment( $ip, $group, $window_start ) {
		$key   = 'abss_rl_' . hash( 'sha256', $ip . '|' . $group . '|' . intdiv( $window_start, self::WINDOW_SECONDS ) );
		$count = get_transient( $key );
		$count = false === $count ? 1 : (int) $count + 1;

		set_transient( $key, $count, self::WINDOW_SECONDS + 60 );

		return $count;
	}

	/**
	 * Keep the hourly cleanup schedule in sync with the
	 * enabled setting. Coverage buckets share the table,
	 * so cleanup also runs while coverage stats are on.
	 *
	 * @return void
	 */
	private function sync_cleanup_schedule() {
		if ( ! function_exists( 'wp_next_scheduled' ) ) {
			return;
		}

		$wanted = (bool) self::setting( 'waf_rate_limit_enabled', true )
			|| (bool) self::setting( 'waf_coverage_stats_enabled', true );

		if ( $wanted ) {
			if ( ! wp_next_scheduled( self::CLEANUP_CRON_HOOK ) ) {
				wp_schedule_event( $this->now() + HOUR_IN_SECONDS, 'hourly', self::CLEANUP_CRON_HOOK );
			}
		} elseif ( wp_next_scheduled( self::CLEANUP_CRON_HOOK ) ) {
			wp_clear_scheduled_hook( self::CLEANUP_CRON_HOOK );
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
