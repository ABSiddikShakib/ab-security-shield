<?php
/**
 * Central management: one hub dashboard for many client sites.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

defined( 'ABSPATH' ) || exit;

/*
Central management (2.3.2). The same plugin runs in one of
three roles (Settings key central_role):

- standalone (default): historical behaviour. No agent
	endpoints answer, no hub cron runs, nothing changes.
- agent (client site): exposes HMAC-signed REST endpoints
	under abss/v1/agent/* to ONE paired hub: status counts,
	export-safe settings pull/push, scan triggers and alert
	counts. Counts and setting values only — never secrets,
	file contents, finding details or visitor IPs.
- hub (dashboard site): keeps a registry of paired sites,
	refreshes their status (hourly cron + manual), pushes
	settings profiles, triggers scans and emails the owner
	when a site turns critical/offline.

Pairing: an agent administrator generates a one-time code
(128 bits from random_bytes(), only its SHA-256 hash is
stored, 15-minute expiry, single use, attempt rate-limited).
The hub exchanges the code once for a long-term shared
secret (256 bits). The secret is stored AES-256-GCM
encrypted at rest on BOTH sides, keyed from each site's own
salts (domain-separated), so a database leak alone does not
reveal it; database + salts together do. Treat the hub as
highly privileged: anyone who compromises the hub (or its
database and salts) can push settings to every paired site
and trigger scans. That is the documented trade-off of
central management, and why pairing requires an
administrator on the agent site and can be revoked there at
any time. Revoking on the agent immediately invalidates the
hub's secret; rotating = generate a new code and pair again
(or revoke + pair). Agent state writes are compare-and-swap
on the exact stored option value with a generation counter
that increments on generate/exchange/revoke, so concurrent
exchanges cannot both consume a code and a stale save cannot
resurrect a revoked secret; last-contact updates touch only
that field on fresh state.

Every signed request carries X-ABSS-Timestamp,
X-ABSS-Nonce and X-ABSS-Signature: HMAC-SHA256 over
"METHOD\n/route\ntimestamp\nnonce\nsha256(body)", keyed
with the shared secret. Timestamps must be within five
minutes, nonces are single-use (atomic insert into a nonce
table), endpoints are rate limited, and every failure
returns the same generic error so an attacker cannot tell
which check failed. The WAF deliberately does not inspect
abss/v1/agent/* bodies (a settings push legitimately
contains rule patterns); the signature is the protection
there, and unsigned requests get nothing.

Hub outbound requests are SSRF-guarded: remote sites must
be public HTTPS on port 443, DNS must resolve only to
public addresses, redirects are never followed, TLS is
verified, responses are size-capped. The explicit
central_allow_private_sites toggle relaxes this for local
staging (private/loopback, plain HTTP) and is off by
default. Residual DNS-rebinding TOCTOU is the same as the
rule feeds; the HMAC signature means a rebound endpoint
cannot forge agent responses the hub will trust for
anything except "offline/wrong data" — status data is
displayed escaped and never executed.

Emergency bypass: define ABSS_DISABLE_CENTRAL in
wp-config.php to inert both roles without touching data.
*/

/**
 * Central management agent + hub.
 */
class CentralManagement {

	/**
	 * Option storing agent pairing/secret state.
	 */
	const AGENT_STATE_OPTION = 'abss_central_agent';

	/**
	 * Option storing hub settings profiles.
	 */
	const PROFILES_OPTION = 'abss_central_profiles';

	/**
	 * Option storing hub alert dedupe state.
	 */
	const ALERT_STATE_OPTION = 'abss_central_alert_state';

	/**
	 * Schema version option for the central tables.
	 */
	const DB_VERSION_OPTION = 'abss_central_db_version';

	/**
	 * Current central schema version.
	 */
	const DB_VERSION = 1;

	/**
	 * Hourly hub refresh cron hook.
	 */
	const CRON_HOOK = 'abss_central_refresh';

	/**
	 * REST namespace for agent endpoints.
	 */
	const REST_NAMESPACE = 'abss/v1';

	/**
	 * Pairing code lifetime in seconds.
	 */
	const PAIRING_TTL = 900;

	/**
	 * Accepted clock skew for signed requests, seconds.
	 */
	const TIMESTAMP_WINDOW = 300;

	/**
	 * Maximum registered hub sites.
	 */
	const MAX_SITES = 200;

	/**
	 * Sites refreshed per cron/manual-all run (oldest first).
	 */
	const REFRESH_BATCH = 50;

	/**
	 * Maximum saved settings profiles.
	 */
	const MAX_PROFILES = 20;

	/**
	 * Maximum agent request/response body bytes.
	 */
	const MAX_BODY_BYTES = 262144;

	/**
	 * Hub outbound timeout in seconds.
	 */
	const FETCH_TIMEOUT = 10;

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * DNS resolver for tests: fn(string $host): string[].
	 *
	 * @var callable|null
	 */
	private $resolver;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock    Optional clock for tests.
	 * @param callable|null $resolver Optional DNS resolver for tests.
	 */
	public function __construct( $clock = null, $resolver = null ) {
		$this->clock    = $clock;
		$this->resolver = $resolver;
	}

	/**
	 * Whether the emergency bypass constant is set.
	 *
	 * @return bool
	 */
	public static function is_bypassed() {
		return defined( 'ABSS_DISABLE_CENTRAL' ) && ABSS_DISABLE_CENTRAL;
	}

	/**
	 * Current central role: standalone|agent|hub.
	 *
	 * @return string
	 */
	public static function role() {
		$role = Settings::get( 'central_role', 'standalone' );
		return in_array( $role, array( 'standalone', 'agent', 'hub' ), true ) ? $role : 'standalone';
	}

	/**
	 * Whether agent endpoints should answer.
	 *
	 * @return bool
	 */
	public static function agent_enabled() {
		return ! self::is_bypassed() && 'agent' === self::role();
	}

	/**
	 * Whether hub features should run.
	 *
	 * @return bool
	 */
	public static function hub_enabled() {
		return ! self::is_bypassed() && 'hub' === self::role();
	}

	/**
	 * Register hooks. Cheap when standalone: one settings
	 * read, no tables created, no cron scheduled.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
		add_action( self::CRON_HOOK, array( $this, 'cron_refresh' ) );
		add_action( 'update_option_' . Settings::OPTION_NAME, array( $this, 'sync_cron_schedule' ) );
		$this->sync_cron_schedule();
	}

	/**
	 * Keep the hourly hub refresh scheduled only while the
	 * role is hub (and not bypassed).
	 *
	 * @return void
	 */
	public function sync_cron_schedule() {
		if ( ! function_exists( 'wp_next_scheduled' ) ) {
			return;
		}
		if ( self::hub_enabled() ) {
			if ( ! wp_next_scheduled( self::CRON_HOOK ) && function_exists( 'wp_schedule_event' ) ) {
				wp_schedule_event( $this->now() + HOUR_IN_SECONDS, 'hourly', self::CRON_HOOK );
			}
		} elseif ( wp_next_scheduled( self::CRON_HOOK ) && function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		}
	}

	// ------------------------------------------------------------------
	// Tables.
	// ------------------------------------------------------------------

	/**
	 * Hub sites registry table name.
	 *
	 * @return string
	 */
	public static function sites_table_name() {
		global $wpdb;
		return $wpdb->prefix . 'abss_central_sites';
	}

	/**
	 * Agent nonce replay table name.
	 *
	 * @return string
	 */
	public static function nonces_table_name() {
		global $wpdb;
		return $wpdb->prefix . 'abss_central_nonces';
	}

	/**
	 * Create tables when the schema version is behind.
	 * Called lazily (pairing, hub use, activation) so a
	 * standalone site never grows these tables.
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
	 * Create the central tables via dbDelta.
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

		$charset = $wpdb->get_charset_collate();
		$sites   = self::sites_table_name();
		$nonces  = self::nonces_table_name();

		dbDelta(
			"CREATE TABLE {$sites} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			name varchar(191) NOT NULL DEFAULT '',
			site_url varchar(255) NOT NULL DEFAULT '',
			rest_base varchar(255) NOT NULL DEFAULT '',
			secret_encrypted text NOT NULL,
			health varchar(20) NOT NULL DEFAULT 'unknown',
			plugin_version varchar(32) NOT NULL DEFAULT '',
			last_status longtext NULL,
			last_error varchar(255) NOT NULL DEFAULT '',
			added_at bigint(20) unsigned NOT NULL DEFAULT 0,
			last_seen_at bigint(20) unsigned NOT NULL DEFAULT 0,
			last_checked_at bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			KEY health (health),
			KEY last_checked_at (last_checked_at)
		) {$charset};"
		);

		dbDelta(
			"CREATE TABLE {$nonces} (
			nonce_hash varchar(64) NOT NULL,
			expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (nonce_hash),
			KEY expires_at (expires_at)
		) {$charset};"
		);
	}

	// ------------------------------------------------------------------
	// Crypto helpers.
	// ------------------------------------------------------------------

	/**
	 * Cryptographically secure random bytes, or '' on
	 * failure. Never falls back to weak randomness.
	 *
	 * @param int $length Byte count.
	 * @return string
	 */
	private function secure_random_bytes( $length ) {
		try {
			return random_bytes( $length );
		} catch ( Throwable $e ) {
			return '';
		}
	}

	/**
	 * Encryption key derived from site salts, domain
	 * separated per side ('agent' or 'hub').
	 *
	 * @param string $side Domain separator.
	 * @return string Raw 32-byte key.
	 */
	private function encryption_key( $side ) {
		return hash( 'sha256', wp_salt( 'auth' ) . '|' . wp_salt( 'secure_auth' ) . '|abss-central-' . $side, true );
	}

	/**
	 * Encrypt a secret for storage (AES-256-GCM).
	 * Empty string on failure.
	 *
	 * @param string $plain Plain secret.
	 * @param string $side  Domain separator.
	 * @return string Hex-encoded iv|tag|ciphertext.
	 */
	private function encrypt_secret( $plain, $side ) {
		if ( ! function_exists( 'openssl_encrypt' ) ) {
			return '';
		}
		$iv = $this->secure_random_bytes( 12 );
		if ( '' === $iv ) {
			return '';
		}
		$tag    = '';
		$cipher = openssl_encrypt( $plain, 'aes-256-gcm', $this->encryption_key( $side ), OPENSSL_RAW_DATA, $iv, $tag );
		if ( false === $cipher ) {
			return '';
		}
		return bin2hex( $iv . $tag . $cipher );
	}

	/**
	 * Decrypt a stored secret. Empty string on failure
	 * (including after a salt rotation: re-pair then).
	 *
	 * @param string $stored Hex-encoded value.
	 * @param string $side   Domain separator.
	 * @return string
	 */
	private function decrypt_secret( $stored, $side ) {
		if ( ! is_string( $stored ) || '' === $stored || ! ctype_xdigit( $stored )
			|| ! function_exists( 'openssl_decrypt' ) ) {
			return '';
		}
		$raw = hex2bin( $stored );
		if ( false === $raw || strlen( $raw ) <= 28 ) {
			return '';
		}
		$plain = openssl_decrypt(
			substr( $raw, 28 ),
			'aes-256-gcm',
			$this->encryption_key( $side ),
			OPENSSL_RAW_DATA,
			substr( $raw, 0, 12 ),
			substr( $raw, 12, 16 )
		);
		return false === $plain ? '' : $plain;
	}

	/**
	 * Canonical string a signed request signs.
	 *
	 * @param string $method    HTTP method.
	 * @param string $route     REST route, e.g. /abss/v1/agent/status.
	 * @param int    $timestamp Unix timestamp.
	 * @param string $nonce     Request nonce (hex).
	 * @param string $body      Raw request body.
	 * @return string
	 */
	public static function canonical_request( $method, $route, $timestamp, $nonce, $body ) {
		return strtoupper( (string) $method ) . "\n"
			. (string) $route . "\n"
			. (int) $timestamp . "\n"
			. (string) $nonce . "\n"
			. hash( 'sha256', (string) $body );
	}

	/**
	 * Sign a request with the shared secret.
	 *
	 * @param string $secret    Shared secret (hex).
	 * @param string $method    HTTP method.
	 * @param string $route     REST route.
	 * @param int    $timestamp Unix timestamp.
	 * @param string $nonce     Request nonce (hex).
	 * @param string $body      Raw request body.
	 * @return string Hex HMAC-SHA256.
	 */
	public static function sign_request( $secret, $method, $route, $timestamp, $nonce, $body ) {
		return hash_hmac(
			'sha256',
			self::canonical_request( $method, $route, $timestamp, $nonce, $body ),
			(string) $secret
		);
	}

	/**
	 * Atomic fixed-window rate limit using the shared
	 * rate-limit buckets. Returns true when limited.
	 *
	 * @param string $ip     Visitor IP.
	 * @param string $bucket Bucket label.
	 * @param int    $limit  Requests per minute.
	 * @return bool
	 */
	private function rate_limited( $ip, $bucket, $limit ) {
		if ( '' === (string) $ip ) {
			$ip = 'unknown';
		}
		$now          = $this->now();
		$window_start = $now - ( $now % 60 );
		$key          = hash( 'sha256', 'central|' . $bucket . '|' . $ip . '|' . $window_start );
		$count        = WafRateLimit::atomic_increment_bucket( $key, 'central', $window_start, $window_start + 120, $now );
		if ( null === $count ) {
			// Database unavailable: fail closed for pairing
			// (the unauthenticated endpoint), open for signed
			// traffic is handled by the caller passing a
			// high limit; here we simply do not limit.
			return 'pair' === $bucket;
		}
		return $count > $limit;
	}

	/**
	 * Record a central event (never with secrets).
	 *
	 * @param string $event_type  Event type key.
	 * @param string $description Short description.
	 * @return void
	 */
	private function log_event( $event_type, $description ) {
		try {
			( new ActivityLog( $this->clock ) )->log( $event_type, $description );
		} catch ( Throwable $e ) {
			return;
		}
	}

	// ------------------------------------------------------------------
	// Agent: pairing state.
	// ------------------------------------------------------------------

	/**
	 * Stored agent state (pairing hash, encrypted secret,
	 * hub identity, last contact). Never contains a plain
	 * pairing code or plain secret.
	 *
	 * @return array<string,mixed>
	 */
	public function agent_state() {
		$snapshot = $this->agent_state_snapshot();
		return $snapshot['state'];
	}

	/**
	 * Snapshot of the stored agent state for compare-and-swap
	 * writes: the normalised state plus the exact raw option
	 * value it came from (null when the option does not
	 * exist yet).
	 *
	 * The 'generation' counter increments on every
	 * security-relevant transition (pairing code generated,
	 * code exchanged/secret rotated, hub revoked) and never
	 * on a last-contact touch. Writers holding a snapshot
	 * from an older generation must not overwrite newer
	 * state: that is what stops a stale save resurrecting a
	 * revoked secret. Legacy state without the key reads as
	 * generation 0.
	 *
	 * @return array{raw:mixed,state:array<string,mixed>}
	 */
	private function agent_state_snapshot() {
		$missing  = new \stdClass();
		$stored   = get_option( self::AGENT_STATE_OPTION, $missing );
		$defaults = array(
			'pairing_hash'       => '',
			'pairing_expires_at' => 0,
			'secret_encrypted'   => '',
			'hub_url'            => '',
			'hub_name'           => '',
			'paired_at'          => 0,
			'last_contact_at'    => 0,
			'generation'         => 0,
		);
		if ( $missing === $stored ) {
			return array(
				'raw'   => null,
				'state' => $defaults,
			);
		}
		$state               = is_array( $stored ) ? array_merge( $defaults, $stored ) : $defaults;
		$state['generation'] = isset( $state['generation'] ) && is_numeric( $state['generation'] )
			? max( 0, (int) $state['generation'] ) : 0;
		return array(
			'raw'   => $stored,
			'state' => $state,
		);
	}

	/**
	 * Whether the database handle needed for atomic state
	 * writes is available. Pairing/revoke fail closed
	 * without it rather than falling back to a non-atomic
	 * read-then-write.
	 *
	 * @return bool
	 */
	private function agent_state_db_available() {
		global $wpdb;
		return isset( $wpdb ) && is_object( $wpdb )
			&& method_exists( $wpdb, 'prepare' ) && method_exists( $wpdb, 'query' )
			&& isset( $wpdb->prefix );
	}

	/**
	 * Invalidate cached copies of the agent state option
	 * after a direct database write bypassed the options
	 * API. The option is stored non-autoloaded, but a legacy
	 * autoloaded copy or a stale "notoptions" entry must not
	 * keep serving the pre-write value either.
	 *
	 * @return void
	 */
	private function flush_agent_state_cache() {
		if ( ! function_exists( 'wp_cache_delete' ) ) {
			return;
		}
		wp_cache_delete( self::AGENT_STATE_OPTION, 'options' );
		if ( function_exists( 'wp_cache_get' ) && function_exists( 'wp_cache_set' ) ) {
			foreach ( array( 'notoptions', 'alloptions' ) as $cache_key ) {
				$cached = wp_cache_get( $cache_key, 'options' );
				if ( is_array( $cached ) && array_key_exists( self::AGENT_STATE_OPTION, $cached ) ) {
					unset( $cached[ self::AGENT_STATE_OPTION ] );
					wp_cache_set( $cache_key, $cached, 'options' );
				}
			}
		}
	}

	/**
	 * Compare-and-swap the agent state option: a single
	 * UPDATE that only lands when the stored value is still
	 * exactly the snapshot the caller based its new state
	 * on. Two concurrent writers cannot both win; the loser
	 * affects zero rows and must re-read (or fail). This is
	 * the atomic claim behind single-use pairing codes,
	 * secret rotation and revoke-wins semantics.
	 *
	 * @param mixed               $expected_raw Exact previous option value.
	 * @param array<string,mixed> $new_state    Replacement state.
	 * @return bool True when exactly one row was replaced.
	 */
	private function cas_agent_state( $expected_raw, array $new_state ) {
		global $wpdb;
		if ( ! $this->agent_state_db_available() ) {
			return false;
		}
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize -- Atomic CAS on this plugin's own option; prepared statement, serialised form matches core option storage.
		$rows = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET option_value = %s WHERE option_name = %s AND option_value = %s',
				$wpdb->prefix . 'options',
				serialize( $new_state ),
				self::AGENT_STATE_OPTION,
				serialize( $expected_raw )
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
		if ( 1 === (int) $rows ) {
			$this->flush_agent_state_cache();
			return true;
		}
		return false;
	}

	/**
	 * Insert the agent state option only when it does not
	 * exist yet. A plain INSERT (no ON DUPLICATE KEY) makes
	 * the unique option_name key the arbiter: a concurrent
	 * creator wins and this call fails instead of
	 * overwriting their state.
	 *
	 * @param array<string,mixed> $new_state State to store.
	 * @return bool True when the row was inserted.
	 */
	private function insert_agent_state( array $new_state ) {
		global $wpdb;
		if ( ! $this->agent_state_db_available() ) {
			return false;
		}
		// Duplicate-key failure is the expected race signal.
		$suppress = method_exists( $wpdb, 'suppress_errors' ) ? $wpdb->suppress_errors( true ) : false;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize -- Atomic insert-if-absent of this plugin's own option; prepared statement, serialised form matches core option storage.
		$rows = $wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i (option_name, option_value, autoload) VALUES (%s, %s, %s)',
				$wpdb->prefix . 'options',
				self::AGENT_STATE_OPTION,
				serialize( $new_state ),
				'no'
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
		if ( method_exists( $wpdb, 'suppress_errors' ) ) {
			$wpdb->suppress_errors( $suppress );
		}
		if ( 1 === (int) $rows ) {
			$this->flush_agent_state_cache();
			return true;
		}
		return false;
	}

	/**
	 * Write a new agent state based on a snapshot: CAS when
	 * the option exists, insert-if-absent when it does not.
	 *
	 * @param array{raw:mixed,state:array<string,mixed>} $snapshot Snapshot the new state was derived from.
	 * @param array<string,mixed>                        $new_state Replacement state.
	 * @return bool True when this writer won.
	 */
	private function write_agent_state( array $snapshot, array $new_state ) {
		if ( null === $snapshot['raw'] ) {
			return $this->insert_agent_state( $new_state );
		}
		return $this->cas_agent_state( $snapshot['raw'], $new_state );
	}

	/**
	 * Whether a hub is currently paired with this agent.
	 *
	 * @return bool
	 */
	public function agent_is_paired() {
		$state = $this->agent_state();
		return '' !== (string) $state['secret_encrypted'];
	}

	/**
	 * Normalise a pairing code for hashing/comparison:
	 * uppercase alphanumerics only, so dashes/spaces/case
	 * in what the admin pastes do not matter.
	 *
	 * @param string $code Raw code.
	 * @return string
	 */
	public static function normalize_pairing_code( $code ) {
		return strtoupper( (string) preg_replace( '/[^A-Za-z0-9]/', '', (string) $code ) );
	}

	/**
	 * Generate a one-time pairing code. The plain code is
	 * returned once for display; only its hash is stored.
	 * Generating a new code invalidates any previous
	 * unpaired code. Caller checks capability + nonce.
	 *
	 * @return array{ok:bool,code:string,expires_at:int,error:string}
	 */
	public function generate_pairing_code() {
		$result = array(
			'ok'         => false,
			'code'       => '',
			'expires_at' => 0,
			'error'      => '',
		);
		if ( ! self::agent_enabled() ) {
			$result['error'] = __( 'Central role is not set to agent (or central management is bypassed).', 'ab-security-shield' );
			return $result;
		}
		$raw = $this->secure_random_bytes( 16 );
		if ( '' === $raw ) {
			$result['error'] = __( 'Secure random generation failed; no pairing code was created.', 'ab-security-shield' );
			return $result;
		}
		self::ensure_tables_if_needed();
		$hex     = strtoupper( bin2hex( $raw ) );
		$code    = 'ABSS-' . implode( '-', str_split( $hex, 8 ) );
		$expires = $this->now() + self::PAIRING_TTL;
		$hash    = hash( 'sha256', self::normalize_pairing_code( $code ) );

		// Atomic write, preserving any paired secret (pairing
		// again with the new code is how the secret rotates).
		// Contention from a last-contact touch (same
		// generation) retries on the fresh state; a
		// generation change means a concurrent generate,
		// exchange or revoke won, and this code must not
		// resurrect state after it — the admin retries.
		$snapshot   = $this->agent_state_snapshot();
		$generation = (int) $snapshot['state']['generation'];
		for ( $attempt = 0; $attempt < 3; $attempt++ ) {
			$state                       = $snapshot['state'];
			$state['pairing_hash']       = $hash;
			$state['pairing_expires_at'] = $expires;
			$state['generation']         = $generation + 1;
			if ( $this->write_agent_state( $snapshot, $state ) ) {
				$result['ok']         = true;
				$result['code']       = $code;
				$result['expires_at'] = $expires;
				return $result;
			}
			$snapshot = $this->agent_state_snapshot();
			if ( (int) $snapshot['state']['generation'] !== $generation ) {
				break;
			}
		}
		$result['error'] = __( 'Pairing state changed concurrently; no pairing code was created. Please try again.', 'ab-security-shield' );
		return $result;
	}

	/**
	 * Revoke the paired hub: the shared secret and any
	 * pending pairing code are destroyed, so the hub's
	 * signed requests stop working immediately.
	 * Caller checks capability + nonce.
	 *
	 * @return void
	 */
	public function revoke_agent() {
		$snapshot = $this->agent_state_snapshot();
		$hub      = '' !== (string) $snapshot['state']['hub_url']
			? (string) $snapshot['state']['hub_url'] : __( 'unknown hub', 'ab-security-shield' );

		// Revoke writes a tombstone (empty secret/code,
		// generation incremented) instead of deleting the
		// option: a concurrent exchange or last-contact save
		// holding a pre-revoke snapshot then loses its CAS
		// and cannot resurrect the secret. Revoke retries on
		// contention so it wins over a concurrent exchange
		// that landed first; the bounded loop only gives up
		// under sustained contention, leaving the newer
		// state in place rather than deleting blindly.
		$revoked = false;
		for ( $attempt = 0; $attempt < 10 && ! $revoked; $attempt++ ) {
			$tombstone = array(
				'pairing_hash'       => '',
				'pairing_expires_at' => 0,
				'secret_encrypted'   => '',
				'hub_url'            => '',
				'hub_name'           => '',
				'paired_at'          => 0,
				'last_contact_at'    => 0,
				'generation'         => (int) $snapshot['state']['generation'] + 1,
			);
			$revoked   = $this->write_agent_state( $snapshot, $tombstone );
			if ( ! $revoked ) {
				$snapshot = $this->agent_state_snapshot();
			}
		}
		if ( ! $revoked ) {
			$this->log_event(
				'central_revoke_failed',
				__( 'Central management hub revoke could not be stored due to concurrent state changes. Please revoke again.', 'ab-security-shield' )
			);
			return;
		}
		$this->log_event(
			'central_revoked',
			sprintf(
				/* translators: %s: hub site URL. */
				__( 'Central management hub revoked (%s). Its shared secret no longer works.', 'ab-security-shield' ),
				$hub
			)
		);
	}

	/**
	 * Exchange a pairing code for the long-term shared
	 * secret. Unauthenticated by design (the code is the
	 * credential): rate limited, constant-time hash
	 * comparison, single use, short expiry, generic errors.
	 *
	 * @param array<string,mixed> $params code, hub_url, hub_name.
	 * @param string              $ip     Caller IP.
	 * @return array{status:int,payload:array<string,mixed>}
	 */
	public function pair_exchange( array $params, $ip ) {
		$generic = array(
			'status'  => 403,
			'payload' => array( 'error' => 'pairing_failed' ),
		);
		if ( ! self::agent_enabled() ) {
			return $generic;
		}
		if ( $this->rate_limited( $ip, 'pair', 10 ) ) {
			return array(
				'status'  => 429,
				'payload' => array( 'error' => 'rate_limited' ),
			);
		}

		$snapshot = $this->agent_state_snapshot();
		$state    = $snapshot['state'];
		$code     = isset( $params['code'] ) && is_string( $params['code'] )
			? self::normalize_pairing_code( $params['code'] ) : '';

		if ( '' === (string) $state['pairing_hash']
			|| (int) $state['pairing_expires_at'] < $this->now()
			|| '' === $code
			|| ! hash_equals( (string) $state['pairing_hash'], hash( 'sha256', $code ) ) ) {
			$this->log_auth_failure( 'pairing' );
			return $generic;
		}

		// Mint the secret before claiming the code, so a
		// randomness/encryption failure leaves the code
		// usable instead of burning it for nothing.
		$secret_raw = $this->secure_random_bytes( 32 );
		if ( '' === $secret_raw ) {
			return $generic;
		}
		$secret    = bin2hex( $secret_raw );
		$encrypted = $this->encrypt_secret( $secret, 'agent' );
		if ( '' === $encrypted ) {
			return $generic;
		}

		$hub_url  = isset( $params['hub_url'] ) && is_string( $params['hub_url'] )
			? substr( sanitize_text_field( $params['hub_url'] ), 0, 255 ) : '';
		$hub_name = isset( $params['hub_name'] ) && is_string( $params['hub_name'] )
			? substr( sanitize_text_field( $params['hub_name'] ), 0, 191 ) : '';

		// Atomic single-use claim + secret install (rotation
		// when a hub was already paired) in ONE conditional
		// UPDATE: it only lands while the stored state is
		// still exactly this snapshot, i.e. still the same
		// generation with this pairing code unconsumed. A
		// concurrent exchange consuming the code, a revoke,
		// or a newer pairing code all change the stored
		// value first, this writer affects zero rows, and
		// the secret minted above is discarded unreturned —
		// a revoked secret cannot be resurrected and a code
		// cannot mint two secrets. If the response is lost
		// after a successful claim, generate a new code.
		$state['pairing_hash']       = '';
		$state['pairing_expires_at'] = 0;
		$state['secret_encrypted']   = $encrypted;
		$state['hub_url']            = $hub_url;
		$state['hub_name']           = $hub_name;
		$state['paired_at']          = $this->now();
		$state['last_contact_at']    = $this->now();
		$state['generation']         = (int) $snapshot['state']['generation'] + 1;
		if ( ! $this->cas_agent_state( $snapshot['raw'], $state ) ) {
			$this->log_auth_failure( 'pairing' );
			return $generic;
		}

		$this->log_event(
			'central_paired',
			sprintf(
				/* translators: %s: hub site URL. */
				__( 'Central management hub paired (%s). It can now read status, push settings and trigger scans.', 'ab-security-shield' ),
				'' !== $hub_url ? $hub_url : __( 'unknown hub', 'ab-security-shield' )
			)
		);

		return array(
			'status'  => 200,
			'payload' => array(
				'secret'         => $secret,
				'site_url'       => home_url( '/' ),
				'site_name'      => get_bloginfo( 'name' ),
				'plugin_version' => defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '',
			),
		);
	}

	/**
	 * Log an authentication failure, throttled so a flood
	 * cannot fill the activity log.
	 *
	 * @param string $kind Failure kind label (no secrets).
	 * @return void
	 */
	private function log_auth_failure( $kind ) {
		$key = 'abss_central_auth_fail_' . hash( 'sha256', (string) $kind );
		if ( function_exists( 'get_transient' ) && false !== get_transient( $key ) ) {
			return;
		}
		if ( function_exists( 'set_transient' ) ) {
			set_transient( $key, 1, 5 * MINUTE_IN_SECONDS );
		}
		$this->log_event(
			'central_auth_failed',
			sprintf(
				/* translators: %s: failure kind, e.g. pairing or signature. */
				__( 'Central management authentication failed (%s).', 'ab-security-shield' ),
				(string) $kind
			)
		);
	}

	// ------------------------------------------------------------------
	// Agent: signed request verification.
	// ------------------------------------------------------------------

	/**
	 * Verify a signed hub request. Every failure is the
	 * same generic 403 (rate limiting is 429).
	 *
	 * @param string              $method  HTTP method.
	 * @param string              $route   REST route.
	 * @param array<string,mixed> $headers Lowercase header map.
	 * @param string              $body    Raw request body.
	 * @param string              $ip      Caller IP.
	 * @return array{ok:bool,status:int,error:string}
	 */
	public function verify_signed_request( $method, $route, array $headers, $body, $ip ) {
		$fail = array(
			'ok'     => false,
			'status' => 403,
			'error'  => 'authentication_failed',
		);
		if ( ! self::agent_enabled() ) {
			return $fail;
		}
		if ( strlen( (string) $body ) > self::MAX_BODY_BYTES ) {
			return array(
				'ok'     => false,
				'status' => 413,
				'error'  => 'body_too_large',
			);
		}
		if ( $this->rate_limited( $ip, 'agent', 120 ) ) {
			return array(
				'ok'     => false,
				'status' => 429,
				'error'  => 'rate_limited',
			);
		}

		$timestamp = isset( $headers['x-abss-timestamp'] ) ? (int) $headers['x-abss-timestamp'] : 0;
		$nonce     = isset( $headers['x-abss-nonce'] ) && is_string( $headers['x-abss-nonce'] )
			? strtolower( $headers['x-abss-nonce'] ) : '';
		$signature = isset( $headers['x-abss-signature'] ) && is_string( $headers['x-abss-signature'] )
			? strtolower( $headers['x-abss-signature'] ) : '';

		if ( abs( $this->now() - $timestamp ) > self::TIMESTAMP_WINDOW
			|| 1 !== preg_match( '/^[a-f0-9]{32,64}$/', $nonce )
			|| 1 !== preg_match( '/^[a-f0-9]{64}$/', $signature ) ) {
			$this->log_auth_failure( 'signature' );
			return $fail;
		}

		$snapshot = $this->agent_state_snapshot();
		$state    = $snapshot['state'];
		$secret   = $this->decrypt_secret( (string) $state['secret_encrypted'], 'agent' );
		if ( '' === $secret ) {
			$this->log_auth_failure( 'signature' );
			return $fail;
		}

		$expected = self::sign_request( $secret, $method, $route, $timestamp, $nonce, (string) $body );
		if ( ! hash_equals( $expected, $signature ) ) {
			$this->log_auth_failure( 'signature' );
			return $fail;
		}

		// Replay: the nonce insert is atomic (primary key);
		// a reused nonce loses the insert and is rejected.
		if ( ! $this->claim_nonce( $nonce ) ) {
			$this->log_auth_failure( 'replay' );
			return $fail;
		}

		// Targeted last-contact update on fresh state (see
		// touch_last_contact()): a revoke or rotation that
		// landed while this request was verifying wins, and
		// this request is rejected instead of resurrecting
		// the old secret with a stale whole-state save.
		if ( ! $this->touch_last_contact( $snapshot ) ) {
			$this->log_auth_failure( 'signature' );
			return $fail;
		}

		return array(
			'ok'     => true,
			'status' => 200,
			'error'  => '',
		);
	}

	/**
	 * Record hub contact without overwriting concurrent
	 * state: re-read the freshest state, require the same
	 * generation and encrypted secret the request verified
	 * against, and CAS-write only last_contact_at changed
	 * on that fresh state. Contention from another
	 * last-contact touch (same generation) retries; a
	 * generation/secret change means revoke or rotation
	 * won and returns false. When the stored contact time
	 * is already current, no write is needed — but the
	 * generation check above still runs.
	 *
	 * @param array{raw:mixed,state:array<string,mixed>} $verified Snapshot the request verified against.
	 * @return bool False when the paired secret changed mid-request.
	 */
	private function touch_last_contact( array $verified ) {
		$generation = (int) $verified['state']['generation'];
		$encrypted  = (string) $verified['state']['secret_encrypted'];
		for ( $attempt = 0; $attempt < 3; $attempt++ ) {
			// Always re-read: a revoke/rotation may have
			// landed since the signature was verified.
			$snapshot = $this->agent_state_snapshot();
			$fresh    = $snapshot['state'];
			if ( (int) $fresh['generation'] !== $generation
				|| ! hash_equals( $encrypted, (string) $fresh['secret_encrypted'] ) ) {
				return false;
			}
			if ( (int) $fresh['last_contact_at'] >= $this->now() ) {
				return true;
			}
			$fresh['last_contact_at'] = $this->now();
			if ( $this->cas_agent_state( $snapshot['raw'], $fresh ) ) {
				return true;
			}
			// Lost a race: loop re-reads and re-checks the
			// generation before writing anything.
		}
		// Sustained contention: the request stays valid only
		// if the secret is still the verified one, even
		// though the contact time could not be stored.
		$snapshot = $this->agent_state_snapshot();
		return (int) $snapshot['state']['generation'] === $generation
			&& hash_equals( $encrypted, (string) $snapshot['state']['secret_encrypted'] );
	}

	/**
	 * Atomically claim a request nonce. False when it was
	 * already used (replay) or storage failed (fail closed:
	 * a signed endpoint must not accept replays because the
	 * database hiccuped).
	 *
	 * @param string $nonce Request nonce (hex).
	 * @return bool
	 */
	private function claim_nonce( $nonce ) {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return false;
		}
		try {
			self::ensure_tables_if_needed();
			// Duplicate-key failure is the expected replay signal.
			$suppress = $wpdb->suppress_errors( true );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
			$inserted = $wpdb->insert(
				self::nonces_table_name(),
				array(
					'nonce_hash' => hash( 'sha256', (string) $nonce ),
					'expires_at' => $this->now() + ( 2 * self::TIMESTAMP_WINDOW ),
				),
				array( '%s', '%d' )
			);
			$wpdb->suppress_errors( $suppress );

			// Bounded cleanup of expired nonces.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
			$wpdb->query(
				$wpdb->prepare(
					'DELETE FROM %i WHERE expires_at < %d',
					self::nonces_table_name(),
					$this->now()
				)
			);

			return false !== $inserted;
		} catch ( Throwable $e ) {
			return false;
		}
	}

	// ------------------------------------------------------------------
	// Agent: status / alerts / settings / scans.
	// ------------------------------------------------------------------

	/**
	 * Sanitise a counts array to non-negative integers.
	 *
	 * @param mixed $counts Raw counts.
	 * @return array<string,int>
	 */
	private static function int_counts( $counts ) {
		$out = array();
		if ( is_array( $counts ) ) {
			foreach ( $counts as $key => $value ) {
				if ( is_string( $key ) && is_numeric( $value ) ) {
					$out[ $key ] = max( 0, (int) $value );
				}
			}
		}
		return $out;
	}

	/**
	 * Agent status payload: versions and counts only.
	 * No secrets, no finding details, no file paths, no IPs.
	 *
	 * @param License|null $license License override (tests).
	 * @return array<string,mixed>
	 */
	public function agent_status_payload( $license = null ) {
		$malware   = ( new MalwareScan( $this->clock ) )->get_state();
		$integrity = ( new FileIntegrity( $this->clock ) )->get_state();
		$vuln      = ( new VulnerabilityCheck( $this->clock ) )->get_state();
		$auto      = new VulnerableAutoUpdate( $this->clock );
		$watchdog  = get_option( IntegrityWatchdog::STATE_OPTION, array() );
		$watchdog  = is_array( $watchdog ) ? $watchdog : array();

		// Raw counts plus a marker: 'high' here excludes the
		// checksum_modified/checksum_unexpected subsets, and
		// every consumer (compute_health(), the hub's status
		// sanitiser) folds them in via
		// MalwareScan::effective_counts() exactly once.
		// Agents up to 2.4.2 sent 'high' already effective
		// with no marker, so unmarked counts are taken as
		// effective and never folded a second time.
		$malware_counts = array_merge(
			MalwareScan::empty_counts(),
			isset( $malware['counts'] ) && is_array( $malware['counts'] ) ? $malware['counts'] : array(),
			array( 'high_excludes_checksum' => 1 )
		);

		$payload = array(
			'site_url'          => home_url( '/' ),
			'site_name'         => get_bloginfo( 'name' ),
			'plugin_version'    => defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '',
			'wordpress_version' => isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '',
			'php_version'       => PHP_VERSION,
			'waf_enabled'       => (bool) Settings::get( 'waf_enabled', true ),
			'waf_mode'          => (string) Settings::get( 'waf_mode', 'monitor' ),
			'malware_scan'      => array(
				'status'        => isset( $malware['status'] ) ? (string) $malware['status'] : 'never',
				'finished_at'   => isset( $malware['finished_at'] ) ? (int) $malware['finished_at'] : 0,
				'checked_files' => isset( $malware['checked_files'] ) ? (int) $malware['checked_files'] : 0,
				'counts'        => self::int_counts( $malware_counts ),
			),
			'file_integrity'    => array(
				'status'      => isset( $integrity['status'] ) ? (string) $integrity['status'] : 'never',
				'finished_at' => isset( $integrity['finished_at'] ) ? (int) $integrity['finished_at'] : 0,
				'counts'      => self::int_counts( isset( $integrity['counts'] ) ? $integrity['counts'] : array() ),
			),
			'vulnerabilities'   => array(
				'status'   => isset( $vuln['status'] ) ? (string) $vuln['status'] : 'never',
				'last_run' => isset( $vuln['last_run'] ) ? (int) $vuln['last_run'] : 0,
				'counts'   => self::int_counts( isset( $vuln['counts'] ) ? $vuln['counts'] : array() ),
			),
			'auto_update'       => array(
				'enabled' => $auto->is_enabled(),
				'counts'  => self::int_counts( $auto->summary_counts() ),
			),
			'backups'           => array(
				'counts' => self::int_counts( ( new BackupManager( $this->clock ) )->summary_counts() ),
			),
			'lockouts_24h'      => $this->lockouts_since( $this->now() - DAY_IN_SECONDS ),
			'lockouts_current'  => $this->current_lockouts(),
			'watchdog'          => array(
				'enabled'        => (bool) Settings::get( 'integrity_watchdog_enabled', false ),
				'last_run_at'    => isset( $watchdog['last_check'] ) ? (int) $watchdog['last_check'] : 0,
				'last_change_at' => isset( $watchdog['last_change_at'] ) ? (int) $watchdog['last_change_at'] : 0,
			),
			// License tier only — never the key, expiry or
			// license ID.
			'license_tier'      => ( null !== $license ? $license : new License( $this->clock ) )->tier(),
			'generated_at'      => $this->now(),
		);

		$health                    = self::compute_health( $payload, defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '', $this->now() );
		$payload['health']         = $health['health'];
		$payload['health_reasons'] = $health['reasons'];

		return $payload;
	}

	/**
	 * Lockouts created since a timestamp (count only).
	 *
	 * @param int $since Unix timestamp.
	 * @return int
	 */
	private function lockouts_since( $since ) {
		try {
			$counts = ( new ActivityLog( $this->clock ) )->count_by_type_since( array( 'lockout_created' ), $since );
			return isset( $counts['lockout_created'] ) ? (int) $counts['lockout_created'] : 0;
		} catch ( Throwable $e ) {
			return 0;
		}
	}

	/**
	 * Currently locked accounts/IPs (count only).
	 *
	 * @return int
	 */
	private function current_lockouts() {
		try {
			return ( new LoginProtection( $this->clock ) )->count_current_lockouts();
		} catch ( Throwable $e ) {
			return 0;
		}
	}

	/**
	 * Recent alert summary: event-type counts for the last
	 * 7 days. Counts only — no IPs, usernames or messages
	 * leave the site (privacy by design).
	 *
	 * @return array<string,mixed>
	 */
	public function agent_alerts_payload() {
		$types  = array(
			'lockout_created',
			'waf_blocked',
			'bot_blocked',
			'malware_found',
			'file_integrity_issues',
			'vulnerability_found',
			'plugin_auto_update_failed',
			'theme_auto_update_failed',
			'suspicious_activity',
			'suspicious_login',
			'credential_stuffing',
			'integrity_watchdog_change',
			'central_auth_failed',
		);
		$counts = array();
		try {
			$counts = ( new ActivityLog( $this->clock ) )->count_by_type_since(
				$types,
				$this->now() - ( 7 * DAY_IN_SECONDS )
			);
		} catch ( Throwable $e ) {
			$counts = array();
		}
		return array(
			'window_days'  => 7,
			'counts'       => self::int_counts( $counts ),
			'generated_at' => $this->now(),
		);
	}

	/**
	 * Apply settings pushed by the paired hub. Same strict
	 * validation as a settings import; secrets and central
	 * keys are rejected, never silently dropped. Audit
	 * logged with changed key names only.
	 *
	 * @param array<string,mixed> $incoming Pushed settings.
	 * @return array{ok:bool,errors:string[],changed:string[]}
	 */
	public function apply_pushed_settings( array $incoming ) {
		$validated = ( new SettingsTransfer( $this->clock ) )->validate_settings_map( $incoming );
		if ( ! $validated['ok'] ) {
			return array(
				'ok'      => false,
				'errors'  => $validated['errors'],
				'changed' => array(),
			);
		}
		update_option( Settings::OPTION_NAME, $validated['settings'], false );
		$changed = array_keys( $validated['changes'] );
		$this->log_event(
			'central_settings_pushed',
			sprintf(
				/* translators: %s: comma-separated changed setting key names, or none. */
				__( 'Settings pushed by the paired central hub. Changed: %s.', 'ab-security-shield' ),
				! empty( $changed ) ? implode( ', ', $changed ) : __( 'nothing (already identical)', 'ab-security-shield' )
			)
		);
		return array(
			'ok'      => true,
			'errors'  => array(),
			'changed' => $changed,
		);
	}

	/**
	 * Queue a scan via cron (async; the scan itself keeps
	 * its own locking/batching).
	 *
	 * Uses the dedicated FORCE_HOOK single events, never
	 * the recurring scan hooks: a one-off on the recurring
	 * hook made schedule sync add duplicate recurring
	 * events, and was cleared when the schedule was off
	 * while the hub was told "queued". Repeated triggers
	 * while one is pending dedupe to that single event and
	 * report already_queued honestly. A forced scan runs
	 * even when the recurring schedule is off.
	 *
	 * @param string $type malware|integrity.
	 * @return array{ok:bool,queued:string,status:string,error:string}
	 */
	public function queue_scan( $type ) {
		$hooks = array(
			'malware'   => MalwareScan::FORCE_HOOK,
			'integrity' => FileIntegrity::FORCE_HOOK,
		);
		if ( ! isset( $hooks[ $type ] ) ) {
			return array(
				'ok'     => false,
				'queued' => '',
				'status' => '',
				'error'  => 'unknown_scan',
			);
		}
		$already = function_exists( 'wp_next_scheduled' )
			&& false !== wp_next_scheduled( $hooks[ $type ] );
		if ( ! $already ) {
			$scheduled = function_exists( 'wp_schedule_single_event' )
				? wp_schedule_single_event( $this->now() + 10, $hooks[ $type ] ) : false;
			if ( false === $scheduled || ( function_exists( 'is_wp_error' ) && is_wp_error( $scheduled ) ) ) {
				return array(
					'ok'     => false,
					'queued' => '',
					'status' => '',
					'error'  => 'queue_failed',
				);
			}
			// A concurrent trigger may have won the race;
			// either way exactly the pending event matters.
			$already = false;
		}
		$this->log_event(
			'central_scan_triggered',
			sprintf(
				/* translators: 1: scan type, malware or integrity. 2: queued or already queued. */
				__( 'The paired central hub triggered a %1$s scan (%2$s).', 'ab-security-shield' ),
				(string) $type,
				$already ? __( 'already queued', 'ab-security-shield' ) : __( 'queued', 'ab-security-shield' )
			)
		);
		return array(
			'ok'     => true,
			'queued' => (string) $type,
			'status' => $already ? 'already_queued' : 'queued',
			'error'  => '',
		);
	}

	/**
	 * Malware counts with checksum findings folded into
	 * 'high', exactly once. Current agents send raw counts
	 * marked high_excludes_checksum; agents up to 2.4.2 sent
	 * 'high' already effective with no marker, and folding
	 * those again would double-count checksum findings in
	 * hub health and hub views. The marker is stripped so
	 * stored/displayed counts are plain effective counts.
	 *
	 * @param array<string,mixed> $counts Raw or legacy counts.
	 * @return array<string,mixed>
	 */
	private static function effective_malware_counts( array $counts ) {
		if ( empty( $counts['high_excludes_checksum'] ) ) {
			return $counts;
		}
		unset( $counts['high_excludes_checksum'] );
		return MalwareScan::effective_counts( $counts );
	}

	/**
	 * Compute a health verdict from a status payload.
	 * Pure helper shared by agent and hub (the hub passes
	 * its own version to flag outdated agents).
	 *
	 * @param array<string,mixed> $status      Status payload.
	 * @param string              $hub_version Hub plugin version ('' skips the check).
	 * @param int                 $now         Current timestamp.
	 * @return array{health:string,reasons:string[]}
	 */
	public static function compute_health( array $status, $hub_version, $now ) {
		$reasons  = array();
		$critical = false;
		$warning  = false;

		$malware = self::effective_malware_counts(
			isset( $status['malware_scan']['counts'] ) && is_array( $status['malware_scan']['counts'] )
				? $status['malware_scan']['counts'] : array()
		);
		if ( ! empty( $malware['critical'] ) ) {
			$critical  = true;
			$reasons[] = 'malware_critical';
		}
		if ( ! empty( $malware['high'] ) || ! empty( $malware['known_bad_hash'] ) ) {
			$warning   = true;
			$reasons[] = 'malware_high';
		}

		$vuln = isset( $status['vulnerabilities']['counts'] ) && is_array( $status['vulnerabilities']['counts'] )
			? $status['vulnerabilities']['counts'] : array();
		if ( ! empty( $vuln['vulnerable'] ) ) {
			$critical  = true;
			$reasons[] = 'vulnerable_components';
		}

		$integrity = isset( $status['file_integrity']['counts'] ) && is_array( $status['file_integrity']['counts'] )
			? $status['file_integrity']['counts'] : array();
		if ( ! empty( $integrity['modified'] ) || ! empty( $integrity['unexpected'] ) ) {
			$warning   = true;
			$reasons[] = 'integrity_changes';
		}

		$finished = isset( $status['malware_scan']['finished_at'] ) ? (int) $status['malware_scan']['finished_at'] : 0;
		if ( 0 === $finished ) {
			$warning   = true;
			$reasons[] = 'malware_scan_never';
		} elseif ( $finished < $now - ( 14 * DAY_IN_SECONDS ) ) {
			$warning   = true;
			$reasons[] = 'malware_scan_stale';
		}

		if ( '' !== (string) $hub_version
			&& isset( $status['plugin_version'] )
			&& version_compare( (string) $status['plugin_version'], (string) $hub_version, '<' ) ) {
			$warning   = true;
			$reasons[] = 'plugin_outdated';
		}

		if ( isset( $status['waf_enabled'] ) && ! $status['waf_enabled'] ) {
			$warning   = true;
			$reasons[] = 'waf_disabled';
		}

		return array(
			'health'  => $critical ? 'critical' : ( $warning ? 'warning' : 'ok' ),
			'reasons' => $reasons,
		);
	}

	// ------------------------------------------------------------------
	// Agent: REST routes.
	// ------------------------------------------------------------------

	/**
	 * Register agent REST routes (agent role only, so a
	 * standalone/hub site does not even advertise them).
	 *
	 * @return void
	 */
	public function register_routes() {
		if ( ! self::agent_enabled() || ! function_exists( 'register_rest_route' ) ) {
			return;
		}
		$routes = array(
			'/agent/pair'           => array( 'POST', 'rest_pair' ),
			'/agent/status'         => array( 'GET', 'rest_status' ),
			'/agent/alerts'         => array( 'GET', 'rest_alerts' ),
			'/agent/settings'       => array( 'GET', 'rest_settings_pull' ),
			'/agent/settings/push'  => array( 'POST', 'rest_settings_push' ),
			'/agent/scan/malware'   => array( 'POST', 'rest_scan_malware' ),
			'/agent/scan/integrity' => array( 'POST', 'rest_scan_integrity' ),
		);
		foreach ( $routes as $route => $definition ) {
			register_rest_route(
				self::REST_NAMESPACE,
				$route,
				array(
					'methods'             => $definition[0],
					'callback'            => array( $this, $definition[1] ),
					// Authentication is the HMAC signature
					// verified inside each callback (pairing
					// code for /pair); there is no WP user.
					'permission_callback' => '__return_true',
				)
			);
		}
	}

	/**
	 * Build a REST response.
	 *
	 * @param array<string,mixed> $payload Payload.
	 * @param int                 $status  HTTP status.
	 * @return mixed WP_REST_Response in WordPress.
	 */
	private function rest_response( array $payload, $status ) {
		if ( class_exists( 'WP_REST_Response' ) ) {
			return new \WP_REST_Response( $payload, $status );
		}
		return array(
			'status'  => $status,
			'payload' => $payload,
		);
	}

	/**
	 * Extract method/route/headers/body/IP from a REST
	 * request object (duck-typed for tests).
	 *
	 * @param mixed $request WP_REST_Request.
	 * @return array<string,mixed>
	 */
	private function request_parts( $request ) {
		$headers = array();
		foreach ( array( 'x-abss-timestamp', 'x-abss-nonce', 'x-abss-signature' ) as $name ) {
			$value = is_object( $request ) && method_exists( $request, 'get_header' )
				? $request->get_header( $name ) : null;
			if ( is_string( $value ) ) {
				$headers[ $name ] = $value;
			}
		}
		return array(
			'method'  => is_object( $request ) && method_exists( $request, 'get_method' )
				? (string) $request->get_method() : 'GET',
			'route'   => is_object( $request ) && method_exists( $request, 'get_route' )
				? (string) $request->get_route() : '',
			'headers' => $headers,
			'body'    => is_object( $request ) && method_exists( $request, 'get_body' )
				? (string) $request->get_body() : '',
			'json'    => is_object( $request ) && method_exists( $request, 'get_json_params' )
				? $request->get_json_params() : null,
			'ip'      => LoginProtection::current_ip(),
		);
	}

	/**
	 * Verify the signed request or return an error response.
	 *
	 * @param array<string,mixed> $parts Request parts.
	 * @return mixed|null Error response, or null when verified.
	 */
	private function guard_signed( array $parts ) {
		$result = $this->verify_signed_request(
			$parts['method'],
			$parts['route'],
			$parts['headers'],
			$parts['body'],
			$parts['ip']
		);
		if ( $result['ok'] ) {
			return null;
		}
		return $this->rest_response( array( 'error' => $result['error'] ), $result['status'] );
	}

	/**
	 * POST /agent/pair — exchange pairing code.
	 *
	 * @param mixed $request WP_REST_Request.
	 * @return mixed
	 */
	public function rest_pair( $request ) {
		$parts  = $this->request_parts( $request );
		$params = is_array( $parts['json'] ) ? $parts['json'] : array();
		if ( strlen( $parts['body'] ) > self::MAX_BODY_BYTES ) {
			return $this->rest_response( array( 'error' => 'body_too_large' ), 413 );
		}
		$result = $this->pair_exchange( $params, $parts['ip'] );
		return $this->rest_response( $result['payload'], $result['status'] );
	}

	/**
	 * GET /agent/status.
	 *
	 * @param mixed $request WP_REST_Request.
	 * @return mixed
	 */
	public function rest_status( $request ) {
		$parts = $this->request_parts( $request );
		$error = $this->guard_signed( $parts );
		return null !== $error ? $error : $this->rest_response( $this->agent_status_payload(), 200 );
	}

	/**
	 * GET /agent/alerts.
	 *
	 * @param mixed $request WP_REST_Request.
	 * @return mixed
	 */
	public function rest_alerts( $request ) {
		$parts = $this->request_parts( $request );
		$error = $this->guard_signed( $parts );
		return null !== $error ? $error : $this->rest_response( $this->agent_alerts_payload(), 200 );
	}

	/**
	 * GET /agent/settings — export-safe subset only.
	 *
	 * @param mixed $request WP_REST_Request.
	 * @return mixed
	 */
	public function rest_settings_pull( $request ) {
		$parts = $this->request_parts( $request );
		$error = $this->guard_signed( $parts );
		if ( null !== $error ) {
			return $error;
		}
		return $this->rest_response(
			array(
				'settings'       => SettingsTransfer::exportable_settings(),
				'plugin_version' => defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '',
			),
			200
		);
	}

	/**
	 * POST /agent/settings/push.
	 *
	 * @param mixed $request WP_REST_Request.
	 * @return mixed
	 */
	public function rest_settings_push( $request ) {
		$parts = $this->request_parts( $request );
		$error = $this->guard_signed( $parts );
		if ( null !== $error ) {
			return $error;
		}
		$incoming = is_array( $parts['json'] ) && isset( $parts['json']['settings'] ) && is_array( $parts['json']['settings'] )
			? $parts['json']['settings'] : array();
		$result   = $this->apply_pushed_settings( $incoming );
		return $this->rest_response( $result, $result['ok'] ? 200 : 422 );
	}

	/**
	 * POST /agent/scan/malware.
	 *
	 * @param mixed $request WP_REST_Request.
	 * @return mixed
	 */
	public function rest_scan_malware( $request ) {
		$parts = $this->request_parts( $request );
		$error = $this->guard_signed( $parts );
		return null !== $error ? $error : $this->rest_response( $this->queue_scan( 'malware' ), 202 );
	}

	/**
	 * POST /agent/scan/integrity.
	 *
	 * @param mixed $request WP_REST_Request.
	 * @return mixed
	 */
	public function rest_scan_integrity( $request ) {
		$parts = $this->request_parts( $request );
		$error = $this->guard_signed( $parts );
		return null !== $error ? $error : $this->rest_response( $this->queue_scan( 'integrity' ), 202 );
	}

	// ------------------------------------------------------------------
	// Hub: site URL validation (SSRF boundary).
	// ------------------------------------------------------------------

	/**
	 * Validate a client site URL for hub outbound requests.
	 * Default policy: public HTTPS, port 443, no credentials,
	 * DNS resolves only to public addresses. With the
	 * explicit private-sites toggle (local staging), private/
	 * loopback hosts and plain HTTP are allowed instead.
	 *
	 * @param string $url           Candidate site URL.
	 * @param bool   $allow_private Private-sites toggle value.
	 * @return string|null Error code, or null when valid.
	 */
	public function validate_site_url( $url, $allow_private ) {
		$url = is_string( $url ) ? trim( $url ) : '';
		if ( '' === $url || strlen( $url ) > 255
			|| 1 === preg_match( '/[\x00-\x20\x7F]/', $url ) ) {
			return 'invalid_url';
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || ! isset( $parts['scheme'], $parts['host'] ) ) {
			return 'invalid_url';
		}
		$scheme = strtolower( (string) $parts['scheme'] );
		if ( $allow_private ) {
			if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
				return 'invalid_url';
			}
		} elseif ( 'https' !== $scheme ) {
			return 'https_required';
		}
		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return 'credentials_not_allowed';
		}
		if ( ! $allow_private && isset( $parts['port'] ) && 443 !== (int) $parts['port'] ) {
			return 'port_not_allowed';
		}
		$host = strtolower( trim( (string) $parts['host'], '[]' ) );
		if ( '' === $host ) {
			return 'invalid_host';
		}
		if ( $allow_private ) {
			// Staging mode: private/loopback hosts are allowed,
			// but cloud metadata, CGNAT, documentation,
			// benchmarking, multicast, reserved and
			// translation-embedded (NAT64/mapped) forms of
			// those stay refused — there is no staging reason
			// to pair with 169.254.169.254 in any encoding.
			if ( WafRuleFeed::is_always_blocked_host( $host ) ) {
				return 'private_host';
			}
			return null;
		}
		// Public policy reuses the feed validator (host shape,
		// public IP literals) plus DNS resolution checks.
		$syntax_error = WafRuleFeed::validate_url_syntax( $url );
		if ( null !== $syntax_error ) {
			return $syntax_error;
		}
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return null;
		}
		$addresses = $this->resolve_host( $host );
		if ( empty( $addresses ) ) {
			return 'dns_failed';
		}
		foreach ( $addresses as $address ) {
			if ( ! WafRuleFeed::is_public_ip( (string) $address ) ) {
				return 'private_host';
			}
		}
		if ( function_exists( 'wp_http_validate_url' ) && ! wp_http_validate_url( $url ) ) {
			return 'invalid_url';
		}
		return null;
	}

	/**
	 * Normalise a site URL: scheme + host + port + path,
	 * no query/fragment, no trailing slash.
	 *
	 * @param string $url Raw URL.
	 * @return string
	 */
	public static function normalize_site_url( $url ) {
		$parts = wp_parse_url( trim( (string) $url ) );
		if ( ! is_array( $parts ) || ! isset( $parts['scheme'], $parts['host'] ) ) {
			return '';
		}
		$normalized = strtolower( (string) $parts['scheme'] ) . '://' . strtolower( (string) $parts['host'] );
		if ( isset( $parts['port'] ) ) {
			$normalized .= ':' . (int) $parts['port'];
		}
		$path = isset( $parts['path'] ) ? rtrim( (string) $parts['path'], '/' ) : '';
		// Strip a pasted /wp-json suffix so admins can paste
		// either the site URL or its REST base.
		$path = (string) preg_replace( '#/wp-json$#', '', $path );
		return $normalized . $path;
	}

	/**
	 * Resolve a host to IP addresses (A + AAAA).
	 *
	 * @param string $host Hostname.
	 * @return string[]
	 */
	private function resolve_host( $host ) {
		if ( null !== $this->resolver ) {
			$resolved = call_user_func( $this->resolver, $host );
			return is_array( $resolved ) ? array_values( array_filter( $resolved, 'is_string' ) ) : array();
		}
		$addresses = array();
		if ( function_exists( 'dns_get_record' ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- DNS failure is handled as an empty result (fail closed).
			$records = @dns_get_record( $host, DNS_A + DNS_AAAA );
			foreach ( is_array( $records ) ? $records : array() as $record ) {
				if ( isset( $record['ip'] ) && is_string( $record['ip'] ) ) {
					$addresses[] = $record['ip'];
				}
				if ( isset( $record['ipv6'] ) && is_string( $record['ipv6'] ) ) {
					$addresses[] = $record['ipv6'];
				}
			}
		}
		if ( empty( $addresses ) && function_exists( 'gethostbynamel' ) ) {
			$ipv4      = gethostbynamel( $host );
			$addresses = is_array( $ipv4 ) ? $ipv4 : array();
		}
		return array_values( array_unique( $addresses ) );
	}

	// ------------------------------------------------------------------
	// Hub: outbound signed client.
	// ------------------------------------------------------------------

	/**
	 * Candidate REST bases for a site, best first: pretty
	 * permalinks, then plain-permalink rest_route form.
	 *
	 * @param string $site_url Normalised site URL.
	 * @return string[]
	 */
	public static function rest_base_candidates( $site_url ) {
		return array(
			$site_url . '/wp-json',
			$site_url . '/?rest_route=',
		);
	}

	/**
	 * Build the request URL for a route on a REST base.
	 *
	 * @param string $rest_base REST base (see candidates).
	 * @param string $route     Route, e.g. /abss/v1/agent/status.
	 * @return string
	 */
	public static function route_url( $rest_base, $route ) {
		return $rest_base . $route;
	}

	/**
	 * One hub outbound request. SSRF policy is re-validated
	 * on every call (settings/DNS may have changed since
	 * pairing); redirects are never followed.
	 *
	 * @param string              $site_url Site URL (for validation).
	 * @param string              $url      Full request URL.
	 * @param string              $method   HTTP method.
	 * @param array<string,mixed> $payload  JSON payload (POST) or empty.
	 * @param string              $secret   Shared secret, '' for pairing.
	 * @param string              $route    Canonical route for signing.
	 * @return array{ok:bool,status:int,data:array<string,mixed>,error:string}
	 */
	private function hub_request( $site_url, $url, $method, array $payload, $secret, $route ) {
		$fail = static function ( $error, $status = 0 ) {
			return array(
				'ok'     => false,
				'status' => $status,
				'data'   => array(),
				'error'  => $error,
			);
		};

		$allow_private = (bool) Settings::get( 'central_allow_private_sites', false );
		$url_error     = $this->validate_site_url( $site_url, $allow_private );
		if ( null !== $url_error ) {
			return $fail( $url_error );
		}

		$body    = 'POST' === $method ? (string) wp_json_encode( $payload ) : '';
		$headers = array(
			'Accept'       => 'application/json',
			'Content-Type' => 'application/json',
		);
		if ( '' !== (string) $secret ) {
			$nonce_raw = $this->secure_random_bytes( 16 );
			if ( '' === $nonce_raw ) {
				return $fail( 'random_failed' );
			}
			$nonce                       = bin2hex( $nonce_raw );
			$timestamp                   = $this->now();
			$headers['X-ABSS-Timestamp'] = (string) $timestamp;
			$headers['X-ABSS-Nonce']     = $nonce;
			$headers['X-ABSS-Signature'] = self::sign_request( $secret, $method, $route, $timestamp, $nonce, $body );
		}

		$response = wp_remote_post(
			$url,
			array(
				'method'              => $method,
				'timeout'             => self::FETCH_TIMEOUT,
				'redirection'         => 0,
				'sslverify'           => true,
				'reject_unsafe_urls'  => ! $allow_private,
				'limit_response_size' => self::MAX_BODY_BYTES + 1,
				'headers'             => $headers,
				'body'                => $body,
			)
		);

		if ( is_wp_error( $response ) ) {
			return $fail( 'fetch_failed' );
		}
		$status = (int) wp_remote_retrieve_response_code( $response );
		$raw    = wp_remote_retrieve_body( $response );
		$raw    = is_string( $raw ) ? $raw : '';
		if ( strlen( $raw ) > self::MAX_BODY_BYTES ) {
			return $fail( 'response_too_large', $status );
		}
		$data = json_decode( $raw, true );
		$data = is_array( $data ) ? $data : array();

		if ( $status < 200 || $status >= 300 ) {
			$error = isset( $data['error'] ) && is_string( $data['error'] )
				? sanitize_key( $data['error'] ) : 'http_' . $status;
			return $fail( $error, $status );
		}
		return array(
			'ok'     => true,
			'status' => $status,
			'data'   => $data,
			'error'  => '',
		);
	}

	/**
	 * Signed request to a registered site (secret decrypted
	 * here; never leaves this class).
	 *
	 * @param array<string,mixed> $site    Site row as array.
	 * @param string              $method  HTTP method.
	 * @param string              $route   Route, e.g. /abss/v1/agent/status.
	 * @param array<string,mixed> $payload JSON payload.
	 * @return array{ok:bool,status:int,data:array<string,mixed>,error:string}
	 */
	public function site_request( array $site, $method, $route, array $payload = array() ) {
		$secret = $this->decrypt_secret(
			isset( $site['secret_encrypted'] ) ? (string) $site['secret_encrypted'] : '',
			'hub'
		);
		if ( '' === $secret ) {
			return array(
				'ok'     => false,
				'status' => 0,
				'data'   => array(),
				'error'  => 'secret_unreadable',
			);
		}
		$rest_base = isset( $site['rest_base'] ) && '' !== (string) $site['rest_base']
			? (string) $site['rest_base']
			: self::rest_base_candidates( (string) $site['site_url'] )[0];
		return $this->hub_request(
			(string) $site['site_url'],
			self::route_url( $rest_base, $route ),
			$method,
			$payload,
			$secret,
			$route
		);
	}

	// ------------------------------------------------------------------
	// Hub: registry.
	// ------------------------------------------------------------------

	/**
	 * All registered sites (secret stays encrypted).
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public function list_sites() {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return array();
		}
		self::ensure_tables_if_needed();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$rows  = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT * FROM %i ORDER BY name ASC, id ASC LIMIT %d',
				self::sites_table_name(),
				self::MAX_SITES
			)
		);
		$sites = array();
		foreach ( (array) $rows as $row ) {
			$sites[] = $this->site_row_to_array( $row );
		}
		return $sites;
	}

	/**
	 * One registered site by ID, or null.
	 *
	 * @param int $site_id Site ID.
	 * @return array<string,mixed>|null
	 */
	public function get_site( $site_id ) {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return null;
		}
		self::ensure_tables_if_needed();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$row = $wpdb->get_row(
			$wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', self::sites_table_name(), (int) $site_id )
		);
		return $row ? $this->site_row_to_array( $row ) : null;
	}

	/**
	 * Normalise a DB row to the site array shape, decoding
	 * the stored status summary.
	 *
	 * @param object $row DB row.
	 * @return array<string,mixed>
	 */
	private function site_row_to_array( $row ) {
		$status = isset( $row->last_status ) && is_string( $row->last_status )
			? json_decode( $row->last_status, true ) : null;
		return array(
			'id'               => isset( $row->id ) ? (int) $row->id : 0,
			'name'             => isset( $row->name ) ? (string) $row->name : '',
			'site_url'         => isset( $row->site_url ) ? (string) $row->site_url : '',
			'rest_base'        => isset( $row->rest_base ) ? (string) $row->rest_base : '',
			'secret_encrypted' => isset( $row->secret_encrypted ) ? (string) $row->secret_encrypted : '',
			'health'           => isset( $row->health ) ? (string) $row->health : 'unknown',
			'plugin_version'   => isset( $row->plugin_version ) ? (string) $row->plugin_version : '',
			'last_status'      => is_array( $status ) ? $status : array(),
			'last_error'       => isset( $row->last_error ) ? (string) $row->last_error : '',
			'added_at'         => isset( $row->added_at ) ? (int) $row->added_at : 0,
			'last_seen_at'     => isset( $row->last_seen_at ) ? (int) $row->last_seen_at : 0,
			'last_checked_at'  => isset( $row->last_checked_at ) ? (int) $row->last_checked_at : 0,
		);
	}

	/**
	 * Add a site by exchanging its pairing code, then
	 * verify with a signed status call before storing.
	 * Caller checks capability + nonce.
	 *
	 * @param string $name     Display name ('' = agent site name).
	 * @param string $site_url Client site URL.
	 * @param string $code     One-time pairing code.
	 * @return array{ok:bool,site_id:int,error:string}
	 */
	public function add_site( $name, $site_url, $code ) {
		$result = array(
			'ok'      => false,
			'site_id' => 0,
			'error'   => '',
		);
		if ( ! self::hub_enabled() ) {
			$result['error'] = __( 'Central role is not set to hub (or central management is bypassed).', 'ab-security-shield' );
			return $result;
		}
		$site_url = self::normalize_site_url( $site_url );
		if ( '' === $site_url ) {
			$result['error'] = __( 'That site URL is not valid.', 'ab-security-shield' );
			return $result;
		}
		if ( count( $this->list_sites() ) >= self::MAX_SITES ) {
			$result['error'] = __( 'The hub site limit has been reached.', 'ab-security-shield' );
			return $result;
		}
		// License tier limit (2.4.1): gates ADDING sites
		// only. Sites already paired above the limit keep
		// working (grandfathered) and every security
		// feature stays free at every tier.
		$license = new License( $this->clock );
		if ( ! $license->can_add_hub_site( count( $this->list_sites() ) ) ) {
			$result['error'] = sprintf(
				/* translators: 1: hub site limit, 2: support email address. */
				__( 'Your license allows %1$d paired hub sites, and that limit has been reached. Sites already paired keep working. To add more, upgrade your license — contact %2$s.', 'ab-security-shield' ),
				$license->hub_site_limit(),
				License::contact_email()
			);
			return $result;
		}
		foreach ( $this->list_sites() as $existing ) {
			if ( $existing['site_url'] === $site_url ) {
				$result['error'] = __( 'That site is already registered. Remove it first to re-pair.', 'ab-security-shield' );
				return $result;
			}
		}

		$allow_private = (bool) Settings::get( 'central_allow_private_sites', false );
		$url_error     = $this->validate_site_url( $site_url, $allow_private );
		if ( null !== $url_error ) {
			$result['error'] = $this->site_url_error_message( $url_error );
			return $result;
		}

		// Try pretty-permalink REST base, then rest_route form.
		$pair_payload = array(
			'code'     => (string) $code,
			'hub_url'  => home_url( '/' ),
			'hub_name' => get_bloginfo( 'name' ),
		);
		$paired       = null;
		$rest_base    = '';
		foreach ( self::rest_base_candidates( $site_url ) as $candidate ) {
			$response = $this->hub_request(
				$site_url,
				self::route_url( $candidate, '/abss/v1/agent/pair' ),
				'POST',
				$pair_payload,
				'',
				'/abss/v1/agent/pair'
			);
			if ( $response['ok'] && ! empty( $response['data']['secret'] ) ) {
				$paired    = $response['data'];
				$rest_base = $candidate;
				break;
			}
			// A 403 means the endpoint answered and rejected
			// the code; trying the other base would burn
			// attempts. Only fall through on 404/network.
			if ( 403 === $response['status'] || 429 === $response['status'] ) {
				$result['error'] = 429 === $response['status']
					? __( 'The client site rate-limited pairing attempts. Wait a minute and try again.', 'ab-security-shield' )
					: __( 'Pairing failed: the code was wrong, expired, or already used. Generate a fresh code on the client site.', 'ab-security-shield' );
				return $result;
			}
		}
		if ( null === $paired ) {
			$result['error'] = __( 'Could not reach the agent endpoint on that site. Check the URL, that AB Security Shield is active there with central role "agent", and that REST API requests are not blocked.', 'ab-security-shield' );
			return $result;
		}

		$secret    = (string) $paired['secret'];
		$encrypted = $this->encrypt_secret( $secret, 'hub' );
		if ( '' === $encrypted ) {
			$result['error'] = __( 'Could not encrypt the shared secret for storage; the site was not added. Re-pair after fixing this.', 'ab-security-shield' );
			return $result;
		}

		$display_name = substr( sanitize_text_field( (string) $name ), 0, 191 );
		if ( '' === $display_name ) {
			$display_name = isset( $paired['site_name'] )
				? substr( sanitize_text_field( (string) $paired['site_name'] ), 0, 191 ) : $site_url;
		}

		global $wpdb;
		self::ensure_tables_if_needed();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom plugin table; values bound by $wpdb->insert().
		$inserted = $wpdb->insert(
			self::sites_table_name(),
			array(
				'name'             => $display_name,
				'site_url'         => $site_url,
				'rest_base'        => $rest_base,
				'secret_encrypted' => $encrypted,
				'health'           => 'unknown',
				'plugin_version'   => isset( $paired['plugin_version'] )
					? substr( sanitize_text_field( (string) $paired['plugin_version'] ), 0, 32 ) : '',
				'last_status'      => '',
				'last_error'       => '',
				'added_at'         => $this->now(),
				'last_seen_at'     => 0,
				'last_checked_at'  => 0,
			),
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%d' )
		);
		if ( false === $inserted ) {
			$result['error'] = __( 'The site paired but could not be stored. Check the database and re-pair.', 'ab-security-shield' );
			return $result;
		}
		$site_id = (int) $wpdb->insert_id;

		$this->log_event(
			'central_site_added',
			sprintf(
				/* translators: 1: site name, 2: site URL. */
				__( 'Central hub site added: %1$s (%2$s).', 'ab-security-shield' ),
				$display_name,
				$site_url
			)
		);

		// Verify immediately with a signed status call.
		$site = $this->get_site( $site_id );
		if ( null !== $site ) {
			$this->refresh_site( $site );
		}

		$result['ok']      = true;
		$result['site_id'] = $site_id;
		return $result;
	}

	/**
	 * Human message for a site-URL validation error code.
	 *
	 * @param string $code Error code.
	 * @return string
	 */
	private function site_url_error_message( $code ) {
		switch ( $code ) {
			case 'https_required':
				return __( 'Client sites must use HTTPS. For local staging only, enable "Allow private/local client sites" first.', 'ab-security-shield' );
			case 'private_host':
				return __( 'That host resolves to a private address and was refused (SSRF protection). For local staging only, enable "Allow private/local client sites".', 'ab-security-shield' );
			case 'dns_failed':
				return __( 'That host could not be resolved, so the site was refused (fail closed).', 'ab-security-shield' );
			case 'credentials_not_allowed':
				return __( 'Site URLs must not contain a username or password.', 'ab-security-shield' );
			case 'port_not_allowed':
				return __( 'Remote client sites must use the standard HTTPS port (443).', 'ab-security-shield' );
			default:
				return __( 'That site URL is not valid.', 'ab-security-shield' );
		}
	}

	/**
	 * Remove a registered site (hub side only; the agent
	 * keeps its secret until revoked there — the UI says so).
	 * Caller checks capability + nonce + confirmation.
	 *
	 * @param int $site_id Site ID.
	 * @return bool
	 */
	public function remove_site( $site_id ) {
		global $wpdb;
		$site = $this->get_site( $site_id );
		if ( null === $site || ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return false;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement.
		$deleted = $wpdb->query(
			$wpdb->prepare( 'DELETE FROM %i WHERE id = %d', self::sites_table_name(), (int) $site_id )
		);
		if ( false === $deleted ) {
			return false;
		}
		$this->log_event(
			'central_site_removed',
			sprintf(
				/* translators: 1: site name, 2: site URL. */
				__( 'Central hub site removed: %1$s (%2$s). Revoke the hub on the client site too, or it can still accept this hub\'s secret.', 'ab-security-shield' ),
				$site['name'],
				$site['site_url']
			)
		);
		return true;
	}

	// ------------------------------------------------------------------
	// Hub: refresh, alerts, actions, profiles.
	// ------------------------------------------------------------------

	/**
	 * Refresh one site's status and store the summary.
	 * Health is recomputed hub-side (outdated check uses
	 * the hub version). Failure marks the site offline but
	 * keeps the last good summary.
	 *
	 * @param array<string,mixed> $site Site row as array.
	 * @return array{ok:bool,health:string,error:string}
	 */
	public function refresh_site( array $site ) {
		global $wpdb;
		$response = $this->site_request( $site, 'GET', '/abss/v1/agent/status' );
		$now      = $this->now();

		if ( ! $response['ok'] ) {
			if ( isset( $wpdb ) && is_object( $wpdb ) ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; values bound by $wpdb->update().
				$wpdb->update(
					self::sites_table_name(),
					array(
						'health'          => 'offline',
						'last_error'      => substr( (string) $response['error'], 0, 255 ),
						'last_checked_at' => $now,
					),
					array( 'id' => (int) $site['id'] ),
					array( '%s', '%s', '%d' ),
					array( '%d' )
				);
			}
			$this->maybe_alert( $site, 'offline', $site['last_status'] );
			return array(
				'ok'     => false,
				'health' => 'offline',
				'error'  => (string) $response['error'],
			);
		}

		$status                   = $this->sanitize_status_payload( $response['data'] );
		$health                   = self::compute_health(
			$status,
			defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '',
			$now
		);
		$status['health']         = $health['health'];
		$status['health_reasons'] = $health['reasons'];

		if ( isset( $wpdb ) && is_object( $wpdb ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; values bound by $wpdb->update().
			$wpdb->update(
				self::sites_table_name(),
				array(
					'health'          => $health['health'],
					'plugin_version'  => substr( (string) $status['plugin_version'], 0, 32 ),
					'last_status'     => (string) wp_json_encode( $status ),
					'last_error'      => '',
					'last_seen_at'    => $now,
					'last_checked_at' => $now,
				),
				array( 'id' => (int) $site['id'] ),
				array( '%s', '%s', '%s', '%s', '%d', '%d' ),
				array( '%d' )
			);
		}

		$this->maybe_alert( $site, $health['health'], $status );

		return array(
			'ok'     => true,
			'health' => $health['health'],
			'error'  => '',
		);
	}

	/**
	 * Re-validate an agent status payload before storing/
	 * displaying it: a compromised or spoofed agent must
	 * not inject markup or absurd values into the hub.
	 *
	 * @param array<string,mixed> $data Raw payload.
	 * @return array<string,mixed>
	 */
	private function sanitize_status_payload( array $data ) {
		$text     = static function ( $value, $max = 191 ) {
			return is_string( $value ) ? substr( sanitize_text_field( $value ), 0, $max ) : '';
		};
		$scan     = static function ( $value, $is_malware = false ) use ( $text ) {
			$value  = is_array( $value ) ? $value : array();
			$counts = self::int_counts( isset( $value['counts'] ) ? $value['counts'] : array() );
			if ( $is_malware ) {
				// Stored hub counts are always effective
				// ('high' includes checksum findings), so
				// every hub view can read them directly.
				$counts = self::int_counts( self::effective_malware_counts( $counts ) );
			}
			return array(
				'status'        => $text( isset( $value['status'] ) ? $value['status'] : '', 32 ),
				'finished_at'   => isset( $value['finished_at'] ) ? max( 0, (int) $value['finished_at'] ) : 0,
				'last_run'      => isset( $value['last_run'] ) ? max( 0, (int) $value['last_run'] ) : 0,
				'checked_files' => isset( $value['checked_files'] ) ? max( 0, (int) $value['checked_files'] ) : 0,
				'counts'        => $counts,
			);
		};
		$watchdog = isset( $data['watchdog'] ) && is_array( $data['watchdog'] ) ? $data['watchdog'] : array();
		$auto     = isset( $data['auto_update'] ) && is_array( $data['auto_update'] ) ? $data['auto_update'] : array();
		$backups  = isset( $data['backups'] ) && is_array( $data['backups'] ) ? $data['backups'] : array();

		return array(
			'site_url'          => $text( isset( $data['site_url'] ) ? $data['site_url'] : '', 255 ),
			'site_name'         => $text( isset( $data['site_name'] ) ? $data['site_name'] : '' ),
			'plugin_version'    => $text( isset( $data['plugin_version'] ) ? $data['plugin_version'] : '', 32 ),
			'wordpress_version' => $text( isset( $data['wordpress_version'] ) ? $data['wordpress_version'] : '', 32 ),
			'php_version'       => $text( isset( $data['php_version'] ) ? $data['php_version'] : '', 32 ),
			'waf_enabled'       => ! empty( $data['waf_enabled'] ),
			'waf_mode'          => in_array( isset( $data['waf_mode'] ) ? $data['waf_mode'] : '', array( 'monitor', 'learning', 'block' ), true )
				? (string) $data['waf_mode'] : 'monitor',
			'malware_scan'      => $scan( isset( $data['malware_scan'] ) ? $data['malware_scan'] : array(), true ),
			'file_integrity'    => $scan( isset( $data['file_integrity'] ) ? $data['file_integrity'] : array() ),
			'vulnerabilities'   => $scan( isset( $data['vulnerabilities'] ) ? $data['vulnerabilities'] : array() ),
			'auto_update'       => array(
				'enabled' => ! empty( $auto['enabled'] ),
				'counts'  => self::int_counts( isset( $auto['counts'] ) ? $auto['counts'] : array() ),
			),
			'backups'           => array(
				'counts' => self::int_counts( isset( $backups['counts'] ) ? $backups['counts'] : array() ),
			),
			'lockouts_24h'      => isset( $data['lockouts_24h'] ) ? max( 0, (int) $data['lockouts_24h'] ) : 0,
			'lockouts_current'  => isset( $data['lockouts_current'] ) ? max( 0, (int) $data['lockouts_current'] ) : 0,
			'watchdog'          => array(
				'enabled'        => ! empty( $watchdog['enabled'] ),
				'last_run_at'    => isset( $watchdog['last_run_at'] ) ? max( 0, (int) $watchdog['last_run_at'] ) : 0,
				'last_change_at' => isset( $watchdog['last_change_at'] ) ? max( 0, (int) $watchdog['last_change_at'] ) : 0,
			),
			'generated_at'      => isset( $data['generated_at'] ) ? max( 0, (int) $data['generated_at'] ) : 0,
		);
	}

	/**
	 * Refresh the stalest sites (bounded batch).
	 *
	 * @param int $limit Maximum sites this run.
	 * @return array{checked:int,ok:int,offline:int}
	 */
	public function refresh_sites( $limit = self::REFRESH_BATCH ) {
		$sites = $this->list_sites();
		usort(
			$sites,
			static function ( $a, $b ) {
				return $a['last_checked_at'] <=> $b['last_checked_at'];
			}
		);
		$summary = array(
			'checked' => 0,
			'ok'      => 0,
			'offline' => 0,
		);
		foreach ( array_slice( $sites, 0, max( 1, (int) $limit ) ) as $site ) {
			$result = $this->refresh_site( $site );
			++$summary['checked'];
			if ( $result['ok'] ) {
				++$summary['ok'];
			} else {
				++$summary['offline'];
			}
		}
		return $summary;
	}

	/**
	 * Hourly cron: refresh sites (hub role only).
	 *
	 * @return void
	 */
	public function cron_refresh() {
		if ( ! self::hub_enabled() ) {
			return;
		}
		$this->refresh_sites();
	}

	/**
	 * Email the owner on health transitions into critical/
	 * offline, or when critical findings increase.
	 * Transition-only + per-site dedupe state, so a site
	 * that stays critical does not email every hour.
	 *
	 * @param array<string,mixed> $site       Site before refresh.
	 * @param string              $new_health Health after refresh.
	 * @param array<string,mixed> $status     Latest status summary.
	 * @return void
	 */
	private function maybe_alert( array $site, $new_health, array $status ) {
		if ( ! (bool) Settings::get( 'central_alerts_enabled', true )
			|| ! (bool) Settings::get( 'alerts_enabled', true ) ) {
			return;
		}
		$critical_count = isset( $status['malware_scan']['counts']['critical'] )
			? (int) $status['malware_scan']['counts']['critical'] : 0;
		$alert_key      = $new_health . ':' . $critical_count;

		$state = get_option( self::ALERT_STATE_OPTION, array() );
		$state = is_array( $state ) ? $state : array();
		$key   = 'site_' . (int) $site['id'];
		$prev  = isset( $state[ $key ] ) && is_array( $state[ $key ] ) ? $state[ $key ] : array(
			'health'         => (string) $site['health'],
			'critical_count' => 0,
			'alert_key'      => '',
		);

		$should_alert = false;
		if ( in_array( $new_health, array( 'critical', 'offline' ), true )
			&& $prev['health'] !== $new_health ) {
			$should_alert = true;
		}
		if ( 'critical' === $new_health && $critical_count > (int) $prev['critical_count'] ) {
			$should_alert = true;
		}

		$state[ $key ] = array(
			'health'         => $new_health,
			'critical_count' => $critical_count,
			'alert_key'      => $alert_key,
			'updated_at'     => $this->now(),
		);
		update_option( self::ALERT_STATE_OPTION, $state, false );

		if ( ! $should_alert ) {
			return;
		}

		$recipient = ( new EmailAlerts( $this->clock ) )->recipient();
		$subject   = sprintf(
			/* translators: 1: site name, 2: health state. */
			__( '[Security Shield Hub] %1$s is %2$s', 'ab-security-shield' ),
			$site['name'],
			$new_health
		);
		$body = sprintf(
			/* translators: 1: site name, 2: site URL, 3: health state, 4: critical finding count. */
			__( "Central management alert\n\nSite: %1\$s\nURL: %2\$s\nHealth: %3\$s\nCritical malware findings: %4\$d\n\nOpen Security Shield > Central on the hub site for details. Counts only are shown here; review findings on the client site itself.", 'ab-security-shield' ),
			$site['name'],
			$site['site_url'],
			$new_health,
			$critical_count
		);
		$sent = function_exists( 'wp_mail' ) ? wp_mail( $recipient, $subject, $body ) : false;
		$this->log_event(
			'central_site_alert',
			sprintf(
				/* translators: 1: site name, 2: health state, 3: sent or failed. */
				__( 'Central hub alert for %1$s (%2$s): email %3$s.', 'ab-security-shield' ),
				$site['name'],
				$new_health,
				$sent ? __( 'sent', 'ab-security-shield' ) : __( 'failed', 'ab-security-shield' )
			)
		);
	}

	/**
	 * Push a settings array to one site.
	 *
	 * @param array<string,mixed> $site     Site row as array.
	 * @param array<string,mixed> $settings Export-safe settings.
	 * @param string              $source   Source label for the log.
	 * @return array{ok:bool,error:string,changed:string[]}
	 */
	public function push_settings_to_site( array $site, array $settings, $source ) {
		// Defence in depth: never send secrets/central keys,
		// even if a caller built the array by hand. The agent
		// rejects them anyway.
		$settings = SettingsTransfer::exportable_settings( $settings );
		$response = $this->site_request(
			$site,
			'POST',
			'/abss/v1/agent/settings/push',
			array( 'settings' => $settings )
		);
		$changed  = isset( $response['data']['changed'] ) && is_array( $response['data']['changed'] )
			? array_values( array_filter( $response['data']['changed'], 'is_string' ) ) : array();
		$this->log_event(
			'central_hub_action',
			sprintf(
				/* translators: 1: site name, 2: source label, 3: result. */
				__( 'Central hub pushed settings (%2$s) to %1$s: %3$s.', 'ab-security-shield' ),
				$site['name'],
				(string) $source,
				$response['ok']
					? sprintf(
						/* translators: %d: changed setting count. */
						__( 'applied, %d setting(s) changed', 'ab-security-shield' ),
						count( $changed )
					)
					: sprintf(
						/* translators: %s: error code. */
						__( 'failed (%s)', 'ab-security-shield' ),
						(string) $response['error']
					)
			)
		);
		return array(
			'ok'      => $response['ok'],
			'error'   => (string) $response['error'],
			'changed' => $changed,
		);
	}

	/**
	 * Trigger a scan on one site.
	 *
	 * @param array<string,mixed> $site Site row as array.
	 * @param string              $type malware|integrity.
	 * @return array{ok:bool,error:string}
	 */
	public function trigger_scan_on_site( array $site, $type ) {
		$route    = 'integrity' === $type ? '/abss/v1/agent/scan/integrity' : '/abss/v1/agent/scan/malware';
		$response = $this->site_request( $site, 'POST', $route, array() );
		$status   = isset( $response['data']['status'] ) ? (string) $response['data']['status'] : '';
		if ( $response['ok'] ) {
			$result = 'already_queued' === $status
				? __( 'already queued', 'ab-security-shield' )
				: __( 'queued', 'ab-security-shield' );
		} else {
			$result = sprintf(
				/* translators: %s: error code. */
				__( 'failed (%s)', 'ab-security-shield' ),
				(string) $response['error']
			);
		}
		$this->log_event(
			'central_hub_action',
			sprintf(
				/* translators: 1: site name, 2: scan type, 3: result. */
				__( 'Central hub triggered a %2$s scan on %1$s: %3$s.', 'ab-security-shield' ),
				$site['name'],
				(string) $type,
				$result
			)
		);
		return array(
			'ok'    => $response['ok'],
			'error' => (string) $response['error'],
		);
	}

	/**
	 * Saved settings profiles (export-safe settings only,
	 * re-filtered on read).
	 *
	 * @return array<string,array{settings:array<string,mixed>,created_at:int,updated_at:int}>
	 */
	public function list_profiles() {
		$stored   = get_option( self::PROFILES_OPTION, array() );
		$profiles = array();
		if ( is_array( $stored ) ) {
			foreach ( $stored as $name => $profile ) {
				if ( ! is_string( $name ) || ! is_array( $profile )
					|| ! isset( $profile['settings'] ) || ! is_array( $profile['settings'] ) ) {
					continue;
				}
				$profiles[ $name ] = array(
					'settings'   => SettingsTransfer::exportable_settings( $profile['settings'] ),
					'created_at' => isset( $profile['created_at'] ) ? (int) $profile['created_at'] : 0,
					'updated_at' => isset( $profile['updated_at'] ) ? (int) $profile['updated_at'] : 0,
				);
			}
		}
		return $profiles;
	}

	/**
	 * Save the hub's current export-safe settings as a
	 * named profile. Caller checks capability + nonce.
	 *
	 * @param string $name Profile name.
	 * @return array{ok:bool,error:string}
	 */
	public function save_profile( $name ) {
		$name = substr( sanitize_text_field( (string) $name ), 0, 64 );
		if ( '' === $name ) {
			return array(
				'ok'    => false,
				'error' => __( 'Give the profile a name.', 'ab-security-shield' ),
			);
		}
		$profiles = $this->list_profiles();
		if ( ! isset( $profiles[ $name ] ) && count( $profiles ) >= self::MAX_PROFILES ) {
			return array(
				'ok'    => false,
				'error' => __( 'The profile limit has been reached. Delete one first.', 'ab-security-shield' ),
			);
		}
		$profiles[ $name ] = array(
			'settings'   => SettingsTransfer::exportable_settings(),
			'created_at' => isset( $profiles[ $name ] ) ? $profiles[ $name ]['created_at'] : $this->now(),
			'updated_at' => $this->now(),
		);
		update_option( self::PROFILES_OPTION, $profiles, false );
		$this->log_event(
			'central_hub_action',
			sprintf(
				/* translators: %s: profile name. */
				__( 'Central hub settings profile saved: %s.', 'ab-security-shield' ),
				$name
			)
		);
		return array(
			'ok'    => true,
			'error' => '',
		);
	}

	/**
	 * Delete a saved profile. Caller checks capability + nonce.
	 *
	 * @param string $name Profile name.
	 * @return bool
	 */
	public function delete_profile( $name ) {
		$profiles = $this->list_profiles();
		if ( ! isset( $profiles[ $name ] ) ) {
			return false;
		}
		unset( $profiles[ $name ] );
		update_option( self::PROFILES_OPTION, $profiles, false );
		return true;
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
