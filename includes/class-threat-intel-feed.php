<?php
/**
 * Signed threat-intelligence feeds + opt-in privacy reporting.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * Signed threat-intelligence feeds + opt-in privacy reporting.
 *
 * Three independent feed clients, all OFF by default and with
 * deliberately NO built-in endpoint: the site owner supplies an
 * HTTPS URL and the HMAC secret shared with that feed's operator
 * for each feed they enable. Until a feed is enabled AND fully
 * configured, it makes no network request and applies nothing.
 *
 * 1. Signature feed: extra malware signature patterns.
 *    Payload: {"version":7,"signatures":[{"id":"x1",
 *    "pattern":"evilmarker","severity":"high","label":"..."}]}
 *    Patterns are regex bodies without delimiters and pass the
 *    same safety validation as administrator WAF custom rules
 *    (Waf::validate_custom_rule(): length cap, must compile, no
 *    backreferences, no nested quantifiers). Cap 100 patterns.
 *    Applied patterns run in the malware signature scan with
 *    rule IDs feed_signature_<id>; they never block requests.
 *
 * 2. Known-bad hash feed: SHA-256 file hashes.
 *    Payload: {"version":7,"hashes":["<sha256>", ...]} (objects
 *    {"sha256":"...","label":"..."} also accepted). Cap 5,000.
 *    A scanned file whose SHA-256 matches is a critical
 *    known_malware_hash finding (still report-only, still
 *    allowlistable by exact path+hash by an administrator).
 *
 * 3. Malicious-IP feed: IP/CIDR list for LOGIN blocking.
 *    Payload: {"version":7,"expires_at":1234567890,
 *    "cidrs":["45.33.10.0/24", ...]}. Cap 5,000 entries.
 *    Overly broad ranges (IPv4 prefix < 8, IPv6 prefix < 16)
 *    and non-public bases are rejected: a feed must not be able
 *    to block the whole internet or the LAN. Entries stop
 *    applying at expires_at (required to be in the future and
 *    at most 90 days out when present; absent means no expiry
 *    until replaced). Allowlisted IPs stay exempt, browsing and
 *    checkout are never affected (login only, like the manual
 *    blocklist), and switching the feed off stops it at once.
 *
 * Envelope + verification reuse the Batch A WAF rule-feed
 * machinery (WafRuleFeed): {"payload":{...},"signature":"<hex
 * HMAC-SHA256 of canonical payload JSON>"}, canonical JSON via
 * WafRuleFeed::canonical_json(), URL syntax + DNS SSRF checks
 * via WafRuleFeed::validate_url() (HTTPS only, port 443, no
 * credentials, no local/internal hosts, every resolved address
 * public), no redirects, TLS verification on,
 * reject_unsafe_urls, 10s timeout, response size capped.
 * Verification is constant-time and happens before anything is
 * applied; one invalid entry rejects the whole feed and the
 * previous data stays in force (fail closed, never partial).
 * Versions must increase; an equal version with identical data
 * is a no-op, a lower version is rejected as a downgrade. The
 * previous data set is kept and an administrator can roll back
 * (rollback swaps current/previous, so it can be undone).
 * Residual DNS-rebinding TOCTOU is the same as documented in
 * class-waf-rule-feed.php; the HMAC is the control that makes a
 * rebound response harmless.
 *
 * Privacy reporting (opt-in, off by default, admin endpoint
 * only): after a completed malware scan (or manually from
 * Settings), an anonymised counts-only report is POSTed to the
 * owner-supplied HTTPS endpoint, HMAC-signed with the report
 * secret in the X-ABSS-Signature header. The payload is EXACTLY
 * {"schema":1,"sent_at":<unix>,"counts":{critical,high,medium,
 * checksum_modified,checksum_missing,checksum_unexpected,
 * unverifiable,uploads_php,known_bad_hash,unknown_php,
 * cron_suspicious,db_findings,allowlisted},"checked_files":N,
 * "db_rows_scanned":N} — no site URL or name, no file paths, no
 * hashes, no usernames, no IP addresses in the payload. The
 * receiving server will still see the connecting IP address and
 * TLS metadata, as with any HTTPS request; only enable this for
 * an endpoint you trust. The same SSRF protections apply.
 */

use Throwable;

/**
 * Signed signature/hash/IP feed clients and privacy reporting.
 */
class ThreatIntelFeed {

	/**
	 * Feed type => settings prefix, state option, caps.
	 */
	const FEEDS = array(
		'signatures' => array(
			'prefix'    => 'threat_signature_feed',
			'option'    => 'abss_threat_signature_feed_state',
			'cron'      => 'abss_threat_signature_feed_update',
			'max_items' => 100,
			'max_bytes' => 262144,
		),
		'hashes'     => array(
			'prefix'    => 'threat_hash_feed',
			'option'    => 'abss_threat_hash_feed_state',
			'cron'      => 'abss_threat_hash_feed_update',
			'max_items' => 5000,
			'max_bytes' => 1048576,
		),
		'ips'        => array(
			'prefix'    => 'threat_ip_feed',
			'option'    => 'abss_threat_ip_feed_state',
			'cron'      => 'abss_threat_ip_feed_update',
			'max_items' => 5000,
			'max_bytes' => 1048576,
		),
	);

	/**
	 * Option storing privacy-report last-send state.
	 */
	const REPORT_STATE_OPTION = 'abss_threat_report_state';

	/**
	 * Fetch timeout in seconds.
	 */
	const FETCH_TIMEOUT = 10;

	/**
	 * Maximum IP-feed expiry horizon (90 days).
	 */
	const MAX_IP_EXPIRY_SECONDS = 7776000;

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
	 * Per-request cache of validated active data per feed type.
	 *
	 * @var array<string,array<int,mixed>>
	 */
	private $active_cache = array();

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
	 * Register optional daily crons and keep schedules in sync
	 * with settings (including settings saves).
	 *
	 * @return void
	 */
	public function register() {
		foreach ( self::FEEDS as $type => $feed ) {
			add_action(
				$feed['cron'],
				function () use ( $type ) {
					$this->cron_update( $type );
				}
			);
		}
		add_action( 'update_option_' . Settings::OPTION_NAME, array( $this, 'sync_cron_schedules' ) );
		$this->sync_cron_schedules();
	}

	/**
	 * Whether a feed is switched on and fully configured.
	 *
	 * @param string $type signatures|hashes|ips.
	 * @return bool
	 */
	public function is_configured( $type ) {
		if ( ! isset( self::FEEDS[ $type ] ) ) {
			return false;
		}
		$prefix = self::FEEDS[ $type ]['prefix'];
		return (bool) Settings::get( $prefix . '_enabled', false )
			&& '' !== (string) Settings::get( $prefix . '_url', '' )
			&& '' !== (string) Settings::get( $prefix . '_secret', '' );
	}

	/**
	 * Whether privacy reporting is on and fully configured.
	 *
	 * @return bool
	 */
	public function report_configured() {
		return (bool) Settings::get( 'threat_report_enabled', false )
			&& '' !== (string) Settings::get( 'threat_report_url', '' )
			&& '' !== (string) Settings::get( 'threat_report_secret', '' );
	}

	/**
	 * Stored state for one feed (re-validated on read: database
	 * content is not trusted, invalid entries are dropped).
	 *
	 * @param string $type signatures|hashes|ips.
	 * @return array<string,mixed>
	 */
	public function state( $type ) {
		$empty = array(
			'version'             => 0,
			'items'               => array(),
			'expires_at'          => 0,
			'updated_at'          => 0,
			'previous_version'    => 0,
			'previous_items'      => array(),
			'previous_expires_at' => 0,
			'previous_updated_at' => 0,
			'last_check'          => 0,
			'last_status'         => '',
			'last_error'          => '',
		);
		if ( ! isset( self::FEEDS[ $type ] ) ) {
			return $empty;
		}
		$stored = get_option( self::FEEDS[ $type ]['option'], array() );
		$stored = is_array( $stored ) ? $stored : array();

		return array(
			'version'             => isset( $stored['version'] ) ? max( 0, (int) $stored['version'] ) : 0,
			'items'               => self::sanitize_items( $type, isset( $stored['items'] ) ? $stored['items'] : array() ),
			'expires_at'          => isset( $stored['expires_at'] ) ? (int) $stored['expires_at'] : 0,
			'updated_at'          => isset( $stored['updated_at'] ) ? (int) $stored['updated_at'] : 0,
			'previous_version'    => isset( $stored['previous_version'] ) ? max( 0, (int) $stored['previous_version'] ) : 0,
			'previous_items'      => self::sanitize_items( $type, isset( $stored['previous_items'] ) ? $stored['previous_items'] : array() ),
			'previous_expires_at' => isset( $stored['previous_expires_at'] ) ? (int) $stored['previous_expires_at'] : 0,
			'previous_updated_at' => isset( $stored['previous_updated_at'] ) ? (int) $stored['previous_updated_at'] : 0,
			'last_check'          => isset( $stored['last_check'] ) ? (int) $stored['last_check'] : 0,
			'last_status'         => isset( $stored['last_status'] ) && is_string( $stored['last_status'] ) ? substr( $stored['last_status'], 0, 40 ) : '',
			'last_error'          => isset( $stored['last_error'] ) && is_string( $stored['last_error'] ) ? substr( $stored['last_error'], 0, 200 ) : '',
		);
	}

	/**
	 * Items currently in force for a feed. Empty unless the feed
	 * is enabled and configured (switching it off stops it at
	 * once without deleting stored state), and empty for an
	 * expired IP feed.
	 *
	 * @param string $type signatures|hashes|ips.
	 * @return array<int,mixed>
	 */
	public function active_items( $type ) {
		if ( isset( $this->active_cache[ $type ] ) ) {
			return $this->active_cache[ $type ];
		}
		$items = array();
		if ( $this->is_configured( $type ) ) {
			$state = $this->state( $type );
			if ( ! ( 'ips' === $type && $state['expires_at'] > 0 && $state['expires_at'] <= $this->now() ) ) {
				$items = $state['items'];
			}
		}
		$this->active_cache[ $type ] = $items;
		return $items;
	}

	/**
	 * Active signature patterns in scanner shape.
	 *
	 * @return array<int,array{id:string,pattern:string,severity:string,label:string}>
	 */
	public function active_signatures() {
		return $this->active_items( 'signatures' );
	}

	/**
	 * Whether a SHA-256 is on the known-bad hash list.
	 *
	 * @param string $hash SHA-256 hex.
	 * @return bool
	 */
	public function hash_is_known_bad( $hash ) {
		$hash = strtolower( trim( (string) $hash ) );
		if ( 1 !== preg_match( '/^[a-f0-9]{64}$/', $hash ) ) {
			return false;
		}
		foreach ( $this->active_items( 'hashes' ) as $entry ) {
			if ( isset( $entry['sha256'] ) && hash_equals( (string) $entry['sha256'], $hash ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether an IP matches the malicious-IP feed. Login-only
	 * use; the caller keeps allowlisted IPs exempt.
	 *
	 * @param string $ip Visitor IP address.
	 * @return bool
	 */
	public function ip_is_blocked( $ip ) {
		foreach ( $this->active_items( 'ips' ) as $cidr ) {
			if ( is_string( $cidr ) && IpBlocking::ip_matches_rule( (string) $ip, $cidr ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Fetch, verify and apply one feed now. Manual
	 * (administrator) and cron entry point; web callers must
	 * check capability + nonce first. On any failure the stored
	 * data is untouched.
	 *
	 * @param string $type signatures|hashes|ips.
	 * @return array{ok:bool,status:string,error:string,version:int,item_count:int}
	 */
	public function update_now( $type ) {
		if ( ! isset( self::FEEDS[ $type ] ) ) {
			return array(
				'ok'         => false,
				'status'     => 'unknown_feed',
				'error'      => __( 'Unknown threat-intel feed.', 'ab-security-shield' ),
				'version'    => 0,
				'item_count' => 0,
			);
		}
		$state = $this->state( $type );
		if ( ! $this->is_configured( $type ) ) {
			return $this->record_result( $type, $state, false, 'not_configured', __( 'This threat-intel feed is not enabled or is missing its URL/secret. No request was made.', 'ab-security-shield' ) );
		}

		$prefix = self::FEEDS[ $type ]['prefix'];
		$url    = (string) Settings::get( $prefix . '_url', '' );
		$secret = (string) Settings::get( $prefix . '_secret', '' );

		$fetched = $this->fetch_signed_payload( $url, $secret, self::FEEDS[ $type ]['max_bytes'] );
		if ( ! $fetched['ok'] ) {
			return $this->record_result( $type, $state, false, $fetched['error'], $fetched['message'] );
		}

		$parsed = self::parse_payload( $type, $fetched['payload'], $this->now() );
		if ( ! $parsed['ok'] ) {
			return $this->record_result( $type, $state, false, $parsed['error'], $parsed['message'] );
		}

		if ( $parsed['version'] < $state['version'] ) {
			return $this->record_result( $type, $state, false, 'downgrade_rejected', __( 'The feed version is older than the stored version, so it was rejected as a downgrade. Use rollback if you really want the previous data.', 'ab-security-shield' ) );
		}
		if ( $parsed['version'] === $state['version'] && $parsed['items'] === $state['items']
			&& $parsed['expires_at'] === $state['expires_at'] ) {
			return $this->record_result( $type, $state, true, 'up_to_date', '' );
		}

		$state['previous_version']    = $state['version'];
		$state['previous_items']      = $state['items'];
		$state['previous_expires_at'] = $state['expires_at'];
		$state['previous_updated_at'] = $state['updated_at'];
		$state['version']             = $parsed['version'];
		$state['items']               = $parsed['items'];
		$state['expires_at']          = $parsed['expires_at'];
		$state['updated_at']          = $this->now();
		unset( $this->active_cache[ $type ] );

		$result = $this->record_result( $type, $state, true, 'updated', '' );
		$this->log_event(
			'threat_feed_updated',
			sprintf(
				/* translators: 1: feed type, 2: feed version, 3: item count. */
				__( 'Signed threat-intel feed (%1$s) updated to version %2$d (%3$d item(s) now in force).', 'ab-security-shield' ),
				$type,
				$parsed['version'],
				count( $parsed['items'] )
			)
		);
		return $result;
	}

	/**
	 * Cron entry point for one feed.
	 *
	 * @param string $type signatures|hashes|ips.
	 * @return void
	 */
	public function cron_update( $type ) {
		if ( ! isset( self::FEEDS[ $type ] ) ) {
			return;
		}
		$prefix = self::FEEDS[ $type ]['prefix'];
		if ( (bool) Settings::get( $prefix . '_cron_enabled', false ) && $this->is_configured( $type ) ) {
			$this->update_now( $type );
		}
	}

	/**
	 * Roll back one feed to its previous data set (administrator
	 * action; caller checks capability + nonce). Swaps current
	 * and previous, so rolling back again undoes it.
	 *
	 * @param string $type signatures|hashes|ips.
	 * @return array{ok:bool,status:string,error:string,version:int,item_count:int}
	 */
	public function rollback( $type ) {
		if ( ! isset( self::FEEDS[ $type ] ) ) {
			return array(
				'ok'         => false,
				'status'     => 'unknown_feed',
				'error'      => __( 'Unknown threat-intel feed.', 'ab-security-shield' ),
				'version'    => 0,
				'item_count' => 0,
			);
		}
		$state = $this->state( $type );
		if ( 0 === $state['previous_version'] && empty( $state['previous_items'] ) ) {
			return $this->record_result( $type, $state, false, 'no_previous', __( 'There is no previous data set to roll back to.', 'ab-security-shield' ) );
		}

		$current                      = array(
			'version'    => $state['version'],
			'items'      => $state['items'],
			'expires_at' => $state['expires_at'],
			'updated_at' => $state['updated_at'],
		);
		$state['version']             = $state['previous_version'];
		$state['items']               = $state['previous_items'];
		$state['expires_at']          = $state['previous_expires_at'];
		$state['updated_at']          = $this->now();
		$state['previous_version']    = $current['version'];
		$state['previous_items']      = $current['items'];
		$state['previous_expires_at'] = $current['expires_at'];
		$state['previous_updated_at'] = $current['updated_at'];
		unset( $this->active_cache[ $type ] );

		$result = $this->record_result( $type, $state, true, 'rolled_back', '' );
		$this->log_event(
			'threat_feed_updated',
			sprintf(
				/* translators: 1: feed type, 2: feed version, 3: item count. */
				__( 'Threat-intel feed (%1$s) rolled back by an administrator to version %2$d (%3$d item(s) now in force).', 'ab-security-shield' ),
				$type,
				$state['version'],
				count( $state['items'] )
			)
		);
		return $result;
	}

	/**
	 * Validate one feed payload (already signature-verified).
	 * Pure: no storage, no network. One invalid entry rejects
	 * the whole payload.
	 *
	 * @param string              $type    signatures|hashes|ips.
	 * @param array<string,mixed> $payload Decoded payload object.
	 * @param int                 $now     Current timestamp.
	 * @return array{ok:bool,error:string,message:string,version:int,items:array<int,mixed>,expires_at:int}
	 */
	public static function parse_payload( $type, array $payload, $now ) {
		$fail = static function ( $error, $message ) {
			return array(
				'ok'         => false,
				'error'      => $error,
				'message'    => $message,
				'version'    => 0,
				'items'      => array(),
				'expires_at' => 0,
			);
		};
		if ( ! isset( self::FEEDS[ $type ], $payload['version'] )
			|| ! is_int( $payload['version'] )
			|| $payload['version'] < 1
			|| $payload['version'] > 1000000000 ) {
			return $fail( 'invalid_schema', __( 'The feed payload failed schema validation (version). Previous data remains in force.', 'ab-security-shield' ) );
		}

		$key   = 'signatures' === $type ? 'signatures' : ( 'hashes' === $type ? 'hashes' : 'cidrs' );
		$raw   = isset( $payload[ $key ] ) ? $payload[ $key ] : null;
		$items = self::validate_items( $type, $raw );
		if ( null === $items ) {
			return $fail( 'invalid_schema', __( 'The feed payload failed validation (items missing, over the cap, or an entry is invalid). The whole feed was rejected; previous data remains in force.', 'ab-security-shield' ) );
		}

		$expires_at = 0;
		if ( 'ips' === $type && isset( $payload['expires_at'] ) ) {
			if ( ! is_int( $payload['expires_at'] )
				|| $payload['expires_at'] <= (int) $now
				|| $payload['expires_at'] > (int) $now + self::MAX_IP_EXPIRY_SECONDS ) {
				return $fail( 'invalid_schema', __( 'The IP feed expiry must be a future Unix timestamp at most 90 days out. The whole feed was rejected; previous data remains in force.', 'ab-security-shield' ) );
			}
			$expires_at = $payload['expires_at'];
		}

		return array(
			'ok'         => true,
			'error'      => '',
			'message'    => '',
			'version'    => $payload['version'],
			'items'      => $items,
			'expires_at' => $expires_at,
		);
	}

	/**
	 * Validate feed items strictly; null when anything is wrong
	 * (whole-feed rejection), otherwise the cleaned list.
	 *
	 * @param string $type signatures|hashes|ips.
	 * @param mixed  $raw  Raw items from the payload.
	 * @return array<int,mixed>|null
	 */
	public static function validate_items( $type, $raw ) {
		if ( ! isset( self::FEEDS[ $type ] ) || ! is_array( $raw )
			|| count( $raw ) > self::FEEDS[ $type ]['max_items'] ) {
			return null;
		}
		$items = array();
		$seen  = array();
		foreach ( $raw as $entry ) {
			if ( 'signatures' === $type ) {
				if ( ! is_array( $entry )
					|| ! isset( $entry['id'], $entry['pattern'], $entry['severity'] )
					|| ! is_string( $entry['id'] )
					|| 1 !== preg_match( '/^[a-z0-9][a-z0-9_-]{0,63}$/', $entry['id'] )
					|| isset( $seen[ $entry['id'] ] )
					|| ! in_array( $entry['severity'], array( 'critical', 'high', 'medium' ), true )
					|| ( isset( $entry['label'] ) && ! is_string( $entry['label'] ) )
					|| true !== Waf::validate_custom_rule(
						array(
							'pattern' => isset( $entry['pattern'] ) ? $entry['pattern'] : '',
							'action'  => 'monitor',
						)
					) ) {
					return null;
				}
				$seen[ $entry['id'] ] = true;
				$label                = isset( $entry['label'] ) ? substr( sanitize_text_field( $entry['label'] ), 0, 80 ) : '';
				$items[]              = array(
					'id'       => $entry['id'],
					'pattern'  => trim( (string) $entry['pattern'] ),
					'severity' => $entry['severity'],
					'label'    => '' !== $label ? $label : 'feed signature ' . $entry['id'],
				);
			} elseif ( 'hashes' === $type ) {
				$hash  = is_string( $entry ) ? $entry : ( is_array( $entry ) && isset( $entry['sha256'] ) && is_string( $entry['sha256'] ) ? $entry['sha256'] : '' );
				$hash  = strtolower( trim( $hash ) );
				$label = is_array( $entry ) && isset( $entry['label'] ) && is_string( $entry['label'] )
					? substr( sanitize_text_field( $entry['label'] ), 0, 80 ) : '';
				if ( 1 !== preg_match( '/^[a-f0-9]{64}$/', $hash ) ) {
					return null;
				}
				if ( isset( $seen[ $hash ] ) ) {
					continue;
				}
				$seen[ $hash ] = true;
				$items[]       = array(
					'sha256' => $hash,
					'label'  => $label,
				);
			} else {
				if ( ! is_string( $entry ) || ! self::is_safe_ip_rule( trim( $entry ) ) ) {
					return null;
				}
				$cidr = trim( $entry );
				if ( isset( $seen[ $cidr ] ) ) {
					continue;
				}
				$seen[ $cidr ] = true;
				$items[]       = $cidr;
			}
		}
		return $items;
	}

	/**
	 * Whether an IP/CIDR feed entry is safe to apply: valid,
	 * public base, and not overly broad (IPv4 /8 or narrower,
	 * IPv6 /16 or narrower).
	 *
	 * @param string $rule IP address or CIDR range.
	 * @return bool
	 */
	public static function is_safe_ip_rule( $rule ) {
		$parts = explode( '/', (string) $rule, 2 );
		$base  = trim( $parts[0] );
		$is_v6 = false !== filter_var( $base, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 );
		$is_v4 = false !== filter_var( $base, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 );
		if ( ! $is_v4 && ! $is_v6 ) {
			return false;
		}
		if ( ! WafRuleFeed::is_public_ip( $base ) ) {
			return false;
		}
		// Documentation/benchmarking/CGNAT ranges pass PHP's
		// reserved-range filter but are never real attackers.
		foreach ( array( '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '198.18.0.0/15', '100.64.0.0/10', '2001:db8::/32' ) as $non_public ) {
			if ( IpBlocking::ip_matches_rule( $base, $non_public ) ) {
				return false;
			}
		}
		if ( isset( $parts[1] ) ) {
			if ( ! ctype_digit( trim( $parts[1] ) ) ) {
				return false;
			}
			$prefix = (int) $parts[1];
			if ( $is_v4 && ( $prefix < 8 || $prefix > 32 ) ) {
				return false;
			}
			if ( $is_v6 && ( $prefix < 16 || $prefix > 128 ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * The exact privacy-report payload for a scan state. Counts
	 * only: no site identity, paths, hashes or addresses.
	 *
	 * @param array<string,mixed> $state Malware scan state.
	 * @return array<string,mixed>
	 */
	public function report_payload( array $state ) {
		$counts = isset( $state['counts'] ) && is_array( $state['counts'] ) ? $state['counts'] : array();
		$pick   = static function ( $key ) use ( $counts ) {
			return isset( $counts[ $key ] ) ? max( 0, (int) $counts[ $key ] ) : 0;
		};
		return array(
			'schema'          => 1,
			'sent_at'         => $this->now(),
			'counts'          => array(
				'critical'            => $pick( 'critical' ),
				'high'                => $pick( 'high' ),
				'medium'              => $pick( 'medium' ),
				'checksum_modified'   => $pick( 'checksum_modified' ),
				'checksum_missing'    => $pick( 'checksum_missing' ),
				'checksum_unexpected' => $pick( 'checksum_unexpected' ),
				'unverifiable'        => $pick( 'unverifiable' ),
				'uploads_php'         => $pick( 'uploads_php' ),
				'known_bad_hash'      => $pick( 'known_bad_hash' ),
				'unknown_php'         => $pick( 'unknown_php' ),
				'cron_suspicious'     => $pick( 'cron_suspicious' ),
				'db_findings'         => $pick( 'db_findings' ),
				'allowlisted'         => $pick( 'allowlisted' ),
			),
			'checked_files'   => isset( $state['checked_files'] ) ? max( 0, (int) $state['checked_files'] ) : 0,
			'db_rows_scanned' => $pick( 'db_rows_scanned' ),
		);
	}

	/**
	 * Send the anonymised counts report to the admin endpoint.
	 * No-op (no request) unless reporting is enabled and fully
	 * configured. Never throws.
	 *
	 * @param array<string,mixed> $state Malware scan state.
	 * @return array{ok:bool,status:string,error:string}
	 */
	public function send_report( array $state ) {
		if ( ! $this->report_configured() ) {
			return array(
				'ok'     => false,
				'status' => 'not_configured',
				'error'  => __( 'Privacy reporting is not enabled or is missing its URL/secret. No request was made.', 'ab-security-shield' ),
			);
		}
		$url    = (string) Settings::get( 'threat_report_url', '' );
		$secret = (string) Settings::get( 'threat_report_secret', '' );

		$url_error = ( new WafRuleFeed( $this->clock, $this->resolver ) )->validate_url( $url );
		if ( null !== $url_error ) {
			return $this->record_report_result( false, $url_error, __( 'The report endpoint URL was refused by SSRF validation (HTTPS public host required). No request was made.', 'ab-security-shield' ) );
		}
		if ( ! function_exists( 'wp_remote_post' ) ) {
			return $this->record_report_result( false, 'fetch_failed', __( 'The report could not be sent.', 'ab-security-shield' ) );
		}

		$body      = WafRuleFeed::canonical_json( $this->report_payload( $state ) );
		$signature = hash_hmac( 'sha256', $body, $secret );
		try {
			$response = wp_remote_post(
				$url,
				array(
					'timeout'             => self::FETCH_TIMEOUT,
					'redirection'         => 0,
					'sslverify'           => true,
					'reject_unsafe_urls'  => true,
					'limit_response_size' => 65536,
					'headers'             => array(
						'Content-Type'     => 'application/json',
						'X-ABSS-Signature' => $signature,
					),
					'body'                => $body,
				)
			);
		} catch ( Throwable $e ) {
			$response = null;
		}
		if ( null === $response || is_wp_error( $response )
			|| (int) wp_remote_retrieve_response_code( $response ) < 200
			|| (int) wp_remote_retrieve_response_code( $response ) >= 300 ) {
			return $this->record_report_result( false, 'send_failed', __( 'The anonymised report could not be delivered (redirects are not followed). Nothing else was sent.', 'ab-security-shield' ) );
		}
		return $this->record_report_result( true, 'sent', '' );
	}

	/**
	 * Privacy-report last-send state for display.
	 *
	 * @return array{last_sent:int,last_status:string,last_error:string}
	 */
	public function report_state() {
		$stored = get_option( self::REPORT_STATE_OPTION, array() );
		$stored = is_array( $stored ) ? $stored : array();
		return array(
			'last_sent'   => isset( $stored['last_sent'] ) ? (int) $stored['last_sent'] : 0,
			'last_status' => isset( $stored['last_status'] ) && is_string( $stored['last_status'] ) ? substr( $stored['last_status'], 0, 40 ) : '',
			'last_error'  => isset( $stored['last_error'] ) && is_string( $stored['last_error'] ) ? substr( $stored['last_error'], 0, 200 ) : '',
		);
	}

	/**
	 * Keep daily feed crons in sync with settings.
	 *
	 * @return void
	 */
	public function sync_cron_schedules() {
		if ( ! function_exists( 'wp_next_scheduled' ) ) {
			return;
		}
		foreach ( self::FEEDS as $type => $feed ) {
			$wanted = (bool) Settings::get( $feed['prefix'] . '_cron_enabled', false ) && $this->is_configured( $type );
			if ( $wanted ) {
				if ( ! wp_next_scheduled( $feed['cron'] ) ) {
					wp_schedule_event( $this->now() + DAY_IN_SECONDS, 'daily', $feed['cron'] );
				}
			} elseif ( wp_next_scheduled( $feed['cron'] ) ) {
				wp_clear_scheduled_hook( $feed['cron'] );
			}
		}
	}

	/**
	 * Fetch a signed envelope and verify its HMAC, reusing the
	 * WAF rule feed's SSRF validation and canonical JSON.
	 *
	 * @param string $url       Feed URL.
	 * @param string $secret    HMAC secret.
	 * @param int    $max_bytes Response size cap.
	 * @return array{ok:bool,error:string,message:string,payload:array<string,mixed>}
	 */
	private function fetch_signed_payload( $url, $secret, $max_bytes ) {
		$fail = static function ( $error, $message ) {
			return array(
				'ok'      => false,
				'error'   => $error,
				'message' => $message,
				'payload' => array(),
			);
		};

		$url_error = ( new WafRuleFeed( $this->clock, $this->resolver ) )->validate_url( $url );
		if ( null !== $url_error ) {
			return $fail( $url_error, __( 'The feed URL was refused by SSRF validation (HTTPS public host required). No request was made.', 'ab-security-shield' ) );
		}

		$response = wp_remote_get(
			$url,
			array(
				'timeout'             => self::FETCH_TIMEOUT,
				'redirection'         => 0,
				'sslverify'           => true,
				'reject_unsafe_urls'  => true,
				'limit_response_size' => (int) $max_bytes + 1,
				'headers'             => array( 'Accept' => 'application/json' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			return $fail( 'fetch_failed', __( 'The feed could not be fetched. Previous data remains in force.', 'ab-security-shield' ) );
		}
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return $fail( 'http_error', __( 'The feed did not return HTTP 200 (redirects are not followed). Previous data remains in force.', 'ab-security-shield' ) );
		}
		$body = wp_remote_retrieve_body( $response );
		$body = is_string( $body ) ? $body : '';
		if ( '' === trim( $body ) || strlen( $body ) > (int) $max_bytes ) {
			return $fail( 'invalid_body', __( 'The feed response was empty or too large. Previous data remains in force.', 'ab-security-shield' ) );
		}

		$decoded = json_decode( $body, true, 16 );
		if ( ! is_array( $decoded )
			|| ! isset( $decoded['payload'], $decoded['signature'] )
			|| ! is_array( $decoded['payload'] )
			|| ! is_string( $decoded['signature'] ) ) {
			return $fail( 'invalid_schema', __( 'The feed document is not in the expected signed format. Previous data remains in force.', 'ab-security-shield' ) );
		}
		$expected = hash_hmac( 'sha256', WafRuleFeed::canonical_json( $decoded['payload'] ), (string) $secret );
		if ( ! hash_equals( $expected, strtolower( trim( $decoded['signature'] ) ) ) ) {
			return $fail( 'signature_failed', __( 'The feed signature did not verify, so nothing was applied. Check the shared secret matches the feed operator.', 'ab-security-shield' ) );
		}

		return array(
			'ok'      => true,
			'error'   => '',
			'message' => '',
			'payload' => $decoded['payload'],
		);
	}

	/**
	 * Persist feed state + last-result fields and build the
	 * return value. Failures are logged except the inert
	 * not-configured case.
	 *
	 * @param string              $type    Feed type.
	 * @param array<string,mixed> $state   State to store.
	 * @param bool                $ok      Whether it succeeded.
	 * @param string              $status  Machine status code.
	 * @param string              $message Human error message.
	 * @return array{ok:bool,status:string,error:string,version:int,item_count:int}
	 */
	private function record_result( $type, array $state, $ok, $status, $message ) {
		$state['last_check']  = $this->now();
		$state['last_status'] = $status;
		$state['last_error']  = $ok ? '' : substr( (string) $message, 0, 200 );
		update_option( self::FEEDS[ $type ]['option'], $state, false );
		if ( ! $ok && 'not_configured' !== $status ) {
			$this->log_event(
				'threat_feed_failed',
				sprintf(
					/* translators: 1: feed type, 2: machine status code. */
					__( 'Signed threat-intel feed (%1$s) update failed (%2$s). Previous data remains in force.', 'ab-security-shield' ),
					$type,
					$status
				)
			);
		}
		return array(
			'ok'         => (bool) $ok,
			'status'     => $status,
			'error'      => $ok ? '' : (string) $message,
			'version'    => (int) $state['version'],
			'item_count' => count( $state['items'] ),
		);
	}

	/**
	 * Persist privacy-report result and build the return value.
	 *
	 * @param bool   $ok      Whether it succeeded.
	 * @param string $status  Machine status code.
	 * @param string $message Human error message.
	 * @return array{ok:bool,status:string,error:string}
	 */
	private function record_report_result( $ok, $status, $message ) {
		update_option(
			self::REPORT_STATE_OPTION,
			array(
				'last_sent'   => $ok ? $this->now() : $this->report_state()['last_sent'],
				'last_status' => $status,
				'last_error'  => $ok ? '' : substr( (string) $message, 0, 200 ),
			),
			false
		);
		$this->log_event(
			$ok ? 'threat_report_sent' : 'threat_report_failed',
			$ok
				? __( 'Anonymised counts-only threat report sent to the administrator-configured endpoint (opt-in privacy reporting).', 'ab-security-shield' )
				: sprintf(
					/* translators: %s: machine status code. */
					__( 'Anonymised threat report failed (%s).', 'ab-security-shield' ),
					$status
				)
		);
		return array(
			'ok'     => (bool) $ok,
			'status' => $status,
			'error'  => $ok ? '' : (string) $message,
		);
	}

	/**
	 * Re-validate stored items on read, dropping invalid ones.
	 *
	 * @param string $type  Feed type.
	 * @param mixed  $items Stored items.
	 * @return array<int,mixed>
	 */
	private static function sanitize_items( $type, $items ) {
		if ( ! is_array( $items ) ) {
			return array();
		}
		$valid = self::validate_items( $type, array_slice( array_values( $items ), 0, self::FEEDS[ $type ]['max_items'] ) );
		if ( null !== $valid ) {
			return $valid;
		}
		// Stored data with one bad entry: keep the valid subset
		// rather than trusting or discarding everything.
		$clean = array();
		foreach ( $items as $entry ) {
			$one = self::validate_items( $type, array( $entry ) );
			if ( null !== $one && ! empty( $one ) ) {
				$clean[] = $one[0];
			}
			if ( count( $clean ) >= self::FEEDS[ $type ]['max_items'] ) {
				break;
			}
		}
		return $clean;
	}

	/**
	 * Record an activity-log event when available.
	 *
	 * @param string $event_type  Event type key.
	 * @param string $description Event description.
	 * @return void
	 */
	private function log_event( $event_type, $description ) {
		try {
			( new ActivityLog( $this->clock ) )->log( $event_type, $description );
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
