<?php
/**
 * Signed WAF rule-update feed client.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
Signed WAF rule-update feed client.

Off by default, and there is deliberately NO built-in
feed URL: the site owner supplies an HTTPS feed URL and
the HMAC secret shared with that feed's operator. Until
both are configured (and the feature switched on), this
class makes no network request at all.

Feed format (JSON):

	{
	"payload": {
		"version": 7,
		"rules": [
		{"id": "feed-rule-1", "pattern": "evilbot",
		"action": "block", "label": "Known bad bot"}
		]
	},
	"signature": "<hex HMAC-SHA256>"
	}

The signature is HMAC-SHA256, keyed with the configured
secret, over the canonical JSON of the payload object:
object keys sorted recursively, list order preserved,
encoded with JSON_UNESCAPED_SLASHES |
JSON_UNESCAPED_UNICODE and no whitespace. Verification
is constant-time (hash_equals) and happens before any
rule is applied. Rules then pass the same strict
validation as administrator custom rules
(Waf::validate_custom_rule(): length cap, must compile,
no backreferences, no nested quantifiers), plus a feed
rule-ID format check and duplicate-ID rejection. One
bad rule rejects the whole feed — the previously stored
rules stay in force (fail closed, never partial).

Versions must increase: an equal version is a no-op, a
lower version is rejected as a downgrade. The previous
rule set is kept, and an administrator can roll back to
it (rollback swaps current/previous, so it can be
undone). Applied feed rules behave exactly like custom
rules: a block-action feed rule blocks only when the
WAF itself is in block mode, and exclusions can target
them by their feed_<id> rule ID.

SSRF protections on fetch: HTTPS only, no URL
credentials, port 443 only, no single-label/local/
internal hostnames, IP literals must be public, DNS
resolution (A + AAAA) must yield only public addresses
or the fetch is refused, redirects are not followed at
all (a redirect could bounce to a private address; the
feed must serve the document directly), WordPress's
reject_unsafe_urls is enabled, TLS verification is on,
timeout 10s, response size capped. Residual risk,
stated plainly: DNS is resolved once for validation and
again by the HTTP transport, so a hostile authoritative
server could in theory rebind between the two lookups
(TOCTOU); reject_unsafe_urls narrows but does not
eliminate that window, and pinning an IP would break
TLS SNI/certificate validation. The HMAC signature is
the control that makes a rebound response harmless:
without the secret, no rules can be applied.
*/

/**
 * Signed rule-feed fetching, validation and storage.
 */
class WafRuleFeed {

	/**
	 * Option storing feed state (current + previous rules).
	 */
	const STATE_OPTION = 'abss_waf_rule_feed_state';

	/**
	 * Optional daily update cron hook.
	 */
	const CRON_HOOK = 'abss_waf_rule_feed_update';

	/**
	 * Maximum feed response size in bytes.
	 */
	const MAX_FEED_BYTES = 262144;

	/**
	 * Maximum rules accepted from one feed document.
	 */
	const MAX_FEED_RULES = 50;

	/**
	 * Fetch timeout in seconds.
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
	 * Register the optional cron and keep its schedule in
	 * sync with settings (including settings saves).
	 *
	 * @return void
	 */
	public function register() {
		add_action( self::CRON_HOOK, array( $this, 'cron_update' ) );
		add_action( 'update_option_' . Settings::OPTION_NAME, array( $this, 'sync_cron_schedule' ) );
		$this->sync_cron_schedule();
	}

	/**
	 * Whether the feed is switched on and fully configured.
	 *
	 * @return bool
	 */
	public function is_configured() {
		return (bool) Settings::get( 'waf_rule_feed_enabled', false )
			&& '' !== (string) Settings::get( 'waf_rule_feed_url', '' )
			&& '' !== (string) Settings::get( 'waf_rule_feed_secret', '' );
	}

	/**
	 * Current feed state for display and rule application.
	 *
	 * @return array{version:int,rules:array<int,array{id:string,pattern:string,action:string,label:string}>,updated_at:int,previous_version:int,previous_rules:array<int,array{id:string,pattern:string,action:string,label:string}>,previous_updated_at:int,last_check:int,last_status:string,last_error:string}
	 */
	public function state() {
		$stored = get_option( self::STATE_OPTION, array() );
		$stored = is_array( $stored ) ? $stored : array();

		return array(
			'version'             => isset( $stored['version'] ) ? max( 0, (int) $stored['version'] ) : 0,
			'rules'               => self::sanitize_stored_rules( isset( $stored['rules'] ) ? $stored['rules'] : array() ),
			'updated_at'          => isset( $stored['updated_at'] ) ? (int) $stored['updated_at'] : 0,
			'previous_version'    => isset( $stored['previous_version'] ) ? max( 0, (int) $stored['previous_version'] ) : 0,
			'previous_rules'      => self::sanitize_stored_rules( isset( $stored['previous_rules'] ) ? $stored['previous_rules'] : array() ),
			'previous_updated_at' => isset( $stored['previous_updated_at'] ) ? (int) $stored['previous_updated_at'] : 0,
			'last_check'          => isset( $stored['last_check'] ) ? (int) $stored['last_check'] : 0,
			'last_status'         => isset( $stored['last_status'] ) && is_string( $stored['last_status'] ) ? substr( $stored['last_status'], 0, 40 ) : '',
			'last_error'          => isset( $stored['last_error'] ) && is_string( $stored['last_error'] ) ? substr( $stored['last_error'], 0, 200 ) : '',
		);
	}

	/**
	 * Rules currently in force from the feed, in the shape
	 * Waf::match_custom_rules() consumes (rule_id feed_<id>).
	 * Empty unless the feed is enabled and configured, so
	 * switching the feature off stops feed rules at once
	 * without deleting the stored state.
	 *
	 * @return array<int,array{pattern:string,action:string,label:string,rule_id:string}>
	 */
	public function active_rules() {
		if ( ! $this->is_configured() ) {
			return array();
		}

		$rules = array();
		foreach ( $this->state()['rules'] as $rule ) {
			$rules[] = array(
				'pattern' => $rule['pattern'],
				'action'  => $rule['action'],
				'label'   => $rule['label'],
				'rule_id' => 'feed_' . $rule['id'],
			);
		}

		return $rules;
	}

	/**
	 * Validate a feed URL's syntax (no DNS, no network):
	 * HTTPS, public host shape, no credentials, port 443
	 * only, IP literals must be public.
	 *
	 * @param string $url Candidate URL.
	 * @return string|null Error code, or null when valid.
	 */
	public static function validate_url_syntax( $url ) {
		$url = is_string( $url ) ? trim( $url ) : '';

		if ( '' === $url || strlen( $url ) > 2048
			|| 1 === preg_match( '/[\x00-\x20\x7F]/', $url ) ) {
			return 'invalid_url';
		}

		$parts = wp_parse_url( $url );

		if ( ! is_array( $parts ) || ! isset( $parts['scheme'], $parts['host'] )
			|| 'https' !== strtolower( (string) $parts['scheme'] ) ) {
			return 'https_required';
		}

		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return 'credentials_not_allowed';
		}

		if ( isset( $parts['port'] ) && 443 !== (int) $parts['port'] ) {
			return 'port_not_allowed';
		}

		$host = strtolower( trim( (string) $parts['host'], '[]' ) );

		if ( '' === $host ) {
			return 'invalid_host';
		}

		// IP literal: must be a public address.
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return self::is_public_ip( $host ) ? null : 'private_host';
		}

		// Cloud metadata names and non-canonical numeric IP
		// forms (2852039166, 0xa9fea9fe, 0251.0376.0251.0376)
		// that some HTTP transports still parse as addresses.
		if ( self::is_always_blocked_host( $host ) ) {
			return 'private_host';
		}

		// Hostname: dotted, ASCII labels only (punycode for
		// IDN), never localhost / local / internal names.
		if ( false === strpos( $host, '.' )
			|| 1 !== preg_match( '/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/', $host )
			|| 'localhost' === $host
			|| 1 === preg_match( '/\.(?:local|internal|lan|home|corp|intranet|localhost)$/', $host ) ) {
			return 'invalid_host';
		}

		return null;
	}

	/**
	 * Whether an IP address is a legitimate public
	 * (globally routable unicast) address.
	 *
	 * PHP's FILTER_FLAG_NO_PRIV_RANGE / NO_RES_RANGE alone
	 * pass several special ranges (CGNAT, documentation,
	 * benchmarking, multicast, NAT64-embedded metadata),
	 * so an explicit deny list is applied on top, and
	 * translation forms are judged by the IPv4 address
	 * they embed. IPv4-mapped / IPv4-compatible IPv6 forms
	 * are refused outright: no legitimate feed or client
	 * site is reached that way, and transports differ in
	 * how they treat them.
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public static function is_public_ip( $ip ) {
		$packed = is_string( $ip ) ? inet_pton( $ip ) : false;
		if ( false === $packed ) {
			return false;
		}

		if ( 4 === strlen( $packed ) ) {
			return self::is_public_ipv4( $packed );
		}

		// IPv4-compatible (::a.b.c.d, incl. :: and ::1) and
		// IPv4-mapped (::ffff:a.b.c.d) forms.
		if ( "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" === substr( $packed, 0, 12 )
			|| "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" === substr( $packed, 0, 12 ) ) {
			return false;
		}

		// NAT64 well-known prefix 64:ff9b::/96 embeds the
		// IPv4 destination in the last 32 bits: judge that
		// address (64:ff9b::a9fe:a9fe is the cloud metadata
		// address 169.254.169.254 through a translator).
		if ( "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00" === substr( $packed, 0, 12 ) ) {
			return self::is_public_ipv4( substr( $packed, 12 ) );
		}

		// Local-use NAT64 64:ff9b:1::/48 embeds the IPv4
		// address at a prefix-dependent offset; never a
		// public destination.
		if ( "\x00\x64\xff\x9b\x00\x01" === substr( $packed, 0, 6 ) ) {
			return false;
		}

		// Only global unicast 2000::/3 is public. This
		// excludes unique-local, link-local, site-local,
		// multicast, discard-only and unallocated space.
		if ( 0x20 !== ( ord( $packed[0] ) & 0xe0 ) ) {
			return false;
		}

		// 6to4 2002::/16 embeds the IPv4 relay/destination
		// in bits 16-48: judge the embedded address.
		if ( "\x20\x02" === substr( $packed, 0, 2 ) ) {
			return self::is_public_ipv4( substr( $packed, 2, 4 ) );
		}

		// Special ranges inside 2000::/3: Teredo,
		// benchmarking, documentation (2001:db8::/32 and
		// 3fff::/20) and ORCHID / ORCHIDv2.
		$denied = array(
			array( '2001::', 32 ),
			array( '2001:2::', 48 ),
			array( '2001:db8::', 32 ),
			array( '2001:10::', 28 ),
			array( '2001:20::', 28 ),
			array( '3fff::', 20 ),
		);
		foreach ( $denied as $range ) {
			if ( self::packed_in_prefix( $packed, (string) inet_pton( $range[0] ), $range[1] ) ) {
				return false;
			}
		}

		return false !== filter_var(
			$ip,
			FILTER_VALIDATE_IP,
			FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
		);
	}

	/**
	 * Whether a packed IPv4 address is public: explicit
	 * special-range deny list plus PHP's private/reserved
	 * filter as a backstop.
	 *
	 * @param string $packed Packed 4-byte address.
	 * @return bool
	 */
	private static function is_public_ipv4( $packed ) {
		$denied = array(
			array( '0.0.0.0', 8 ),        // "This" network / unspecified.
			array( '10.0.0.0', 8 ),       // Private.
			array( '100.64.0.0', 10 ),    // CGNAT shared address space.
			array( '127.0.0.0', 8 ),      // Loopback.
			array( '169.254.0.0', 16 ),   // Link-local (incl. metadata).
			array( '172.16.0.0', 12 ),    // Private.
			array( '192.0.0.0', 24 ),     // IETF protocol assignments.
			array( '192.0.2.0', 24 ),     // Documentation TEST-NET-1.
			array( '192.88.99.0', 24 ),   // Deprecated 6to4 relay anycast.
			array( '192.168.0.0', 16 ),   // Private.
			array( '198.18.0.0', 15 ),    // Benchmarking.
			array( '198.51.100.0', 24 ),  // Documentation TEST-NET-2.
			array( '203.0.113.0', 24 ),   // Documentation TEST-NET-3.
			array( '224.0.0.0', 4 ),      // Multicast.
			array( '240.0.0.0', 4 ),      // Reserved (incl. broadcast).
		);
		foreach ( $denied as $range ) {
			if ( self::packed_in_prefix( $packed, (string) inet_pton( $range[0] ), $range[1] ) ) {
				return false;
			}
		}

		$dotted = inet_ntop( $packed );
		return false !== $dotted && false !== filter_var(
			$dotted,
			FILTER_VALIDATE_IP,
			FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
		);
	}

	/**
	 * Whether an address must be refused even when the
	 * central hub's private-sites (staging) toggle is on.
	 * Genuinely private / loopback / link-local / unique-
	 * local staging addresses are not always-blocked, but
	 * cloud metadata, CGNAT, documentation, benchmarking,
	 * multicast, reserved and translation-embedded forms
	 * of those are: there is no staging reason to pair
	 * with them. Invalid input fails closed.
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public static function is_always_blocked_ip( $ip ) {
		$packed = is_string( $ip ) ? inet_pton( $ip ) : false;
		if ( false === $packed ) {
			return true;
		}

		if ( 4 === strlen( $packed ) ) {
			// Cloud metadata (AWS/Azure/GCP/Oracle and
			// friends) inside link-local space; other
			// link-local staging hosts stay allowed.
			if ( "\xa9\xfe\xa9\xfe" === $packed ) {
				return true;
			}
			$denied = array(
				array( '0.0.0.0', 8 ),
				array( '100.64.0.0', 10 ), // CGNAT (incl. some metadata).
				array( '192.0.0.0', 24 ),
				array( '192.0.2.0', 24 ),
				array( '192.88.99.0', 24 ),
				array( '198.18.0.0', 15 ),
				array( '198.51.100.0', 24 ),
				array( '203.0.113.0', 24 ),
				array( '224.0.0.0', 4 ),
				array( '240.0.0.0', 4 ),
			);
			foreach ( $denied as $range ) {
				if ( self::packed_in_prefix( $packed, (string) inet_pton( $range[0] ), $range[1] ) ) {
					return true;
				}
			}
			return false;
		}

		// Loopback staging stays allowed; the compatible
		// check below would otherwise catch ::1.
		if ( inet_pton( '::1' ) === $packed ) {
			return false;
		}

		// Mapped/compatible forms, local-use NAT64 and the
		// AWS IPv6 metadata address are always refused.
		if ( "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" === substr( $packed, 0, 12 )
			|| "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" === substr( $packed, 0, 12 )
			|| "\x00\x64\xff\x9b\x00\x01" === substr( $packed, 0, 6 )
			|| inet_pton( 'fd00:ec2::254' ) === $packed ) {
			return true;
		}

		// NAT64 / 6to4: the embedded IPv4 destination
		// decides, so embedded metadata/CGNAT stay blocked
		// while embedded private staging remains possible.
		if ( "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00" === substr( $packed, 0, 12 ) ) {
			return self::is_always_blocked_ip( (string) inet_ntop( substr( $packed, 12 ) ) );
		}
		if ( "\x20\x02" === substr( $packed, 0, 2 ) ) {
			return self::is_always_blocked_ip( (string) inet_ntop( substr( $packed, 2, 4 ) ) );
		}

		// Staging-allowed IPv6: unique-local and link-local
		// (loopback was handled above).
		if ( self::packed_in_prefix( $packed, (string) inet_pton( 'fc00::' ), 7 )
			|| self::packed_in_prefix( $packed, (string) inet_pton( 'fe80::' ), 10 ) ) {
			return false;
		}

		// Anything outside global unicast that is not a
		// staging range above (multicast, site-local,
		// discard-only, SRv6 SIDs, unallocated) is refused.
		if ( 0x20 !== ( ord( $packed[0] ) & 0xe0 ) ) {
			return true;
		}

		$denied = array(
			array( '2001::', 32 ),
			array( '2001:2::', 48 ),
			array( '2001:db8::', 32 ),
			array( '2001:10::', 28 ),
			array( '2001:20::', 28 ),
			array( '3fff::', 20 ),
		);
		foreach ( $denied as $range ) {
			if ( self::packed_in_prefix( $packed, (string) inet_pton( $range[0] ), $range[1] ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether a URL host must be refused even with the
	 * private-sites toggle on: cloud metadata names,
	 * always-blocked IP literals (trailing dot included)
	 * and non-canonical numeric IP forms some transports
	 * parse as addresses (single integer, hex, octal or
	 * short dotted forms). Ordinary hostnames and private
	 * staging addresses return false.
	 *
	 * @param string $host URL host, brackets optional.
	 * @return bool
	 */
	public static function is_always_blocked_host( $host ) {
		$host = rtrim( strtolower( trim( (string) $host, '[]' ) ), '.' );

		if ( in_array( $host, array( 'metadata.google.internal', 'metadata.google', 'metadata', 'instance-data' ), true ) ) {
			return true;
		}

		if ( false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return self::is_always_blocked_ip( $host );
		}

		// Every label numeric/hex means this is an address
		// in a non-canonical encoding, not a hostname (a
		// real TLD is never all-numeric).
		foreach ( explode( '.', $host ) as $label ) {
			if ( 1 !== preg_match( '/^(?:0x[0-9a-f]+|[0-9]+)$/', $label ) ) {
				return false;
			}
		}
		return '' !== $host;
	}

	/**
	 * Whether a packed address lies inside a prefix.
	 *
	 * @param string $packed Packed address.
	 * @param string $prefix Packed prefix address.
	 * @param int    $bits   Prefix length in bits.
	 * @return bool
	 */
	private static function packed_in_prefix( $packed, $prefix, $bits ) {
		$whole = intdiv( $bits, 8 );
		if ( $whole > 0 && substr( $packed, 0, $whole ) !== substr( $prefix, 0, $whole ) ) {
			return false;
		}
		$rest = $bits % 8;
		if ( 0 === $rest ) {
			return true;
		}
		$mask = ( 0xff << ( 8 - $rest ) ) & 0xff;
		return ( ord( $packed[ $whole ] ) & $mask ) === ( ord( $prefix[ $whole ] ) & $mask );
	}

	/**
	 * Full URL validation including DNS: every resolved
	 * address must be public, and an unresolvable host is
	 * refused (fail closed).
	 *
	 * @param string $url Feed URL.
	 * @return string|null Error code, or null when valid.
	 */
	public function validate_url( $url ) {
		$syntax_error = self::validate_url_syntax( $url );
		if ( null !== $syntax_error ) {
			return $syntax_error;
		}

		$host = strtolower( trim( (string) wp_parse_url( $url, PHP_URL_HOST ), '[]' ) );

		if ( false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return null; // Already checked public above.
		}

		$addresses = $this->resolve_host( $host );

		if ( empty( $addresses ) ) {
			return 'dns_failed';
		}

		foreach ( $addresses as $address ) {
			if ( ! self::is_public_ip( (string) $address ) ) {
				return 'private_host';
			}
		}

		return null;
	}

	/**
	 * Fetch, verify and apply the feed now.
	 *
	 * Manual (administrator) and cron entry point; callers
	 * from the web must check capability + nonce first.
	 * On any failure the stored rules are untouched.
	 *
	 * @return array{ok:bool,status:string,error:string,version:int,rule_count:int}
	 */
	public function update_now() {
		$state = $this->state();

		if ( ! $this->is_configured() ) {
			return $this->record_result( $state, false, 'not_configured', __( 'The rule feed is not enabled or is missing its URL/secret. No request was made.', 'ab-security-shield' ) );
		}

		$url    = (string) Settings::get( 'waf_rule_feed_url', '' );
		$secret = (string) Settings::get( 'waf_rule_feed_secret', '' );

		$url_error = $this->validate_url( $url );
		if ( null !== $url_error ) {
			return $this->record_result( $state, false, $url_error, __( 'The feed URL was refused by SSRF validation (HTTPS public host required). No request was made.', 'ab-security-shield' ) );
		}

		$response = wp_remote_get(
			$url,
			array(
				'timeout'             => self::FETCH_TIMEOUT,
				// No redirects at all: a redirect could
				// bounce the fetch to a private address
				// after validation. The feed must serve
				// the document directly over HTTPS.
				'redirection'         => 0,
				'sslverify'           => true,
				'reject_unsafe_urls'  => true,
				'limit_response_size' => self::MAX_FEED_BYTES + 1,
				'headers'             => array( 'Accept' => 'application/json' ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return $this->record_result( $state, false, 'fetch_failed', __( 'The feed could not be fetched. Previous rules remain in force.', 'ab-security-shield' ) );
		}

		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return $this->record_result( $state, false, 'http_error', __( 'The feed did not return HTTP 200 (redirects are not followed). Previous rules remain in force.', 'ab-security-shield' ) );
		}

		$body = wp_remote_retrieve_body( $response );
		$body = is_string( $body ) ? $body : '';

		if ( '' === trim( $body ) || strlen( $body ) > self::MAX_FEED_BYTES ) {
			return $this->record_result( $state, false, 'invalid_body', __( 'The feed response was empty or too large. Previous rules remain in force.', 'ab-security-shield' ) );
		}

		$parsed = self::parse_and_verify( $body, $secret );

		if ( ! $parsed['ok'] ) {
			return $this->record_result( $state, false, $parsed['error'], $parsed['message'] );
		}

		if ( $parsed['version'] < $state['version'] ) {
			return $this->record_result( $state, false, 'downgrade_rejected', __( 'The feed version is older than the stored version, so it was rejected as a downgrade. Use rollback if you really want the previous rules.', 'ab-security-shield' ) );
		}

		if ( $parsed['version'] === $state['version'] && $parsed['rules'] === $state['rules'] ) {
			return $this->record_result( $state, true, 'up_to_date', '' );
		}

		// Keep the outgoing rule set for rollback.
		$state['previous_version']    = $state['version'];
		$state['previous_rules']      = $state['rules'];
		$state['previous_updated_at'] = $state['updated_at'];
		$state['version']             = $parsed['version'];
		$state['rules']               = $parsed['rules'];
		$state['updated_at']          = $this->now();

		$result = $this->record_result( $state, true, 'updated', '' );

		( new ActivityLog( $this->clock ) )->log(
			'waf_rule_feed_updated',
			sprintf(
				/* translators: 1: feed version, 2: rule count. */
				__( 'Signed WAF rule feed updated to version %1$d (%2$d rule(s) now in force).', 'ab-security-shield' ),
				$parsed['version'],
				count( $parsed['rules'] )
			)
		);

		return $result;
	}

	/**
	 * Cron entry point: update only when the optional cron
	 * is enabled and the feed is configured.
	 *
	 * @return void
	 */
	public function cron_update() {
		if ( (bool) Settings::get( 'waf_rule_feed_cron_enabled', false ) && $this->is_configured() ) {
			$this->update_now();
		}
	}

	/**
	 * Roll back to the previous rule set (administrator
	 * action; caller checks capability + nonce). Swaps
	 * current and previous, so rolling back again undoes it.
	 *
	 * @return array{ok:bool,status:string,error:string,version:int,rule_count:int}
	 */
	public function rollback() {
		$state = $this->state();

		if ( 0 === $state['previous_version'] && empty( $state['previous_rules'] ) ) {
			return $this->record_result( $state, false, 'no_previous', __( 'There is no previous rule set to roll back to.', 'ab-security-shield' ) );
		}

		$current_version = $state['version'];
		$current_rules   = $state['rules'];
		$current_updated = $state['updated_at'];

		$state['version']             = $state['previous_version'];
		$state['rules']               = $state['previous_rules'];
		$state['updated_at']          = $this->now();
		$state['previous_version']    = $current_version;
		$state['previous_rules']      = $current_rules;
		$state['previous_updated_at'] = $current_updated;

		$result = $this->record_result( $state, true, 'rolled_back', '' );

		( new ActivityLog( $this->clock ) )->log(
			'waf_rule_feed_updated',
			sprintf(
				/* translators: 1: feed version, 2: rule count. */
				__( 'WAF rule feed rolled back by an administrator to version %1$d (%2$d rule(s) now in force).', 'ab-security-shield' ),
				$state['version'],
				count( $state['rules'] )
			)
		);

		return $result;
	}

	/**
	 * Parse a feed document, verify its HMAC signature and
	 * validate its schema and every rule. Pure: no storage.
	 *
	 * @param string $body   Raw feed JSON.
	 * @param string $secret HMAC secret.
	 * @return array{ok:bool,error:string,message:string,version:int,rules:array<int,array{id:string,pattern:string,action:string,label:string}>}
	 */
	public static function parse_and_verify( $body, $secret ) {
		$fail = static function ( $error, $message ) {
			return array(
				'ok'      => false,
				'error'   => $error,
				'message' => $message,
				'version' => 0,
				'rules'   => array(),
			);
		};

		$decoded = json_decode( (string) $body, true, 16 );

		if ( ! is_array( $decoded )
			|| ! isset( $decoded['payload'], $decoded['signature'] )
			|| ! is_array( $decoded['payload'] )
			|| ! is_string( $decoded['signature'] ) ) {
			return $fail( 'invalid_schema', __( 'The feed document is not in the expected signed format. Previous rules remain in force.', 'ab-security-shield' ) );
		}

		$expected = hash_hmac( 'sha256', self::canonical_json( $decoded['payload'] ), (string) $secret );

		if ( ! hash_equals( $expected, strtolower( trim( $decoded['signature'] ) ) ) ) {
			return $fail( 'signature_failed', __( 'The feed signature did not verify, so no rules were applied. Check the shared secret matches the feed operator.', 'ab-security-shield' ) );
		}

		$payload = $decoded['payload'];

		if ( ! isset( $payload['version'], $payload['rules'] )
			|| ! is_int( $payload['version'] )
			|| $payload['version'] < 1
			|| $payload['version'] > 1000000000
			|| ! is_array( $payload['rules'] )
			|| count( $payload['rules'] ) > self::MAX_FEED_RULES ) {
			return $fail( 'invalid_schema', __( 'The feed payload failed schema validation (version/rules). Previous rules remain in force.', 'ab-security-shield' ) );
		}

		$rules = array();
		$ids   = array();

		foreach ( $payload['rules'] as $rule ) {
			if ( ! is_array( $rule )
				|| ! isset( $rule['id'], $rule['pattern'], $rule['action'] )
				|| ! is_string( $rule['id'] )
				|| 1 !== preg_match( '/^[a-z0-9][a-z0-9_-]{0,63}$/', $rule['id'] )
				|| isset( $ids[ $rule['id'] ] )
				|| ( isset( $rule['label'] ) && ! is_string( $rule['label'] ) ) ) {
				return $fail( 'invalid_rule', __( 'A feed rule failed validation (id format or duplicate id). The whole feed was rejected; previous rules remain in force.', 'ab-security-shield' ) );
			}

			$valid = Waf::validate_custom_rule( $rule );
			if ( true !== $valid ) {
				return $fail( 'invalid_rule', __( 'A feed rule failed the custom-rule safety validation (pattern length/compile/backtracking checks). The whole feed was rejected; previous rules remain in force.', 'ab-security-shield' ) );
			}

			$ids[ $rule['id'] ] = true;
			$label              = isset( $rule['label'] ) ? substr( sanitize_text_field( $rule['label'] ), 0, 80 ) : '';
			$rules[]            = array(
				'id'      => $rule['id'],
				'pattern' => trim( $rule['pattern'] ),
				'action'  => 'block' === $rule['action'] ? 'block' : 'monitor',
				'label'   => '' !== $label ? $label : 'feed rule ' . $rule['id'],
			);
		}

		return array(
			'ok'      => true,
			'error'   => '',
			'message' => '',
			'version' => $payload['version'],
			'rules'   => $rules,
		);
	}

	/**
	 * Canonical JSON for signing: object keys sorted
	 * recursively, list order preserved, unescaped slashes
	 * and unicode, no whitespace.
	 *
	 * @param mixed $value Value to encode.
	 * @return string
	 */
	public static function canonical_json( $value ) {
		$json = wp_json_encode(
			self::canonicalise( $value ),
			JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
		);

		return is_string( $json ) ? $json : '';
	}

	/**
	 * Keep the daily cron in sync with settings.
	 *
	 * @return void
	 */
	public function sync_cron_schedule() {
		if ( ! function_exists( 'wp_next_scheduled' ) ) {
			return;
		}

		$wanted = (bool) Settings::get( 'waf_rule_feed_cron_enabled', false ) && $this->is_configured();

		if ( $wanted ) {
			if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
				wp_schedule_event( $this->now() + DAY_IN_SECONDS, 'daily', self::CRON_HOOK );
			}
		} elseif ( wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		}
	}

	/**
	 * Persist state + last-result fields and build the
	 * return value. Failures are logged (throttled by the
	 * activity log's own bounds) except the inert
	 * not-configured case.
	 *
	 * @param array<string,mixed> $state   State to store.
	 * @param bool                $ok      Whether the operation succeeded.
	 * @param string              $status  Machine status code.
	 * @param string              $message Human error message.
	 * @return array{ok:bool,status:string,error:string,version:int,rule_count:int}
	 */
	private function record_result( array $state, $ok, $status, $message ) {
		$state['last_check']  = $this->now();
		$state['last_status'] = $status;
		$state['last_error']  = $ok ? '' : substr( (string) $message, 0, 200 );

		update_option( self::STATE_OPTION, $state, false );

		if ( ! $ok && 'not_configured' !== $status ) {
			( new ActivityLog( $this->clock ) )->log(
				'waf_rule_feed_failed',
				sprintf(
					/* translators: %s: machine status code. */
					__( 'Signed WAF rule feed update failed (%s). Previous rules remain in force.', 'ab-security-shield' ),
					$status
				)
			);
		}

		return array(
			'ok'         => (bool) $ok,
			'status'     => $status,
			'error'      => $ok ? '' : (string) $message,
			'version'    => (int) $state['version'],
			'rule_count' => count( $state['rules'] ),
		);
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

	/**
	 * Re-validate stored rules on read (database content is
	 * not trusted): invalid entries are dropped.
	 *
	 * @param mixed $rules Stored rules.
	 * @return array<int,array{id:string,pattern:string,action:string,label:string}>
	 */
	private static function sanitize_stored_rules( $rules ) {
		if ( ! is_array( $rules ) ) {
			return array();
		}

		$clean = array();
		$ids   = array();

		foreach ( array_slice( $rules, 0, self::MAX_FEED_RULES ) as $rule ) {
			if ( ! is_array( $rule )
				|| ! isset( $rule['id'], $rule['pattern'], $rule['action'] )
				|| ! is_string( $rule['id'] )
				|| 1 !== preg_match( '/^[a-z0-9][a-z0-9_-]{0,63}$/', $rule['id'] )
				|| isset( $ids[ $rule['id'] ] )
				|| true !== Waf::validate_custom_rule( $rule ) ) {
				continue;
			}

			$ids[ $rule['id'] ] = true;
			$label              = isset( $rule['label'] ) && is_string( $rule['label'] )
				? substr( sanitize_text_field( $rule['label'] ), 0, 80 ) : '';
			$clean[]            = array(
				'id'      => $rule['id'],
				'pattern' => trim( $rule['pattern'] ),
				'action'  => 'block' === $rule['action'] ? 'block' : 'monitor',
				'label'   => '' !== $label ? $label : 'feed rule ' . $rule['id'],
			);
		}

		return $clean;
	}

	/**
	 * Recursively sort associative arrays by key.
	 *
	 * @param mixed $value Value to canonicalise.
	 * @return mixed
	 */
	private static function canonicalise( $value ) {
		if ( ! is_array( $value ) ) {
			return $value;
		}

		$is_list = array() === $value
			|| array_keys( $value ) === range( 0, count( $value ) - 1 );

		if ( ! $is_list ) {
			ksort( $value );
		}

		foreach ( $value as $key => $item ) {
			$value[ $key ] = self::canonicalise( $item );
		}

		return $value;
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
