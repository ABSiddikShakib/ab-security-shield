<?php
/**
 * Login IP & country blocking.
 *
 * Blocks LOGIN attempts only, from IP addresses / CIDR ranges on
 * the blocklist or (optionally) from blocked countries. Front-end
 * and WooCommerce browsing are never affected: the only hook is
 * the authenticate filter.
 *
 * The filter runs at priority 25: after core credential checks
 * (priority 20, so a correct password cannot override the block)
 * and before login-protection lockout handling (priority 30).
 * Blocked attempts return the error code abss_ip_blocked, which
 * is not a countable lockout error, so blocked attempts never
 * create or extend lockouts.
 *
 * Allowlisted IPs are always exempt. An invalid or missing
 * REMOTE_ADDR, an unknown country, or any lookup failure fails
 * open: the login proceeds exactly as if this module were off.
 *
 * Country detection order:
 * 1. The CF-IPCountry header, when present, a valid code, AND
 *    the direct connection (REMOTE_ADDR) is inside Cloudflare's
 *    published ranges (see ClientIp). A spoofed header sent
 *    straight to the origin is ignored, so it can no longer be
 *    used to evade country blocking; a site genuinely behind
 *    Cloudflare keeps working with no extra configuration.
 * 2. An HTTPS lookup to ipapi.co (https://ipapi.co/{ip}/country/,
 *    plain-text ISO 3166-1 alpha-2 code). Only the visitor IP is
 *    sent, only when country blocking is enabled, no Cloudflare
 *    header is present, AND the submitted password has already
 *    verified — unauthenticated attempts never trigger a lookup,
 *    so attackers cannot use the login form to burn the ipapi.co
 *    quota or add lookup latency. The Cloudflare header itself
 *    is local and free, so it is applied on every attempt,
 *    verified password or not. Results are cached per IP for
 *    24 hours; lookup failures are negative-cached for 15
 *    minutes. Private/reserved IPs are never sent.
 *
 * Emergency bypass: the existing ABSS_DISABLE_LOGIN_PROTECTION
 * constant also disables this module (no hooks registered), so a
 * locked-out admin has one documented way back in.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

use WP_Error;


/**
 * Blocks login attempts by IP/CIDR rule or country.
 */
class IpBlocking {

	/**
	 * Error code returned for blocked login attempts.
	 */
	const ERROR_CODE = 'abss_ip_blocked';

	/**
	 * How long a detected country is cached per IP.
	 *
	 * 24 hours: ipapi.co's terms restrict caching their data, so
	 * results are kept no longer than a day.
	 */
	const COUNTRY_CACHE_TTL = DAY_IN_SECONDS;

	/**
	 * How long a failed lookup is negative-cached per IP, so a
	 * service outage cannot turn every login into a fresh
	 * external request.
	 */
	const COUNTRY_FAILURE_CACHE_TTL = 15 * MINUTE_IN_SECONDS;

	/**
	 * Minimum gap between activity-log entries per blocked IP.
	 */
	const LOG_THROTTLE_TTL = HOUR_IN_SECONDS;

	/**
	 * Register hooks, unless the emergency bypass is set.
	 *
	 * @return void
	 */
	public function register() {
		if ( LoginProtection::is_bypassed() ) {
			return;
		}

		add_filter( 'authenticate', array( $this, 'check_authentication' ), 25, 3 );
	}

	/**
	 * Authenticate filter: reject blocked IPs/countries.
	 *
	 * @param mixed  $user     WP_User, WP_Error or null from earlier handlers.
	 * @param string $username Submitted username or email.
	 * @param string $password Submitted password (never logged or stored).
	 * @return mixed Original result, or WP_Error when blocked.
	 */
	public function check_authentication( $user, $username, $password ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Password is part of the authenticate filter signature; it is deliberately never read, logged or stored.
		if ( LoginProtection::is_bypassed() || ! is_string( $username ) || '' === trim( $username ) ) {
			return $user;
		}

		$ip = LoginProtection::current_ip();

		// Invalid/missing IP fails open; allowlist always exempt.
		if ( '' === $ip || ( new LoginProtection() )->is_allowlisted( $ip ) ) {
			return $user;
		}

		// External country lookup runs only after core has
		// verified the password: at priority 25 a user object
		// means the credentials were correct, while
		// WP_Error/null means they were not. IP blocklist rules
		// and the local CF-IPCountry header are free and always
		// apply, so blocked countries cannot keep guessing.
		$password_verified = is_object( $user ) && ! ( $user instanceof WP_Error );
		$reason            = $this->block_reason( $ip, $password_verified );

		if ( null === $reason ) {
			return $user;
		}

		$this->log_blocked( $ip, $username, $reason );

		// Generic message: never reveal which rule matched.
		return new WP_Error(
			self::ERROR_CODE,
			__( 'Login is not permitted from your location or network.', 'ab-security-shield' )
		);
	}

	/**
	 * Why this IP is blocked, or null when it is not.
	 *
	 * @param string $ip                   Valid visitor IP address.
	 * @param bool   $allow_country_lookup Whether the external ipapi.co
	 *                                     lookup may run (only after
	 *                                     password verification). The
	 *                                     CF-IPCountry header always applies.
	 * @return string|null 'ip', 'threat_feed', 'country:XX', or null when allowed.
	 */
	public function block_reason( $ip, $allow_country_lookup = true ) {
		if ( $this->ip_is_blocklisted( $ip ) ) {
			return 'ip';
		}

		// Signed malicious-IP feed (off by default, admin
		// endpoint only; expired/disabled feeds apply nothing).
		// Login-only like the manual blocklist; allowlisted IPs
		// are exempted by the caller before this runs.
		if ( ( new ThreatIntelFeed() )->ip_is_blocked( $ip ) ) {
			return 'threat_feed';
		}

		if ( (bool) Settings::get( 'country_block_enabled', false ) ) {
			$blocked = Settings::get( 'blocked_countries', array() );

			if ( is_array( $blocked ) && ! empty( $blocked ) ) {
				$country = $this->country_for_ip( $ip, $allow_country_lookup );

				if ( null !== $country && in_array( $country, $blocked, true ) ) {
					return 'country:' . $country;
				}
			}
		}

		return null;
	}

	/**
	 * Whether an IP matches any blocklist rule.
	 *
	 * @param string $ip Valid visitor IP address.
	 * @return bool
	 */
	public function ip_is_blocklisted( $ip ) {
		$rules = Settings::get( 'ip_blocklist', array() );

		if ( ! is_array( $rules ) ) {
			return false;
		}

		foreach ( $rules as $rule ) {
			if ( is_string( $rule ) && self::ip_matches_rule( $ip, $rule ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether an IP matches one rule: a plain IP address or a
	 * CIDR range, IPv4 or IPv6. Invalid rules never match, and
	 * address families never match each other.
	 *
	 * @param string $ip   Visitor IP address.
	 * @param string $rule IP address or CIDR range.
	 * @return bool
	 */
	public static function ip_matches_rule( $ip, $rule ) {
		$ip_packed = inet_pton( (string) $ip );

		if ( false === $ip_packed ) {
			return false;
		}

		$parts  = explode( '/', (string) $rule, 2 );
		$base   = inet_pton( $parts[0] );
		$prefix = isset( $parts[1] ) ? $parts[1] : null;

		if ( false === $base || strlen( $base ) !== strlen( $ip_packed ) ) {
			return false;
		}

		$max_prefix = strlen( $base ) * 8;

		if ( null === $prefix ) {
			return hash_equals( $base, $ip_packed );
		}

		if ( ! ctype_digit( $prefix ) || (int) $prefix > $max_prefix ) {
			return false;
		}

		$prefix     = (int) $prefix;
		$full_bytes = intdiv( $prefix, 8 );
		$extra_bits = $prefix % 8;

		if ( $full_bytes > 0 && substr( $base, 0, $full_bytes ) !== substr( $ip_packed, 0, $full_bytes ) ) {
			return false;
		}

		if ( 0 === $extra_bits ) {
			return true;
		}

		$mask = ( 0xFF << ( 8 - $extra_bits ) ) & 0xFF;

		return ( ord( $base[ $full_bytes ] ) & $mask ) === ( ord( $ip_packed[ $full_bytes ] ) & $mask );
	}

	/**
	 * Detected country code for an IP, or null when unknown.
	 *
	 * Unknown always fails open at the caller.
	 *
	 * @param string $ip           Valid visitor IP address.
	 * @param bool   $allow_lookup Whether the external ipapi.co lookup
	 *                             may run. The CF-IPCountry header and
	 *                             the override filter always apply.
	 * @return string|null Uppercase ISO 3166-1 alpha-2 code, or null.
	 */
	public function country_for_ip( $ip, $allow_lookup = true ) {
		/**
		 * Filter the detected country for an IP address.
		 *
		 * Return a two-letter country code to override detection,
		 * an empty string for "unknown", or null (default) to use
		 * the built-in Cloudflare-header / ipapi.co detection.
		 *
		 * @param string|null $country Detected country code, or null.
		 * @param string      $ip      Visitor IP address.
		 */
		$override = apply_filters( 'abss_country_for_ip', null, $ip );

		if ( null !== $override ) {
			return self::valid_country_code( $override );
		}

		$header = self::cloudflare_country();

		if ( null !== $header ) {
			return $header;
		}

		if ( ! $allow_lookup ) {
			return null;
		}

		return $this->lookup_country( $ip );
	}

	/**
	 * Country from the CF-IPCountry header, when present/valid
	 * and the connection really comes from Cloudflare.
	 *
	 * Cloudflare sends a two-letter code, XX for unknown and T1
	 * for Tor; only real codes are accepted. The header is
	 * honoured only when REMOTE_ADDR is in Cloudflare's
	 * published ranges — otherwise any visitor could spoof it.
	 *
	 * @return string|null Country code, or null.
	 */
	public static function cloudflare_country() {
		if ( ! isset( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) {
			return null;
		}

		$remote = ClientIp::remote_addr(
			isset( $_SERVER['REMOTE_ADDR'] )
				// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validated as an IP address inside remote_addr().
				? array( 'REMOTE_ADDR' => wp_unslash( $_SERVER['REMOTE_ADDR'] ) )
				: array()
		);

		if ( '' === $remote || ! ClientIp::is_cloudflare_ip( $remote ) ) {
			return null;
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validated as a two-letter code immediately below; anything else returns null.
		$code = wp_unslash( $_SERVER['HTTP_CF_IPCOUNTRY'] );

		return is_string( $code ) ? self::valid_country_code( $code ) : null;
	}

	/**
	 * Normalise and validate a country code.
	 *
	 * @param mixed $code Candidate code.
	 * @return string|null Uppercase two-letter code, or null.
	 */
	private static function valid_country_code( $code ) {
		if ( ! is_string( $code ) ) {
			return null;
		}

		$code = strtoupper( trim( $code ) );

		// XX is Cloudflare's "unknown", not a country.
		if ( 'XX' === $code || 1 !== preg_match( '/^[A-Z]{2}$/', $code ) ) {
			return null;
		}

		return $code;
	}

	/**
	 * Look up a country via ipapi.co, with a per-IP cache.
	 *
	 * Only public IPs are sent; private/reserved addresses return
	 * null without any external request. Any failure returns
	 * null (fail open) and is negative-cached for 15 minutes, so
	 * an outage neither disables country blocking for a day nor
	 * turns every login into a fresh external request.
	 *
	 * @param string $ip Valid visitor IP address.
	 * @return string|null Country code, or null.
	 */
	private function lookup_country( $ip ) {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return null;
		}

		$cache_key = 'abss_country_' . hash( 'sha256', $ip );
		$cached    = get_transient( $cache_key );

		if ( 'unknown' === $cached ) {
			// Negative cache: a recent lookup failed.
			return null;
		}

		if ( is_string( $cached ) && '' !== $cached ) {
			return self::valid_country_code( $cached );
		}

		$response = wp_remote_get(
			'https://ipapi.co/' . rawurlencode( $ip ) . '/country/',
			array(
				'timeout'    => 3,
				'user-agent' => 'AB Security Shield/' . ABSS_VERSION,
			)
		);

		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			set_transient( $cache_key, 'unknown', self::COUNTRY_FAILURE_CACHE_TTL );
			return null;
		}

		$country = self::valid_country_code( wp_remote_retrieve_body( $response ) );

		if ( null !== $country ) {
			set_transient( $cache_key, $country, self::COUNTRY_CACHE_TTL );
		} else {
			set_transient( $cache_key, 'unknown', self::COUNTRY_FAILURE_CACHE_TTL );
		}

		return $country;
	}

	/**
	 * Record a blocked attempt, at most once per IP per hour so
	 * a blocked attacker cannot flood the activity log.
	 *
	 * @param string $ip       Blocked IP address.
	 * @param string $username Submitted username or email.
	 * @param string $reason   'ip' or 'country:XX'.
	 * @return void
	 */
	private function log_blocked( $ip, $username, $reason ) {
		$throttle_key = 'abss_ip_block_log_' . hash( 'sha256', $ip );

		if ( false !== get_transient( $throttle_key ) ) {
			return;
		}

		set_transient( $throttle_key, 1, self::LOG_THROTTLE_TTL );

		$canonical = LoginProtection::canonical_username( $username );

		if ( 0 === strpos( $reason, 'country:' ) ) {
			$description = sprintf(
				/* translators: 1: attempted username, 2: IP address, 3: country code. */
				__( 'Blocked login attempt for username %1$s from IP %2$s (blocked country %3$s).', 'ab-security-shield' ),
				$canonical,
				$ip,
				substr( $reason, 8 )
			);
		} elseif ( 'threat_feed' === $reason ) {
			$description = sprintf(
				/* translators: 1: attempted username, 2: IP address. */
				__( 'Blocked login attempt for username %1$s from IP %2$s (signed malicious-IP feed).', 'ab-security-shield' ),
				$canonical,
				$ip
			);
		} else {
			$description = sprintf(
				/* translators: 1: attempted username, 2: IP address. */
				__( 'Blocked login attempt for username %1$s from blocklisted IP %2$s.', 'ab-security-shield' ),
				$canonical,
				$ip
			);
		}

		( new ActivityLog() )->log(
			'ip_blocked',
			$description,
			array(
				'user_id'    => 0,
				'user_login' => $canonical,
				'ip_address' => $ip,
			)
		);
	}
}
