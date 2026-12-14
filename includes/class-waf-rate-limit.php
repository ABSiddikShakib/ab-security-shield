<?php
/**
 * Per-IP, per-endpoint-group request rate limiting for the WAF.
 *
 * Counters are fixed one-minute windows stored as transients,
 * keyed by a hash of IP + endpoint group + window, so no raw
 * IP address is stored in the transient name. Transient
 * increments are read-modify-write and therefore NOT atomic:
 * under heavy concurrency (or without a persistent object
 * cache) a burst can overshoot the limit by a few requests.
 * This is a blunt abuse brake, not an exact quota; login
 * lockouts remain the atomic control for credential guessing.
 *
 * Defaults are deliberately conservative to avoid breaking
 * real sites (monitor mode is still the WAF default, so by
 * default an exceeded limit only logs):
 *
 * - login and xmlrpc groups: 30 requests/minute/IP, counted
 *   on POST only (page views of wp-login.php are not counted,
 *   so a shared office NAT browsing the login page is safe).
 * - rest and general groups: off unless the owner sets
 *   waf_rate_limit_per_minute, because legitimate REST/admin
 *   traffic (Gutenberg autosave, WooCommerce AJAX) is bursty.
 * - waf_rate_limit_per_minute > 0 applies that limit to every
 *   group. waf_rate_limit_enabled = false disables all of it.
 * - Allowlisted IPs and (unless waf_inspect_admins is on)
 *   administrators are exempt; an unknown/empty IP fails open.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Fixed-window transient rate limiter, grouped by endpoint.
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
	 * Whether this IP is exempt (allowlisted, or unknown —
	 * an undetectable IP must fail open, never lock out a
	 * whole site behind one shared empty key).
	 *
	 * @param string $ip Visitor IP.
	 * @return bool
	 */
	public function is_exempt( $ip ) {
		if ( ! is_string( $ip ) || '' === $ip ) {
			return true;
		}

		return ( new LoginProtection() )->is_allowlisted( $ip );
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
	 * @return array{allowed:bool,count:int,limit:int,group:string,retry_after:int,exempt:bool}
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
		);

		if ( 0 === $limit ) {
			return $result;
		}

		if ( $this->is_exempt( $ip ) ) {
			$result['exempt'] = true;
			return $result;
		}

		$now    = $this->now();
		$window = intdiv( $now, self::WINDOW_SECONDS );
		$key    = 'abss_rl_' . hash( 'sha256', $ip . '|' . $group . '|' . $window );

		$count = get_transient( $key );
		$count = false === $count ? 1 : (int) $count + 1;

		// TTL covers the rest of this window plus slack, so
		// the counter cannot expire mid-window.
		set_transient( $key, $count, self::WINDOW_SECONDS + 60 );

		$result['count']       = $count;
		$result['allowed']     = $count <= $limit;
		$result['retry_after'] = $result['allowed']
			? 0
			: self::WINDOW_SECONDS - ( $now % self::WINDOW_SECONDS );

		return $result;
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
