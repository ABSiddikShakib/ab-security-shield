<?php
/**
 * Visitor IP detection, with opt-in trusted-proxy support.
 *
 * Default (trusted_proxy_mode = off): only REMOTE_ADDR, the
 * direct connection address, is trusted. Forwarded headers
 * (X-Forwarded-For, CF-Connecting-IP, CF-IPCountry) are ignored
 * because any visitor can spoof them when they can reach the
 * origin directly.
 *
 * Opt-in modes, chosen by the site owner in Settings:
 *
 * - cloudflare: CF-Connecting-IP is trusted ONLY when
 *   REMOTE_ADDR is inside Cloudflare's published IP ranges
 *   (bundled below). A spoofed header from a non-Cloudflare
 *   address is ignored.
 * - custom: X-Forwarded-For is walked from the right, skipping
 *   hops that are in the admin-listed trusted proxy CIDRs; the
 *   first untrusted hop is the visitor. REMOTE_ADDR itself must
 *   be a trusted proxy or the header is ignored entirely.
 *
 * Any malformed header, unknown mode or missing/invalid
 * REMOTE_ADDR falls back to REMOTE_ADDR (or empty string when
 * even that is invalid — callers fail open on empty).
 *
 * This is the single place visitor IPs are derived: login
 * lockouts, IP/country blocking, the WAF allowlist, the
 * activity log and email alerts all go through here (via
 * LoginProtection::current_ip(), kept as a thin delegate).
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Derives the visitor IP address, honouring trusted proxies.
 */
class ClientIp {

	/**
	 * Cloudflare IPv4 ranges.
	 *
	 * Source: https://www.cloudflare.com/ips-v4
	 * Fetched: 2026-12-14. Cloudflare changes these rarely;
	 * refresh this list when updating the plugin.
	 *
	 * @var string[]
	 */
	const CLOUDFLARE_IPV4 = array(
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
	);

	/**
	 * Cloudflare IPv6 ranges.
	 *
	 * Source: https://www.cloudflare.com/ips-v6
	 * Fetched: 2026-12-14.
	 *
	 * @var string[]
	 */
	const CLOUDFLARE_IPV6 = array(
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);

	/**
	 * Maximum X-Forwarded-For hops considered. Longer chains
	 * are treated as malformed and ignored.
	 */
	const MAX_FORWARDED_HOPS = 10;

	/**
	 * The visitor IP for this request.
	 *
	 * @param array<string,mixed>|null $server Server vars; null reads $_SERVER.
	 * @return string Valid IPv4/IPv6 address, or empty string.
	 */
	public static function current_ip( $server = null ) {
		if ( null === $server ) {
			$server = array();
			foreach ( array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR' ) as $key ) {
				if ( isset( $_SERVER[ $key ] ) ) {
					// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validated as an IP address before use; anything else is ignored.
					$server[ $key ] = wp_unslash( $_SERVER[ $key ] );
				}
			}
		}

		$remote = self::remote_addr( $server );

		if ( '' === $remote ) {
			return '';
		}

		$mode = Settings::get( 'trusted_proxy_mode', 'off' );

		if ( 'cloudflare' === $mode ) {
			return self::cloudflare_client_ip( $remote, $server );
		}

		if ( 'custom' === $mode ) {
			$trusted = Settings::get( 'trusted_proxy_cidrs', array() );
			return self::forwarded_client_ip( $remote, $server, is_array( $trusted ) ? $trusted : array() );
		}

		return $remote;
	}

	/**
	 * The direct connection address, validated and canonicalised.
	 *
	 * @param array<string,mixed> $server Server vars.
	 * @return string Valid IP address, or empty string.
	 */
	public static function remote_addr( array $server ) {
		if ( ! isset( $server['REMOTE_ADDR'] ) || ! is_string( $server['REMOTE_ADDR'] ) ) {
			return '';
		}

		$ip = trim( $server['REMOTE_ADDR'] );

		return false !== filter_var( $ip, FILTER_VALIDATE_IP ) ? self::canonical_ip( $ip ) : '';
	}

	/**
	 * Whether an address is inside Cloudflare's published ranges.
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public static function is_cloudflare_ip( $ip ) {
		return self::ip_in_ranges( $ip, array_merge( self::CLOUDFLARE_IPV4, self::CLOUDFLARE_IPV6 ) );
	}

	/**
	 * Whether an IP matches any IP/CIDR rule in a list.
	 *
	 * @param string   $ip     IP address.
	 * @param string[] $ranges IP addresses or CIDR ranges.
	 * @return bool
	 */
	public static function ip_in_ranges( $ip, array $ranges ) {
		$ip = self::canonical_ip( (string) $ip );

		if ( '' === $ip ) {
			return false;
		}

		foreach ( $ranges as $range ) {
			if ( is_string( $range ) && IpBlocking::ip_matches_rule( $ip, $range ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Canonical text form of an IP address.
	 *
	 * IPv4-mapped IPv6 addresses (::ffff:203.0.113.10) become
	 * the IPv4 form, and IPv6 addresses are compressed, so the
	 * same address always compares equal however it was typed.
	 *
	 * @param string $ip IP address.
	 * @return string Canonical address, or empty string if invalid.
	 */
	public static function canonical_ip( $ip ) {
		$packed = inet_pton( trim( (string) $ip ) );

		if ( false === $packed ) {
			return '';
		}

		// IPv4-mapped IPv6: 80 bits zero, 16 bits one, then IPv4.
		if ( 16 === strlen( $packed )
			&& str_repeat( "\0", 10 ) === substr( $packed, 0, 10 )
			&& "\xff\xff" === substr( $packed, 10, 2 ) ) {
			$packed = substr( $packed, 12 );
		}

		$text = inet_ntop( $packed );

		return is_string( $text ) ? $text : '';
	}

	/**
	 * Cloudflare mode: trust CF-Connecting-IP only from a real
	 * Cloudflare edge address.
	 *
	 * @param string              $remote Validated REMOTE_ADDR.
	 * @param array<string,mixed> $server Server vars.
	 * @return string Visitor IP.
	 */
	private static function cloudflare_client_ip( $remote, array $server ) {
		if ( ! self::is_cloudflare_ip( $remote ) ) {
			// Direct-to-origin request: any CF header is spoofed
			// or stale, so the connection address is the visitor.
			return $remote;
		}

		if ( ! isset( $server['HTTP_CF_CONNECTING_IP'] ) || ! is_string( $server['HTTP_CF_CONNECTING_IP'] ) ) {
			return $remote;
		}

		$candidate = trim( $server['HTTP_CF_CONNECTING_IP'] );

		// Exactly one valid address; lists or junk fall back.
		if ( false === filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
			return $remote;
		}

		return self::canonical_ip( $candidate );
	}

	/**
	 * Custom mode: walk X-Forwarded-For from the right, skipping
	 * trusted proxy hops. The first untrusted hop is the visitor;
	 * if every hop is trusted, the leftmost is the visitor.
	 *
	 * @param string              $remote  Validated REMOTE_ADDR.
	 * @param array<string,mixed> $server  Server vars.
	 * @param string[]            $trusted Trusted proxy IPs/CIDRs.
	 * @return string Visitor IP.
	 */
	private static function forwarded_client_ip( $remote, array $server, array $trusted ) {
		if ( empty( $trusted ) || ! self::ip_in_ranges( $remote, $trusted ) ) {
			// The direct peer is not a known proxy, so it could
			// have written the whole header itself.
			return $remote;
		}

		if ( ! isset( $server['HTTP_X_FORWARDED_FOR'] ) || ! is_string( $server['HTTP_X_FORWARDED_FOR'] ) ) {
			return $remote;
		}

		$hops = array_map( 'trim', explode( ',', $server['HTTP_X_FORWARDED_FOR'] ) );

		if ( empty( $hops ) || count( $hops ) > self::MAX_FORWARDED_HOPS ) {
			return $remote;
		}

		foreach ( $hops as $hop ) {
			if ( false === filter_var( $hop, FILTER_VALIDATE_IP ) ) {
				// One malformed hop poisons the chain: positions
				// can no longer be trusted, fall back.
				return $remote;
			}
		}

		for ( $i = count( $hops ) - 1; $i >= 0; $i-- ) {
			$hop = self::canonical_ip( $hops[ $i ] );

			if ( ! self::ip_in_ranges( $hop, $trusted ) ) {
				return $hop;
			}
		}

		return self::canonical_ip( $hops[0] );
	}
}
