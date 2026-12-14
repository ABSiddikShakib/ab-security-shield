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
		$ranges = self::cloudflare_ranges();
		return self::ip_in_ranges( $ip, array_merge( $ranges['ipv4'], $ranges['ipv6'] ) );
	}

	/**
	 * Option caching fetched Cloudflare ranges.
	 */
	const CF_RANGES_OPTION = 'abss_cf_ranges';

	/**
	 * Weekly cron hook refreshing Cloudflare ranges.
	 */
	const CF_CRON_HOOK = 'abss_cf_ranges_update';

	/**
	 * Cloudflare range list URLs. Disclosure: in cloudflare
	 * mode only, the site makes two HTTPS GET requests to
	 * cloudflare.com once a week; no site or visitor data is
	 * sent. In off/custom mode nothing is fetched.
	 *
	 * @var string[]
	 */
	// phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Not offloaded assets: plain-text IP range lists fetched only in opt-in Cloudflare mode, documented as an external service in readme.txt; no site/visitor data is sent.
	const CF_RANGE_URLS = array(
		'ipv4' => 'https://www.cloudflare.com/ips-v4',
		'ipv6' => 'https://www.cloudflare.com/ips-v6',
	);
	// phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent

	/**
	 * Register the weekly refresh. Only scheduled while
	 * cloudflare mode is selected, so sites that do not use
	 * Cloudflare never make the external request.
	 *
	 * @return void
	 */
	public static function register() {
		// Called from the WAF, the main bootstrap and the
		// settings-change sync; register the cron callback
		// once, but still run the schedule check below on
		// every call so a mode change takes effect at once.
		static $registered = false;
		if ( ! $registered ) {
			$registered = true;
			add_action( self::CF_CRON_HOOK, array( __CLASS__, 'cron_update_cloudflare_ranges' ) );
		}

		if ( 'cloudflare' === Settings::get( 'trusted_proxy_mode', 'off' )
			&& function_exists( 'wp_next_scheduled' )
			&& function_exists( 'wp_schedule_event' )
			&& ! wp_next_scheduled( self::CF_CRON_HOOK ) ) {
			wp_schedule_event( time() + 7 * DAY_IN_SECONDS, 'weekly', self::CF_CRON_HOOK );
		}
	}

	/**
	 * Cron callback: refresh only while cloudflare mode is on.
	 *
	 * @return void
	 */
	public static function cron_update_cloudflare_ranges() {
		if ( 'cloudflare' === Settings::get( 'trusted_proxy_mode', 'off' ) ) {
			self::update_cloudflare_ranges();
		}
	}

	/**
	 * Cloudflare ranges currently trusted: the fetched list
	 * when a valid one is cached, else the bundled list.
	 *
	 * @return array{ipv4:string[],ipv6:string[],updated_at:int,source:string}
	 */
	public static function cloudflare_ranges() {
		$cached = get_option( self::CF_RANGES_OPTION, array() );

		if ( is_array( $cached )
			&& isset( $cached['ipv4'], $cached['ipv6'] )
			&& is_array( $cached['ipv4'] ) && is_array( $cached['ipv6'] ) ) {
			$ipv4 = self::validate_cidr_list( $cached['ipv4'], 4 );
			$ipv6 = self::validate_cidr_list( $cached['ipv6'], 6 );

			if ( null !== $ipv4 && null !== $ipv6 ) {
				return array(
					'ipv4'       => $ipv4,
					'ipv6'       => $ipv6,
					'updated_at' => isset( $cached['updated_at'] ) ? (int) $cached['updated_at'] : 0,
					'source'     => 'fetched',
				);
			}
		}

		return array(
			'ipv4'       => self::CLOUDFLARE_IPV4,
			'ipv6'       => self::CLOUDFLARE_IPV6,
			'updated_at' => 0,
			'source'     => 'bundled',
		);
	}

	/**
	 * Fetch and cache Cloudflare's published ranges.
	 *
	 * All-or-nothing: both lists must download (HTTP 200,
	 * size-capped) and every line must validate as a public
	 * CIDR of the right family with a sane prefix, or the
	 * previous/bundled ranges stay in force. A truncated or
	 * tampered list can therefore never widen trust (a
	 * 0.0.0.0/0 line, private ranges and host addresses are
	 * all rejected).
	 *
	 * @param callable|null $fetcher Optional fetcher for tests:
	 *                               fn(string $url): array{code:int,body:string}|WP_Error.
	 * @return array{updated:bool,source:string,error:string}
	 */
	public static function update_cloudflare_ranges( $fetcher = null ) {
		$bodies = array();

		foreach ( self::CF_RANGE_URLS as $family => $url ) {
			if ( null !== $fetcher ) {
				$response = call_user_func( $fetcher, $url );
			} else {
				$response = wp_remote_get(
					$url,
					array(
						'timeout'   => 10,
						'sslverify' => true,
					)
				);
			}

			if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
				return array(
					'updated' => false,
					'source'  => self::cloudflare_ranges()['source'],
					'error'   => 'fetch_failed',
				);
			}

			$body = wp_remote_retrieve_body( $response );
			if ( ! is_string( $body ) || '' === trim( $body ) || strlen( $body ) > 65536 ) {
				return array(
					'updated' => false,
					'source'  => self::cloudflare_ranges()['source'],
					'error'   => 'invalid_body',
				);
			}

			$bodies[ $family ] = $body;
		}

		$parsed = self::parse_cloudflare_ranges( $bodies['ipv4'], $bodies['ipv6'] );

		if ( null === $parsed ) {
			return array(
				'updated' => false,
				'source'  => self::cloudflare_ranges()['source'],
				'error'   => 'validation_failed',
			);
		}

		update_option(
			self::CF_RANGES_OPTION,
			array(
				'ipv4'       => $parsed['ipv4'],
				'ipv6'       => $parsed['ipv6'],
				'updated_at' => time(),
			),
			false
		);

		return array(
			'updated' => true,
			'source'  => 'fetched',
			'error'   => '',
		);
	}

	/**
	 * Parse the two plain-text range lists (one CIDR per line).
	 *
	 * @param string $ipv4_body ips-v4 body.
	 * @param string $ipv6_body ips-v6 body.
	 * @return array{ipv4:string[],ipv6:string[]}|null Null when invalid.
	 */
	public static function parse_cloudflare_ranges( $ipv4_body, $ipv6_body ) {
		$ipv4 = self::validate_cidr_list( preg_split( '/\R/', (string) $ipv4_body ), 4 );
		$ipv6 = self::validate_cidr_list( preg_split( '/\R/', (string) $ipv6_body ), 6 );

		if ( null === $ipv4 || null === $ipv6 ) {
			return null;
		}

		// A list far smaller than Cloudflare's real one is a
		// truncated download, not a real change.
		if ( count( $ipv4 ) < 5 || count( $ipv6 ) < 3 ) {
			return null;
		}

		return array(
			'ipv4' => $ipv4,
			'ipv6' => $ipv6,
		);
	}

	/**
	 * Validate a CIDR list for one address family.
	 *
	 * Every non-empty line must be a network address (host
	 * bits zero) in public space with a prefix no broader
	 * than /10 (IPv4) or /16 (IPv6) — Cloudflare's real
	 * ranges are far narrower, so anything broader is an
	 * error or an attempt to widen trust.
	 *
	 * @param mixed $lines  Candidate lines.
	 * @param int   $family 4 or 6.
	 * @return string[]|null Validated CIDRs, or null.
	 */
	public static function validate_cidr_list( $lines, $family ) {
		if ( ! is_array( $lines ) ) {
			return null;
		}

		$valid = array();

		foreach ( $lines as $line ) {
			if ( ! is_string( $line ) ) {
				return null;
			}
			$line = trim( $line );
			if ( '' === $line ) {
				continue;
			}
			if ( count( $valid ) >= 100 || ! self::is_valid_public_cidr( $line, $family ) ) {
				return null;
			}
			$valid[] = $line;
		}

		return empty( $valid ) ? null : array_values( array_unique( $valid ) );
	}

	/**
	 * Whether one CIDR is a sane public network range.
	 *
	 * @param string $cidr   Candidate CIDR.
	 * @param int    $family 4 or 6.
	 * @return bool
	 */
	private static function is_valid_public_cidr( $cidr, $family ) {
		$parts = explode( '/', $cidr );

		if ( 2 !== count( $parts ) || ! ctype_digit( $parts[1] ) ) {
			return false;
		}

		$address = $parts[0];
		$prefix  = (int) $parts[1];
		$flag    = 6 === $family ? FILTER_FLAG_IPV6 : FILTER_FLAG_IPV4;
		$max     = 6 === $family ? 128 : 32;
		$min     = 6 === $family ? 16 : 10;

		if ( false === filter_var( $address, FILTER_VALIDATE_IP, $flag )
			|| $prefix < $min || $prefix > $max ) {
			return false;
		}

		// Public space only: no private/reserved ranges.
		if ( false === filter_var( $address, FILTER_VALIDATE_IP, $flag | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}

		// Network address: host bits must be zero.
		$packed = inet_pton( $address );
		if ( false === $packed ) {
			return false;
		}
		$bytes = strlen( $packed );
		for ( $bit = $prefix; $bit < $bytes * 8; $bit++ ) {
			$byte = ord( $packed[ intdiv( $bit, 8 ) ] );
			if ( 0 !== ( $byte & ( 1 << ( 7 - ( $bit % 8 ) ) ) ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Diagnostics for the admin UI: what was detected and
	 * which trust decision was made for this request shape.
	 * Contains IP addresses and header presence only; show
	 * it to administrators only.
	 *
	 * @param array<string,mixed>|null $server Server vars; null reads $_SERVER.
	 * @return array<string,mixed>
	 */
	public static function diagnostics( $server = null ) {
		if ( null === $server ) {
			$server = array();
			foreach ( array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR' ) as $key ) {
				if ( isset( $_SERVER[ $key ] ) ) {
					// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validated as an IP address before display; anything else is reported as invalid.
					$server[ $key ] = wp_unslash( $_SERVER[ $key ] );
				}
			}
		}

		$mode   = Settings::get( 'trusted_proxy_mode', 'off' );
		$remote = self::remote_addr( $server );
		$ranges = self::cloudflare_ranges();

		$cf_header = isset( $server['HTTP_CF_CONNECTING_IP'] ) && is_string( $server['HTTP_CF_CONNECTING_IP'] )
			? trim( $server['HTTP_CF_CONNECTING_IP'] ) : '';
		$xff       = isset( $server['HTTP_X_FORWARDED_FOR'] ) && is_string( $server['HTTP_X_FORWARDED_FOR'] )
			? trim( $server['HTTP_X_FORWARDED_FOR'] ) : '';
		$hops      = '' === $xff ? array() : array_map( 'trim', explode( ',', $xff ) );

		$trusted = Settings::get( 'trusted_proxy_cidrs', array() );
		$trusted = is_array( $trusted ) ? $trusted : array();

		if ( 'cloudflare' === $mode ) {
			$decision = '' !== $remote && self::is_cloudflare_ip( $remote )
				? ( false !== filter_var( $cf_header, FILTER_VALIDATE_IP ) ? 'cf_header_trusted' : 'cf_header_missing_or_invalid' )
				: 'cf_header_ignored_direct_origin';
		} elseif ( 'custom' === $mode ) {
			$decision = '' !== $remote && self::ip_in_ranges( $remote, $trusted )
				? 'xff_walked_via_trusted_proxies'
				: 'xff_ignored_untrusted_peer';
		} else {
			$decision = 'remote_addr_only';
		}

		$xff_valid = ! empty( $hops ) && count( $hops ) <= self::MAX_FORWARDED_HOPS;
		if ( $xff_valid ) {
			foreach ( $hops as $hop ) {
				if ( false === filter_var( $hop, FILTER_VALIDATE_IP ) ) {
					$xff_valid = false;
					break;
				}
			}
		}

		return array(
			'mode'                         => $mode,
			'remote_addr'                  => $remote,
			'detected_ip'                  => self::current_ip( $server ),
			'remote_is_cloudflare'         => '' !== $remote && self::is_cloudflare_ip( $remote ),
			'remote_is_trusted_proxy'      => '' !== $remote && self::ip_in_ranges( $remote, $trusted ),
			'cf_connecting_ip'             => false !== filter_var( $cf_header, FILTER_VALIDATE_IP ) ? self::canonical_ip( $cf_header ) : '',
			'cf_header_present'            => '' !== $cf_header,
			'x_forwarded_for_hops'         => count( $hops ),
			'x_forwarded_for_valid'        => $xff_valid,
			'trust_decision'               => $decision,
			'cloudflare_ranges_source'     => $ranges['source'],
			'cloudflare_ranges_updated_at' => $ranges['updated_at'],
			'warnings'                     => self::config_warnings( $server ),
		);
	}

	/**
	 * Configuration warnings for the admin UI: setups where
	 * the selected proxy mode does not match the traffic
	 * actually arriving, which either breaks visitor-IP
	 * detection or (worse) lets visitors spoof it.
	 *
	 * @param array<string,mixed>|null $server Server vars; null reads $_SERVER.
	 * @return string[] Human-readable warnings.
	 */
	public static function config_warnings( $server = null ) {
		if ( null === $server ) {
			$server = array();
			foreach ( array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR' ) as $key ) {
				if ( isset( $_SERVER[ $key ] ) ) {
					// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Presence/validity checks only; never output unescaped by callers.
					$server[ $key ] = wp_unslash( $_SERVER[ $key ] );
				}
			}
		}

		$warnings = array();
		$mode     = Settings::get( 'trusted_proxy_mode', 'off' );
		$remote   = self::remote_addr( $server );
		$has_cf   = ! empty( $server['HTTP_CF_CONNECTING_IP'] );
		$has_xff  = ! empty( $server['HTTP_X_FORWARDED_FOR'] );

		if ( 'cloudflare' === $mode ) {
			if ( $has_cf && '' !== $remote && ! self::is_cloudflare_ip( $remote ) ) {
				$warnings[] = __( 'Cloudflare mode is on, but this request arrived directly (not via Cloudflare) with a CF-Connecting-IP header. The header was ignored. If visitors can reach the origin directly, restrict origin access to Cloudflare ranges at the server/firewall.', 'ab-security-shield' );
			}
			if ( ! $has_cf && '' !== $remote && self::is_cloudflare_ip( $remote ) ) {
				$warnings[] = __( 'This request came via Cloudflare but carried no CF-Connecting-IP header, so the Cloudflare edge address is being used as the visitor IP. Check the Cloudflare configuration.', 'ab-security-shield' );
			}
			$ranges = self::cloudflare_ranges();
			if ( 'bundled' === $ranges['source'] ) {
				$warnings[] = __( 'Using the bundled Cloudflare IP ranges; the weekly refresh has not stored fetched ranges yet. Ranges change rarely, but a stale list can misidentify new Cloudflare edges.', 'ab-security-shield' );
			} elseif ( $ranges['updated_at'] > 0 && $ranges['updated_at'] < time() - 30 * DAY_IN_SECONDS ) {
				$warnings[] = __( 'The cached Cloudflare IP ranges are over 30 days old; the weekly refresh may be failing (WP-Cron not running, or outbound HTTPS blocked).', 'ab-security-shield' );
			}
		}

		if ( 'custom' === $mode ) {
			$trusted = Settings::get( 'trusted_proxy_cidrs', array() );
			$trusted = is_array( $trusted ) ? $trusted : array();

			if ( empty( $trusted ) ) {
				$warnings[] = __( 'Custom proxy mode is on but no trusted proxy CIDRs are listed, so X-Forwarded-For is always ignored and the proxy address is used as the visitor IP.', 'ab-security-shield' );
			}
			foreach ( $trusted as $cidr ) {
				if ( is_string( $cidr ) && false !== strpos( $cidr, '/' ) ) {
					$prefix = (int) substr( $cidr, strrpos( $cidr, '/' ) + 1 );
					if ( $prefix < 8 ) {
						$warnings[] = __( 'A trusted proxy range is extremely broad (prefix shorter than /8). Anyone inside it can spoof their visitor IP; narrow it to your actual proxy addresses.', 'ab-security-shield' );
						break;
					}
				}
			}
			if ( $has_xff && '' !== $remote && ! empty( $trusted ) && ! self::ip_in_ranges( $remote, $trusted ) ) {
				$warnings[] = __( 'This request carried X-Forwarded-For but the direct peer is not in the trusted proxy list, so the header was ignored. Either the proxy list is incomplete, or someone is spoofing the header.', 'ab-security-shield' );
			}
		}

		if ( 'off' === $mode && ( $has_cf || $has_xff ) ) {
			$warnings[] = __( 'Forwarded IP headers are present but trusted-proxy mode is off, so they are ignored. If this site sits behind Cloudflare or another reverse proxy, the proxy address is being used as the visitor IP — enable the matching mode. If it does not, someone is sending spoofed headers, which are safely ignored.', 'ab-security-shield' );
		}

		return $warnings;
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
