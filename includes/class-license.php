<?php
/**
 * License keys (2.4.1): offline Ed25519-signed keys.
 *
 * A key is "ABSS-" plus grouped Crockford base32 of
 * payload(20 bytes) . signature(64 bytes). The payload is
 * version(1) tier(1) sites(2, 0 = unlimited) issued(4)
 * expiry(4, 0 = lifetime) license-id(8). Only the owner's
 * PUBLIC key is embedded here; keys are minted offline by
 * the owner with the private key, which never ships in
 * the plugin. No licence server is contacted unless the
 * owner explicitly enables the optional online check.
 *
 * Honest gating: every security feature stays free. The
 * only limit is how many client sites a central hub may
 * ADD (Free 3, Pro 25 by default, Agency unlimited within
 * the existing technical cap). Sites already paired above
 * a limit keep working (grandfathered); expiry has a
 * 14-day grace period and then only returns the hub to
 * Free limits — nothing is locked or disconnected.
 *
 * The full key is never stored, echoed, logged or
 * exported: storage holds a SHA-256 hash, the last four
 * characters, and the payload+signature encrypted with a
 * site-salt-derived key so status can re-verify the
 * signature on every read.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * License verification, activation and tier limits.
 */
class License {

	/**
	 * Option holding the activated license record.
	 */
	const OPTION_NAME = 'abss_license';

	/**
	 * Owner Ed25519 public key (base64, 32 bytes). The
	 * matching private key lives outside the plugin and
	 * is never distributed.
	 */
	const PUBLIC_KEY_B64 = 'ZS82gZUmWEX2nfo1T9YeqXtQ0X0p1eLHEwmIdRdom4c=';

	/**
	 * Default contact for buying/renewing a license.
	 * Filterable via 'abss_license_contact_email'.
	 */
	const CONTACT_EMAIL = 'contact@absiddikshakib.com';

	/**
	 * Grace period after expiry, in seconds (14 days).
	 */
	const GRACE_SECONDS = 1209600;

	/**
	 * Hub sites a Free hub may add.
	 */
	const FREE_HUB_SITES = 3;

	/**
	 * Default hub sites for a Pro key.
	 */
	const PRO_HUB_SITES = 25;

	/**
	 * Activation attempts allowed per hour per admin/IP.
	 */
	const MAX_ATTEMPTS_PER_HOUR = 10;

	/**
	 * Tier codes stored in the payload.
	 *
	 * @var array<int,string>
	 */
	private static $tiers = array(
		0 => 'free',
		1 => 'pro',
		2 => 'agency',
	);

	/**
	 * Optional clock for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Public key override (tests only).
	 *
	 * @var string|null
	 */
	private $public_b64;

	/**
	 * DNS resolver override (tests only).
	 *
	 * @var callable|null
	 */
	private $resolver;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock      Optional clock for tests.
	 * @param string|null   $public_b64 Public key override (tests).
	 * @param callable|null $resolver   DNS resolver override (tests).
	 */
	public function __construct( $clock = null, $public_b64 = null, $resolver = null ) {
		$this->clock      = $clock;
		$this->public_b64 = $public_b64;
		$this->resolver   = $resolver;
	}

	/**
	 * Register admin handlers.
	 *
	 * @return void
	 */
	public function register() {
		if ( is_admin() ) {
			add_action( 'admin_post_abss_license_activate', array( $this, 'handle_activate' ) );
			add_action( 'admin_post_abss_license_deactivate', array( $this, 'handle_deactivate' ) );
			add_action( 'admin_post_abss_license_recheck', array( $this, 'handle_recheck' ) );
		}
	}

	/**
	 * Contact email for license sales/support.
	 *
	 * @return string
	 */
	public static function contact_email() {
		$email = self::CONTACT_EMAIL;
		if ( function_exists( 'apply_filters' ) ) {
			$email = (string) apply_filters( 'abss_license_contact_email', $email );
		}
		return is_email( $email ) ? $email : self::CONTACT_EMAIL;
	}

	/**
	 * Whether offline verification is possible here.
	 *
	 * @return bool
	 */
	public static function sodium_available() {
		return function_exists( 'sodium_crypto_sign_verify_detached' );
	}

	/**
	 * Normalise a pasted key: uppercase, strip spaces.
	 *
	 * @param string $key Raw key.
	 * @return string
	 */
	public static function normalize_key( $key ) {
		return strtoupper( preg_replace( '/\s+/', '', trim( (string) $key ) ) );
	}

	/**
	 * Decode and verify a license key.
	 *
	 * @param string      $key        Pasted key.
	 * @param string|null $public_b64 Public key override (tests).
	 * @return array<string,mixed>|null Payload fields, or
	 *         null when malformed/tampered/unverifiable.
	 */
	public static function verify_key( $key, $public_b64 = null ) {
		if ( ! self::sodium_available() ) {
			return null;
		}
		$normalized = self::normalize_key( $key );
		if ( 0 !== strpos( $normalized, 'ABSS-' ) ) {
			return null;
		}
		$raw = self::base32_decode( str_replace( '-', '', substr( $normalized, 5 ) ) );
		if ( null === $raw || 84 !== strlen( $raw ) ) {
			return null;
		}
		$payload   = substr( $raw, 0, 20 );
		$signature = substr( $raw, 20 );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decoding the embedded Ed25519 public key, not obfuscated code.
		$public = base64_decode( null === $public_b64 ? self::PUBLIC_KEY_B64 : (string) $public_b64, true );
		if ( false === $public || 32 !== strlen( $public ) ) {
			return null;
		}
		try {
			$valid = sodium_crypto_sign_verify_detached(
				$signature,
				"ABSS-LICENSE-v1\0" . $payload,
				$public
			);
		} catch ( \Throwable $e ) {
			return null;
		}
		if ( ! $valid ) {
			return null;
		}
		return self::parse_payload( $payload );
	}

	/**
	 * Parse a verified 20-byte payload.
	 *
	 * @param string $payload Raw payload.
	 * @return array<string,mixed>|null
	 */
	private static function parse_payload( $payload ) {
		if ( 20 !== strlen( $payload ) || 1 !== ord( $payload[0] ) ) {
			return null;
		}
		$tier_code = ord( $payload[1] );
		if ( ! isset( self::$tiers[ $tier_code ] ) ) {
			return null;
		}
		$sites  = unpack( 'n', substr( $payload, 2, 2 ) );
		$issued = unpack( 'N', substr( $payload, 4, 4 ) );
		$expiry = unpack( 'N', substr( $payload, 8, 4 ) );
		return array(
			'tier'       => self::$tiers[ $tier_code ],
			'sites'      => (int) $sites[1],
			'issued'     => (int) $issued[1],
			'expiry'     => (int) $expiry[1],
			'license_id' => bin2hex( substr( $payload, 12, 8 ) ),
		);
	}

	/**
	 * Current license status. Re-verifies the stored
	 * signature on every call; any inconsistency degrades
	 * to Free, never to a lockout.
	 *
	 * @return array<string,mixed> state, tier (effective),
	 *         licensed_tier, sites_limit (0 = unlimited),
	 *         expiry, issued, days_left, grace_days_left,
	 *         license_id, last4, activated_at, online_status,
	 *         online_checked_at.
	 */
	public function status() {
		$status = array(
			'state'             => 'free',
			'tier'              => 'free',
			'licensed_tier'     => 'free',
			'sites_limit'       => self::FREE_HUB_SITES,
			'expiry'            => 0,
			'issued'            => 0,
			'days_left'         => 0,
			'grace_days_left'   => 0,
			'license_id'        => '',
			'last4'             => '',
			'activated_at'      => 0,
			'online_status'     => '',
			'online_checked_at' => 0,
		);
		$record = get_option( self::OPTION_NAME, null );
		if ( ! is_array( $record ) || empty( $record['payload_enc'] ) ) {
			return $status;
		}
		$status['last4']             = isset( $record['last4'] ) ? (string) $record['last4'] : '';
		$status['activated_at']      = isset( $record['activated_at'] ) ? (int) $record['activated_at'] : 0;
		$status['online_status']     = isset( $record['online_status'] ) ? (string) $record['online_status'] : '';
		$status['online_checked_at'] = isset( $record['online_checked_at'] ) ? (int) $record['online_checked_at'] : 0;

		if ( ! self::sodium_available() ) {
			$status['state'] = 'unverifiable';
			return $status;
		}
		$raw = $this->decrypt_record( (string) $record['payload_enc'] );
		if ( '' === $raw || 84 !== strlen( $raw ) ) {
			$status['state'] = 'invalid';
			return $status;
		}
		$payload = self::verify_key( 'ABSS-' . self::base32_encode( $raw ), $this->public_b64 );
		if ( null === $payload ) {
			$status['state'] = 'invalid';
			return $status;
		}

		$status['licensed_tier'] = $payload['tier'];
		$status['expiry']        = $payload['expiry'];
		$status['issued']        = $payload['issued'];
		$status['license_id']    = $payload['license_id'];

		if ( 'revoked' === $status['online_status'] ) {
			$status['state'] = 'revoked';
			return $status;
		}

		$now = $this->now();
		if ( 0 === $payload['expiry'] || $now <= $payload['expiry'] ) {
			$status['state']     = 'active';
			$status['days_left'] = 0 === $payload['expiry']
				? 0 : (int) ceil( ( $payload['expiry'] - $now ) / DAY_IN_SECONDS );
		} elseif ( $now <= $payload['expiry'] + self::GRACE_SECONDS ) {
			$status['state']           = 'grace';
			$status['grace_days_left'] = (int) ceil(
				( $payload['expiry'] + self::GRACE_SECONDS - $now ) / DAY_IN_SECONDS
			);
		} else {
			$status['state'] = 'expired';
			return $status;
		}

		$status['tier']        = $payload['tier'];
		$status['sites_limit'] = 'free' === $payload['tier']
			? self::FREE_HUB_SITES : (int) $payload['sites'];
		return $status;
	}

	/**
	 * Effective tier: free|pro|agency.
	 *
	 * @return string
	 */
	public function tier() {
		return (string) $this->status()['tier'];
	}

	/**
	 * Hub sites this install may add in total.
	 * 0 means unlimited (within the technical cap).
	 *
	 * @return int
	 */
	public function hub_site_limit() {
		return (int) $this->status()['sites_limit'];
	}

	/**
	 * Whether another hub site may be added. Existing
	 * sites above the limit are grandfathered: this only
	 * gates ADDING, never existing pairings.
	 *
	 * @param int $current_count Currently paired sites.
	 * @return bool
	 */
	public function can_add_hub_site( $current_count ) {
		$limit = $this->hub_site_limit();
		return 0 === $limit || (int) $current_count < $limit;
	}

	/**
	 * Activate a license key.
	 *
	 * @param string $key Pasted key.
	 * @param string $ip  Request IP for rate limiting.
	 * @return array{ok:bool,error:string,status:array<string,mixed>}
	 */
	public function activate( $key, $ip = '' ) {
		$result = array(
			'ok'     => false,
			'error'  => '',
			'status' => $this->status(),
		);
		if ( $this->activation_rate_limited( $ip ) ) {
			$result['error'] = __( 'Too many license activation attempts. Wait an hour and try again, or contact support.', 'ab-security-shield' );
			return $result;
		}
		$this->record_activation_attempt( $ip );

		$normalized = self::normalize_key( $key );
		$payload    = self::verify_key( $normalized, $this->public_b64 );
		if ( null === $payload ) {
			$this->log_event( 'license_activation_failed', __( 'License activation failed: the key could not be verified.', 'ab-security-shield' ) );
			$result['error'] = sprintf(
				/* translators: %s: support email address. */
				__( 'That license key could not be verified. Check for typing errors, or contact %s.', 'ab-security-shield' ),
				self::contact_email()
			);
			return $result;
		}
		$raw = self::base32_decode( str_replace( '-', '', substr( $normalized, 5 ) ) );
		$enc = $this->encrypt_record( (string) $raw );
		if ( '' === $enc ) {
			$result['error'] = __( 'The license could not be stored securely on this server (encryption unavailable). No changes were made.', 'ab-security-shield' );
			return $result;
		}
		update_option(
			self::OPTION_NAME,
			array(
				'v'                 => 1,
				'key_hash'          => hash( 'sha256', $normalized ),
				'last4'             => substr( str_replace( '-', '', $normalized ), -4 ),
				'payload_enc'       => $enc,
				'activated_at'      => $this->now(),
				'online_status'     => '',
				'online_checked_at' => 0,
			),
			false
		);
		$this->log_event(
			'license_activated',
			sprintf(
				/* translators: 1: tier name, 2: license ID. */
				__( 'License activated: %1$s tier (license %2$s).', 'ab-security-shield' ),
				$payload['tier'],
				$payload['license_id']
			)
		);
		if ( (bool) Settings::get( 'license_online_enabled', false ) ) {
			$this->online_check();
		}
		$result['ok']     = true;
		$result['status'] = $this->status();
		return $result;
	}

	/**
	 * Remove the activated license (back to Free).
	 *
	 * @return void
	 */
	public function deactivate() {
		$status = $this->status();
		delete_option( self::OPTION_NAME );
		if ( 'free' !== $status['licensed_tier'] ) {
			$this->log_event(
				'license_deactivated',
				sprintf(
					/* translators: 1: tier name, 2: license ID. */
					__( 'License deactivated: %1$s tier (license %2$s). The site returns to Free limits; paired hub sites keep working.', 'ab-security-shield' ),
					$status['licensed_tier'],
					$status['license_id']
				)
			);
		}
	}

	/**
	 * Optional online status check against the owner's
	 * license server (off by default, admin-configured
	 * URL). The response must carry an Ed25519 signature
	 * from the same owner key; failures keep the offline
	 * status and never break anything.
	 *
	 * @return array{ok:bool,error:string}
	 */
	public function online_check() {
		$result = array(
			'ok'    => false,
			'error' => '',
		);
		if ( ! (bool) Settings::get( 'license_online_enabled', false ) ) {
			$result['error'] = __( 'Online license checking is switched off.', 'ab-security-shield' );
			return $result;
		}
		$record = get_option( self::OPTION_NAME, null );
		$status = $this->status();
		if ( ! is_array( $record ) || '' === $status['license_id'] ) {
			$result['error'] = __( 'No license is activated.', 'ab-security-shield' );
			return $result;
		}
		$url = (string) Settings::get( 'license_online_url', '' );
		if ( '' === $url || null !== WafRuleFeed::validate_url_syntax( $url )
			|| null !== ( new CentralManagement( $this->clock, $this->resolver ) )->validate_site_url( $url, false ) ) {
			$result['error'] = __( 'The license server URL is not a valid public HTTPS URL, so no request was sent.', 'ab-security-shield' );
			return $result;
		}
		$response = wp_remote_post(
			$url,
			array(
				'timeout'     => 10,
				'redirection' => 0,
				'headers'     => array( 'Content-Type' => 'application/json' ),
				'body'        => wp_json_encode(
					array(
						'license_id'     => $status['license_id'],
						'key_hash'       => isset( $record['key_hash'] ) ? (string) $record['key_hash'] : '',
						'site_url'       => home_url( '/' ),
						'plugin_version' => defined( 'ABSS_VERSION' ) ? ABSS_VERSION : '',
					)
				),
			)
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			$result['error'] = __( 'The license server could not be reached; the offline license status stays in force.', 'ab-security-shield' );
			return $result;
		}
		$decoded = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $decoded ) || ! isset( $decoded['payload'], $decoded['signature'] )
			|| ! is_array( $decoded['payload'] ) || ! is_string( $decoded['signature'] ) ) {
			$result['error'] = __( 'The license server response was not understood; the offline license status stays in force.', 'ab-security-shield' );
			return $result;
		}
		$payload = $decoded['payload'];
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decoding a signature for verification, not obfuscated code.
		$signature = base64_decode( $decoded['signature'], true );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decoding the embedded Ed25519 public key, not obfuscated code.
		$public    = base64_decode( null === $this->public_b64 ? self::PUBLIC_KEY_B64 : $this->public_b64, true );
		$canonical = self::canonical_online_payload( $payload );
		$valid     = false;
		if ( false !== $signature && false !== $public && self::sodium_available() ) {
			try {
				$valid = sodium_crypto_sign_verify_detached(
					$signature,
					"ABSS-LICENSE-ONLINE-v1\0" . $canonical,
					$public
				);
			} catch ( \Throwable $e ) {
				$valid = false;
			}
		}
		if ( ! $valid
			|| ! isset( $payload['license_id'], $payload['status'] )
			|| $payload['license_id'] !== $status['license_id']
			|| ! in_array( $payload['status'], array( 'active', 'revoked', 'expired' ), true ) ) {
			$result['error'] = __( 'The license server response could not be verified; the offline license status stays in force.', 'ab-security-shield' );
			return $result;
		}
		$record['online_status']     = 'active' === $payload['status'] ? '' : (string) $payload['status'];
		$record['online_checked_at'] = $this->now();
		update_option( self::OPTION_NAME, $record, false );
		$this->log_event(
			'license_online_checked',
			sprintf(
				/* translators: %s: online license status. */
				__( 'Online license check completed: %s.', 'ab-security-shield' ),
				(string) $payload['status']
			)
		);
		$result['ok'] = true;
		return $result;
	}

	/**
	 * Canonical JSON for online-response signing.
	 *
	 * @param array<string,mixed> $payload Response payload.
	 * @return string
	 */
	public static function canonical_online_payload( array $payload ) {
		ksort( $payload );
		return (string) wp_json_encode( $payload );
	}

	// ------------------------------------------------------------------
	// Admin handlers.
	// ------------------------------------------------------------------

	/**
	 * Handle license activation form.
	 *
	 * @return void
	 */
	public function handle_activate() {
		$this->authorize( 'abss_license_activate' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in authorize().
		$key = isset( $_POST['abss_license_key'] ) && is_string( $_POST['abss_license_key'] )
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- See above.
			? sanitize_text_field( wp_unslash( $_POST['abss_license_key'] ) ) : '';
		$ip     = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$result = $this->activate( $key, $ip );
		$this->redirect_with_status( $result['ok'] ? 'license-activated' : 'license-failed' );
	}

	/**
	 * Handle license deactivation form.
	 *
	 * @return void
	 */
	public function handle_deactivate() {
		$this->authorize( 'abss_license_deactivate' );
		$this->deactivate();
		$this->redirect_with_status( 'license-deactivated' );
	}

	/**
	 * Handle online recheck form.
	 *
	 * @return void
	 */
	public function handle_recheck() {
		$this->authorize( 'abss_license_recheck' );
		$result = $this->online_check();
		$this->redirect_with_status( $result['ok'] ? 'license-checked' : 'license-check-failed' );
	}

	/**
	 * Capability + nonce gate.
	 *
	 * @param string $nonce_action Nonce action name.
	 * @return void
	 */
	private function authorize( $nonce_action ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		check_admin_referer( $nonce_action );
	}

	/**
	 * Redirect back to Settings > License with a status flag.
	 *
	 * @param string $status Status flag.
	 * @return void
	 */
	private function redirect_with_status( $status ) {
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'        => 'ab-security-shield-settings',
					'tab'         => 'license',
					'abss-status' => $status,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	// ------------------------------------------------------------------
	// Internals.
	// ------------------------------------------------------------------

	/**
	 * Rate-limit bucket key for activation attempts.
	 *
	 * @param string $ip Request IP.
	 * @return string
	 */
	private function attempt_bucket( $ip ) {
		$user = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
		return 'abss_license_attempts_' . substr( hash( 'sha256', $user . '|' . (string) $ip ), 0, 16 );
	}

	/**
	 * Whether activation attempts are rate limited.
	 *
	 * @param string $ip Request IP.
	 * @return bool
	 */
	private function activation_rate_limited( $ip ) {
		if ( ! function_exists( 'get_transient' ) ) {
			return false;
		}
		return (int) get_transient( $this->attempt_bucket( $ip ) ) >= self::MAX_ATTEMPTS_PER_HOUR;
	}

	/**
	 * Record one activation attempt.
	 *
	 * @param string $ip Request IP.
	 * @return void
	 */
	private function record_activation_attempt( $ip ) {
		if ( ! function_exists( 'set_transient' ) ) {
			return;
		}
		$bucket = $this->attempt_bucket( $ip );
		$count  = function_exists( 'get_transient' ) ? (int) get_transient( $bucket ) : 0;
		set_transient( $bucket, $count + 1, HOUR_IN_SECONDS );
	}

	/**
	 * Encryption key derived from site salts.
	 *
	 * @return string Raw 32-byte key.
	 */
	private function encryption_key() {
		return hash( 'sha256', wp_salt( 'auth' ) . '|' . wp_salt( 'secure_auth' ) . '|abss-license', true );
	}

	/**
	 * Encrypt payload+signature for storage (AES-256-GCM).
	 *
	 * @param string $plain Raw payload+signature.
	 * @return string Hex iv|tag|ciphertext, '' on failure.
	 */
	private function encrypt_record( $plain ) {
		if ( ! function_exists( 'openssl_encrypt' ) ) {
			return '';
		}
		try {
			$iv = random_bytes( 12 );
		} catch ( \Throwable $e ) {
			return '';
		}
		$tag    = '';
		$cipher = openssl_encrypt( $plain, 'aes-256-gcm', $this->encryption_key(), OPENSSL_RAW_DATA, $iv, $tag );
		return false === $cipher ? '' : bin2hex( $iv . $tag . $cipher );
	}

	/**
	 * Decrypt a stored record.
	 *
	 * @param string $stored Hex value.
	 * @return string Raw payload+signature, '' on failure.
	 */
	private function decrypt_record( $stored ) {
		if ( '' === $stored || ! ctype_xdigit( $stored ) || ! function_exists( 'openssl_decrypt' ) ) {
			return '';
		}
		$raw = hex2bin( $stored );
		if ( false === $raw || strlen( $raw ) <= 28 ) {
			return '';
		}
		$plain = openssl_decrypt(
			substr( $raw, 28 ),
			'aes-256-gcm',
			$this->encryption_key(),
			OPENSSL_RAW_DATA,
			substr( $raw, 0, 12 ),
			substr( $raw, 12, 16 )
		);
		return false === $plain ? '' : $plain;
	}

	/**
	 * Crockford base32 encode (no padding).
	 *
	 * @param string $raw Raw bytes.
	 * @return string
	 */
	public static function base32_encode( $raw ) {
		$alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
		$bits     = 0;
		$value    = 0;
		$output   = '';
		$length   = strlen( $raw );
		for ( $i = 0; $i < $length; $i++ ) {
			$value = ( $value << 8 ) | ord( $raw[ $i ] );
			$bits += 8;
			while ( $bits >= 5 ) {
				$bits   -= 5;
				$output .= $alphabet[ ( $value >> $bits ) & 31 ];
			}
		}
		if ( $bits > 0 ) {
			$output .= $alphabet[ ( $value << ( 5 - $bits ) ) & 31 ];
		}
		return $output;
	}

	/**
	 * Crockford base32 decode (O/I/L tolerated).
	 *
	 * @param string $encoded Encoded text.
	 * @return string|null Raw bytes, null on bad input.
	 */
	public static function base32_decode( $encoded ) {
		$alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
		$encoded  = strtr(
			strtoupper( (string) $encoded ),
			array(
				'O' => '0',
				'I' => '1',
				'L' => '1',
			)
		);
		$bits     = 0;
		$value    = 0;
		$output   = '';
		$length   = strlen( $encoded );
		for ( $i = 0; $i < $length; $i++ ) {
			$pos = strpos( $alphabet, $encoded[ $i ] );
			if ( false === $pos ) {
				return null;
			}
			$value = ( $value << 5 ) | $pos;
			$bits += 5;
			if ( $bits >= 8 ) {
				$bits   -= 8;
				$output .= chr( ( $value >> $bits ) & 255 );
			}
		}
		return $output;
	}

	/**
	 * Log an activity event (never the key itself).
	 *
	 * @param string $event_type  Event type key.
	 * @param string $description Description.
	 * @return void
	 */
	private function log_event( $event_type, $description ) {
		try {
			( new ActivityLog( $this->clock ) )->log( $event_type, $description );
		} catch ( \Throwable $e ) {
			// Logging must never break licensing.
			return;
		}
	}

	/**
	 * Current time.
	 *
	 * @return int
	 */
	private function now() {
		return null !== $this->clock ? (int) call_user_func( $this->clock ) : time();
	}
}
