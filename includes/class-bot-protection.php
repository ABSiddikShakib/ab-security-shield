<?php
/**
 * Bot protection / CAPTCHA for public forms.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * Layered, risk-based bot protection for the public forms a
 * bot actually attacks: login, registration, lost password,
 * comments and classic WooCommerce checkout / my-account.
 *
 * Layers (each toggleable, all fail-safe):
 * - Honeypot: a hidden field with a per-site field name.
 *   Humans never see or fill it; a filled honeypot from an
 *   anonymous visitor is a hard block in block mode.
 * - Timing: a signed (HMAC) form-issued timestamp. A
 *   submission faster than the configured minimum, a stale
 *   token (cached page) or an invalid/missing token are
 *   risk signals, never a hard block on their own, so slow
 *   humans and full-page caches cannot lock anyone out.
 * - Proof-of-JS: an inline script fills a hidden field with
 *   a per-site token. Absence is only a risk signal: no-JS
 *   and assistive-technology users fall back to the CAPTCHA
 *   instead of being blocked. This is a speed bump, not
 *   fingerprinting, and no data leaves the site for it.
 * - User-agent heuristics: known scanner/tool user agents,
 *   headless-browser markers and an empty user agent on a
 *   form POST are risk signals (scanner user agents can
 *   optionally hard-block). The list is bounded and below.
 *
 * Risk signals add up; at the configured threshold (or
 * after repeated login failures, or when "always" is on)
 * a CAPTCHA is required. The CAPTCHA provider is the
 * built-in accessible arithmetic question by default (no
 * external service), or Cloudflare Turnstile, hCaptcha,
 * reCAPTCHA v2 checkbox or reCAPTCHA v3 score when the
 * owner configures keys. Provider verification is
 * server-side against the provider's fixed siteverify
 * endpoint. On a provider outage the default is fail-open
 * (allow + log) so a third-party outage cannot lock every
 * customer out; fail-closed is available and documented.
 * If an external provider is selected but its keys are
 * missing, the built-in question is used instead of
 * locking the form. The provider secret is never logged
 * or exported.
 *
 * Honest limits: this inspects form submissions that reach
 * WordPress. It does not challenge the WooCommerce Store
 * API / block checkout (there is no form field to render
 * into), Elementor Pro form widgets (no clean public hook
 * to render + verify inside their AJAX submission), or
 * REST user registration. Determined bots with real
 * browsers and CAPTCHA-solving services can still pass;
 * this raises cost, it does not prove humanity.
 *
 * Administrators and allowlisted IPs are exempt. Logged-in
 * non-administrators get risk scoring but no honeypot hard
 * block (autofill extensions exist). Monitor mode logs
 * would-blocks and allows everything.
 *
 * Emergency bypass: define ABSS_DISABLE_BOT_PROTECTION as
 * true in wp-config.php and this module registers no hooks.
 */

use WP_Error;

/**
 * Risk-based bot protection and CAPTCHA for public forms.
 */
class BotProtection {

	/**
	 * Option storing daily bot-protection counters.
	 */
	const STATS_OPTION = 'abss_bot_stats';

	/**
	 * Built-in arithmetic challenge lifetime in seconds.
	 */
	const CAPTCHA_TTL = 600;

	/**
	 * Timing tokens older than this are "stale" (risk only).
	 */
	const TIMING_MAX_AGE = 43200;

	/**
	 * How long a risk escalation keeps the CAPTCHA visible
	 * for an IP + form after a blocked attempt.
	 */
	const ESCALATION_TTL = 900;

	/**
	 * Provider verification timeout in seconds.
	 */
	const VERIFY_TIMEOUT = 5;

	/**
	 * Maximum accepted provider token length.
	 */
	const MAX_TOKEN_LENGTH = 4096;

	/**
	 * Known scanner / attack-tool user-agent substrings
	 * (lowercase). Bounded on purpose: these are tools whose
	 * user agent on a public form POST is never a customer.
	 * Generic HTTP libraries (curl, python-requests) are
	 * included because they cannot render the form; they are
	 * risk signals only unless the owner opts into blocking.
	 *
	 * @var string[]
	 */
	const SCANNER_UA_MARKERS = array(
		'sqlmap',
		'nikto',
		'nmap',
		'masscan',
		'zgrab',
		'hydra',
		'dirbuster',
		'gobuster',
		'wfuzz',
		'nuclei',
		'wpscan',
		'nessus',
		'openvas',
		'acunetix',
		'curl/',
		'wget/',
		'python-requests',
		'python-urllib',
		'go-http-client',
		'libwww-perl',
		'scrapy',
	);

	/**
	 * Headless-browser user-agent markers (lowercase).
	 *
	 * @var string[]
	 */
	const HEADLESS_UA_MARKERS = array(
		'headlesschrome',
		'headless chrome',
		'phantomjs',
		'selenium',
		'puppeteer',
		'playwright',
	);

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Per-request verified-form cache, so two hooks for the
	 * same submission (core + WooCommerce registration)
	 * never consume a single-use CAPTCHA token twice.
	 *
	 * @var array<string,array<string,mixed>>
	 */
	private $decisions = array();

	/**
	 * Provider scripts already enqueued this request.
	 *
	 * @var array<string,bool>
	 */
	private static $scripts_enqueued = array();

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock Optional clock for tests.
	 */
	public function __construct( $clock = null ) {
		$this->clock = $clock;
	}

	/**
	 * Whether the emergency bypass constant is set.
	 *
	 * @return bool
	 */
	public static function is_bypassed() {
		return defined( 'ABSS_DISABLE_BOT_PROTECTION' ) && ABSS_DISABLE_BOT_PROTECTION;
	}

	/**
	 * Whether bot protection is switched on.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return ! self::is_bypassed() && (bool) Settings::get( 'bot_protection_enabled', true );
	}

	/**
	 * Register form render + verification hooks.
	 *
	 * @return void
	 */
	public function register() {
		if ( self::is_bypassed() ) {
			return;
		}

		// Login (core + WooCommerce my-account / checkout login).
		// CAPTCHA layer: after 2FA (10) and passkey (20).
		add_action( 'login_form', array( $this, 'render_login_fields' ), 30 );
		add_action( 'woocommerce_login_form', array( $this, 'render_login_fields' ), 30 );
		// Priority 29: after IP blocking (25), before login
		// lockout counting (30) and two-factor (50). A bot
		// block is not a countable credential failure.
		add_filter( 'authenticate', array( $this, 'check_login' ), 29, 3 );

		// Registration (core + WooCommerce).
		add_action( 'register_form', array( $this, 'render_register_fields' ) );
		add_action( 'woocommerce_register_form', array( $this, 'render_register_fields' ) );
		add_filter( 'registration_errors', array( $this, 'check_registration' ), 10, 3 );
		add_action( 'woocommerce_register_post', array( $this, 'check_woo_registration' ), 10, 3 );

		// Lost password.
		add_action( 'lostpassword_form', array( $this, 'render_lostpassword_fields' ) );
		add_action( 'lostpassword_post', array( $this, 'check_lostpassword' ), 10, 2 );

		// Comments (both logged-out and logged-in field hooks;
		// the render guard prevents duplicates).
		add_action( 'comment_form_after_fields', array( $this, 'render_comment_fields' ) );
		add_action( 'comment_form_logged_in_after', array( $this, 'render_comment_fields' ) );
		add_filter( 'pre_comment_approved', array( $this, 'check_comment' ), 10, 2 );

		// Classic WooCommerce checkout. The Store API / block
		// checkout has no form to challenge; see file header.
		add_action( 'woocommerce_review_order_before_submit', array( $this, 'render_checkout_fields' ) );
		add_action( 'woocommerce_checkout_process', array( $this, 'check_checkout' ) );
	}

	/**
	 * Forms this module knows, mapped to their toggle.
	 *
	 * @return array<string,string>
	 */
	public static function form_toggles() {
		return array(
			'login'        => 'bot_protect_login',
			'register'     => 'bot_protect_registration',
			'lostpassword' => 'bot_protect_lost_password',
			'comment'      => 'bot_protect_comments',
			'checkout'     => 'bot_protect_checkout',
		);
	}

	/**
	 * Whether a form is covered by the current settings.
	 * The WooCommerce my-account login/register forms share
	 * the login/registration enforcement; their toggle
	 * controls whether fields render there.
	 *
	 * @param string $form Form key.
	 * @return bool
	 */
	public function form_covered( $form ) {
		$toggles = self::form_toggles();
		if ( ! isset( $toggles[ $form ] ) ) {
			return false;
		}
		return (bool) Settings::get( $toggles[ $form ], true );
	}

	/**
	 * Per-site honeypot field name. Derived from the site
	 * salts so it differs per site and is not a known
	 * constant bots can pre-skip; stable for the site so
	 * cached forms keep working.
	 *
	 * @return string
	 */
	public static function honeypot_field_name() {
		return 'abss_hp_' . substr( hash_hmac( 'sha256', 'abss-honeypot-field', wp_salt( 'auth' ) ), 0, 10 );
	}

	/**
	 * Signed timing token for a form render.
	 *
	 * @param string   $form   Form key.
	 * @param int|null $issued Issue time (defaults to now).
	 * @return string "issued.signature"
	 */
	public function timing_token( $form, $issued = null ) {
		$issued = null === $issued ? $this->now() : (int) $issued;
		return $issued . '.' . hash_hmac( 'sha256', 'abss-timing|' . $form . '|' . $issued, wp_salt( 'auth' ) );
	}

	/**
	 * Verify a timing token.
	 *
	 * @param string $form  Form key.
	 * @param string $token Submitted token.
	 * @return string ok|too_fast|stale|invalid|missing
	 */
	public function verify_timing( $form, $token ) {
		if ( '' === (string) $token ) {
			return 'missing';
		}
		$parts = explode( '.', (string) $token, 2 );
		if ( 2 !== count( $parts ) || ! ctype_digit( $parts[0] ) ) {
			return 'invalid';
		}
		$issued   = (int) $parts[0];
		$expected = hash_hmac( 'sha256', 'abss-timing|' . $form . '|' . $issued, wp_salt( 'auth' ) );
		if ( ! hash_equals( $expected, (string) $parts[1] ) ) {
			return 'invalid';
		}
		$age = $this->now() - $issued;
		if ( $age < 0 ) {
			return 'invalid';
		}
		$min = max( 0, min( 30, (int) Settings::get( 'bot_timing_min_seconds', 2 ) ) );
		if ( $age < $min ) {
			return 'too_fast';
		}
		if ( $age > self::TIMING_MAX_AGE ) {
			return 'stale';
		}
		return 'ok';
	}

	/**
	 * Proof-of-JS token for a form. Rotates daily; the
	 * previous day is accepted so cached pages and midnight
	 * boundaries do not penalise real visitors.
	 *
	 * @param string   $form      Form key.
	 * @param int|null $timestamp Token time (defaults to now).
	 * @return string
	 */
	public function js_token( $form, $timestamp = null ) {
		$timestamp = null === $timestamp ? $this->now() : (int) $timestamp;
		return hash_hmac( 'sha256', 'abss-js|' . $form . '|' . gmdate( 'Y-m-d', $timestamp ), wp_salt( 'auth' ) );
	}

	/**
	 * Whether a submitted proof-of-JS token is valid.
	 *
	 * @param string $form  Form key.
	 * @param string $token Submitted token.
	 * @return bool
	 */
	public function verify_js( $form, $token ) {
		if ( '' === (string) $token ) {
			return false;
		}
		return hash_equals( $this->js_token( $form ), (string) $token )
			|| hash_equals( $this->js_token( $form, $this->now() - DAY_IN_SECONDS ), (string) $token );
	}

	/**
	 * User-agent risk signals for a form POST.
	 *
	 * @param string $user_agent Raw user agent.
	 * @return string[] Signal keys: empty_ua|scanner_ua|headless_ua.
	 */
	public static function ua_signals( $user_agent ) {
		$ua = strtolower( trim( (string) $user_agent ) );
		if ( '' === $ua ) {
			return array( 'empty_ua' );
		}
		$signals = array();
		foreach ( self::HEADLESS_UA_MARKERS as $marker ) {
			if ( false !== strpos( $ua, $marker ) ) {
				$signals[] = 'headless_ua';
				break;
			}
		}
		foreach ( self::SCANNER_UA_MARKERS as $marker ) {
			if ( false !== strpos( $ua, $marker ) ) {
				$signals[] = 'scanner_ua';
				break;
			}
		}
		return $signals;
	}

	/**
	 * The CAPTCHA provider that will actually be used. An
	 * external provider without both keys falls back to the
	 * built-in question so a half-configured provider can
	 * never lock a form.
	 *
	 * @return string builtin|turnstile|hcaptcha|recaptcha_v2|recaptcha_v3
	 */
	public function effective_provider() {
		$provider = (string) Settings::get( 'bot_captcha_provider', 'builtin' );
		if ( 'builtin' === $provider ) {
			return 'builtin';
		}
		return $this->provider_configured( $provider ) ? $provider : 'builtin';
	}

	/**
	 * Whether an external provider has both keys saved.
	 *
	 * @param string $provider Provider key.
	 * @return bool
	 */
	public function provider_configured( $provider ) {
		if ( 'builtin' === $provider ) {
			return true;
		}
		return '' !== trim( (string) Settings::get( 'bot_captcha_site_key', '' ) )
			&& '' !== trim( (string) Settings::get( 'bot_captcha_secret_key', '' ) );
	}

	/**
	 * Fixed siteverify endpoint per provider. Never
	 * user-configurable, so there is no SSRF surface.
	 *
	 * @param string $provider Provider key.
	 * @return string Endpoint URL, or empty for built-in.
	 */
	public static function provider_endpoint( $provider ) {
		// phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Fixed CAPTCHA provider siteverify endpoints (server-side verification API, not offloaded assets); only contacted when the owner selects and configures that provider. Disclosed in readme External services.
		$endpoints = array(
			'turnstile'    => 'https://challenges.cloudflare.com/turnstile/v0/siteverify',
			'hcaptcha'     => 'https://api.hcaptcha.com/siteverify',
			'recaptcha_v2' => 'https://www.google.com/recaptcha/api/siteverify',
			'recaptcha_v3' => 'https://www.google.com/recaptcha/api/siteverify',
		);
		// phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent
		return isset( $endpoints[ $provider ] ) ? $endpoints[ $provider ] : '';
	}

	/**
	 * POST field carrying the provider token.
	 *
	 * @param string $provider Provider key.
	 * @return string
	 */
	public static function provider_token_field( $provider ) {
		$fields = array(
			'turnstile'    => 'cf-turnstile-response',
			'hcaptcha'     => 'h-captcha-response',
			'recaptcha_v2' => 'g-recaptcha-response',
			'recaptcha_v3' => 'abss_recaptcha_token',
		);
		return isset( $fields[ $provider ] ) ? $fields[ $provider ] : '';
	}

	/**
	 * Verify a provider token server-side.
	 *
	 * @param string $provider Provider key.
	 * @param string $token    Submitted token.
	 * @param string $ip       Visitor IP.
	 * @param string $form     Form key (reCAPTCHA v3 action).
	 * @return array{status:string,reason:string,score:float|null}
	 *               status: pass|fail|error. "error" means the
	 *               provider could not give a verdict (network,
	 *               HTTP, malformed reply, bad secret) and the
	 *               fail-open/closed setting decides.
	 */
	public function verify_provider_token( $provider, $token, $ip, $form ) {
		$endpoint = self::provider_endpoint( $provider );
		$secret   = (string) Settings::get( 'bot_captcha_secret_key', '' );
		if ( '' === $endpoint || '' === $secret ) {
			return array(
				'status' => 'error',
				'reason' => 'not_configured',
				'score'  => null,
			);
		}
		if ( '' === (string) $token || strlen( (string) $token ) > self::MAX_TOKEN_LENGTH ) {
			return array(
				'status' => 'fail',
				'reason' => 'missing_token',
				'score'  => null,
			);
		}
		if ( ! function_exists( 'wp_remote_post' ) ) {
			return array(
				'status' => 'error',
				'reason' => 'http_unavailable',
				'score'  => null,
			);
		}

		$body = array(
			'secret'   => $secret,
			'response' => (string) $token,
		);
		if ( '' !== (string) $ip ) {
			$body['remoteip'] = (string) $ip;
		}
		if ( 'hcaptcha' === $provider ) {
			// hCaptcha recommends sending the sitekey so a
			// token solved for another widget is refused.
			$body['sitekey'] = (string) Settings::get( 'bot_captcha_site_key', '' );
		}

		$response = wp_remote_post(
			$endpoint,
			array(
				'timeout'             => self::VERIFY_TIMEOUT,
				'redirection'         => 0,
				'sslverify'           => true,
				'reject_unsafe_urls'  => true,
				'limit_response_size' => 65536,
				'headers'             => array( 'Content-Type' => 'application/x-www-form-urlencoded' ),
				'body'                => $body,
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'status' => 'error',
				'reason' => 'network_error',
				'score'  => null,
			);
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $code ) {
			return array(
				'status' => 'error',
				'reason' => 'http_' . $code,
				'score'  => null,
			);
		}
		$data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $data ) || ! isset( $data['success'] ) ) {
			return array(
				'status' => 'error',
				'reason' => 'malformed_response',
				'score'  => null,
			);
		}

		$error_codes = isset( $data['error-codes'] ) && is_array( $data['error-codes'] )
			? array_map( 'strval', $data['error-codes'] ) : array();
		// A bad/missing secret is a configuration error, not
		// a bot verdict: surface it via the error path so the
		// fail-open default + log make it visible instead of
		// silently blocking every visitor.
		foreach ( $error_codes as $error_code ) {
			if ( in_array( $error_code, array( 'missing-input-secret', 'invalid-input-secret', 'bad-request' ), true ) ) {
				return array(
					'status' => 'error',
					'reason' => $error_code,
					'score'  => null,
				);
			}
		}

		if ( true !== $data['success'] ) {
			return array(
				'status' => 'fail',
				'reason' => ! empty( $error_codes ) ? $error_codes[0] : 'provider_rejected',
				'score'  => null,
			);
		}

		if ( 'recaptcha_v3' === $provider ) {
			$score = isset( $data['score'] ) && is_numeric( $data['score'] ) ? (float) $data['score'] : null;
			if ( null === $score ) {
				return array(
					'status' => 'error',
					'reason' => 'missing_score',
					'score'  => null,
				);
			}
			$action = isset( $data['action'] ) ? (string) $data['action'] : '';
			if ( 'abss_' . $form !== $action ) {
				return array(
					'status' => 'fail',
					'reason' => 'action_mismatch',
					'score'  => $score,
				);
			}
			$threshold = max( 0, min( 100, (int) Settings::get( 'bot_recaptcha_v3_threshold', 50 ) ) ) / 100;
			if ( $score < $threshold ) {
				return array(
					'status' => 'fail',
					'reason' => 'low_score',
					'score'  => $score,
				);
			}
			return array(
				'status' => 'pass',
				'reason' => 'ok',
				'score'  => $score,
			);
		}

		return array(
			'status' => 'pass',
			'reason' => 'ok',
			'score'  => null,
		);
	}

	/**
	 * Assess one form submission from explicit inputs.
	 * Pure decision logic (no CAPTCHA verification, no
	 * logging) so it is directly unit-testable.
	 *
	 * @param string              $form      Form key.
	 * @param array<string,mixed> $post      Submitted fields.
	 * @param string              $ua        User agent.
	 * @param bool                $logged_in Whether a user is logged in.
	 * @return array{score:int,signals:string[],hard_block:bool,captcha_required:bool}
	 */
	public function assess( $form, array $post, $ua, $logged_in = false ) {
		$score      = 0;
		$signals    = array();
		$hard_block = false;

		if ( (bool) Settings::get( 'bot_honeypot_enabled', true ) ) {
			$honeypot = isset( $post[ self::honeypot_field_name() ] )
				? trim( (string) $post[ self::honeypot_field_name() ] ) : '';
			// Legacy fixed-name honeypot from the pre-2.3.1
			// login CAPTCHA, still honoured if a cached form
			// or another integration submits it.
			$legacy = isset( $post['abss_website'] ) ? trim( (string) $post['abss_website'] ) : '';
			if ( '' !== $honeypot || '' !== $legacy ) {
				$signals[] = 'honeypot';
				if ( $logged_in ) {
					$score += 3;
				} else {
					$hard_block = true;
					$score     += 10;
				}
			}
		}

		if ( (bool) Settings::get( 'bot_timing_enabled', true ) ) {
			$timing = $this->verify_timing( $form, isset( $post['abss_bot_timing'] ) ? (string) $post['abss_bot_timing'] : '' );
			if ( 'too_fast' === $timing ) {
				$signals[] = 'too_fast';
				$score    += 2;
			} elseif ( 'ok' !== $timing ) {
				$signals[] = 'timing_' . $timing;
				++$score;
			}
		}

		if ( (bool) Settings::get( 'bot_js_challenge_enabled', true )
			&& ! $this->verify_js( $form, isset( $post['abss_bot_js'] ) ? (string) $post['abss_bot_js'] : '' ) ) {
			$signals[] = 'no_js';
			++$score;
		}

		if ( (bool) Settings::get( 'bot_ua_heuristics_enabled', true ) ) {
			foreach ( self::ua_signals( $ua ) as $signal ) {
				$signals[] = $signal;
				$score    += 2;
				if ( 'scanner_ua' === $signal
					&& (bool) Settings::get( 'bot_block_scanner_ua', false )
					&& ! $logged_in ) {
					$hard_block = true;
				}
			}
		}

		$threshold = max( 1, min( 10, (int) Settings::get( 'bot_risk_threshold', 3 ) ) );

		return array(
			'score'            => $score,
			'signals'          => $signals,
			'hard_block'       => $hard_block,
			'captcha_required' => $score >= $threshold
				|| (bool) Settings::get( 'bot_captcha_always', false ),
		);
	}

	/**
	 * Evaluate the current request's submission for a form:
	 * assess, verify the CAPTCHA when required, log + count
	 * blocks, honour monitor mode and fail-open/closed.
	 *
	 * @param string $form     Form key.
	 * @param string $username Submitted username (login only).
	 * @return array{allowed:bool,error_code:string,message:string,signals:string[]}
	 */
	public function evaluate_submission( $form, $username = '' ) {
		$allow = array(
			'allowed'    => true,
			'error_code' => '',
			'message'    => '',
			'signals'    => array(),
		);

		if ( ! $this->is_enabled() || ! $this->form_covered( $form ) ) {
			return $allow;
		}
		if ( isset( $this->decisions[ $form ] ) ) {
			return $this->decisions[ $form ];
		}

		$ip = LoginProtection::current_ip();
		if ( '' !== $ip && ( new LoginProtection() )->is_allowlisted( $ip ) ) {
			return $allow;
		}
		if ( $this->current_user_is_admin() ) {
			return $allow;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Public forms are core/WooCommerce-owned; bot fields are verified here, form nonces by their owners.
		$post = array();
		foreach ( array( self::honeypot_field_name(), 'abss_website', 'abss_bot_timing', 'abss_bot_js' ) as $field ) {
			$post[ $field ] = isset( $_POST[ $field ] ) && is_string( $_POST[ $field ] )
				? sanitize_text_field( wp_unslash( $_POST[ $field ] ) ) : '';
		}
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] )
			? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		$assessment = $this->assess( $form, $post, $ua, $this->current_user_logged_in() );

		$captcha_required = $assessment['captcha_required']
			|| $this->is_escalated( $form, $ip )
			|| ( 'login' === $form && ( new LoginProtection() )->captcha_required( $ip, $username ) );

		$decision            = $allow;
		$decision['signals'] = $assessment['signals'];

		if ( $assessment['hard_block'] ) {
			$decision = $this->block_decision( $form, $ip, $assessment['signals'], 'bot_blocked' );
		} elseif ( $captcha_required ) {
			$verdict = $this->verify_captcha( $form, $ip );
			if ( 'pass' === $verdict['status'] ) {
				$this->clear_escalation( $form, $ip );
				$decision            = $allow;
				$decision['signals'] = $assessment['signals'];
			} elseif ( 'error' === $verdict['status'] ) {
				$this->log_event(
					'bot_captcha_error',
					sprintf(
						/* translators: 1: form key, 2: provider key, 3: error reason. */
						__( 'Bot protection CAPTCHA provider error on the %1$s form (%2$s: %3$s).', 'ab-security-shield' ),
						$form,
						$this->effective_provider(),
						$verdict['reason']
					),
					$ip
				);
				$this->record_stat( 'provider_errors' );
				if ( (bool) Settings::get( 'bot_captcha_fail_open', true ) ) {
					$decision            = $allow;
					$decision['signals'] = $assessment['signals'];
				} else {
					$decision = $this->block_decision( $form, $ip, $assessment['signals'], 'bot_blocked', true );
				}
			} else {
				$this->record_stat( 'captcha_failed' );
				$decision = $this->block_decision( $form, $ip, $assessment['signals'], 'bot_blocked', true );
			}
		}

		$this->decisions[ $form ] = $decision;
		return $decision;
	}

	/**
	 * Build a block (or monitor-mode allow) decision, with
	 * logging, stats and CAPTCHA escalation so the
	 * re-rendered form shows the challenge.
	 *
	 * @param string   $form       Form key.
	 * @param string   $ip         Visitor IP.
	 * @param string[] $signals    Risk signals.
	 * @param string   $event_type Activity event type.
	 * @param bool     $escalate   Keep CAPTCHA visible next render.
	 * @return array{allowed:bool,error_code:string,message:string,signals:string[]}
	 */
	private function block_decision( $form, $ip, array $signals, $event_type, $escalate = false ) {
		$monitor = 'monitor' === (string) Settings::get( 'bot_mode', 'monitor' );

		if ( $escalate ) {
			$this->escalate( $form, $ip );
		}

		$this->log_event(
			$monitor ? 'bot_monitored' : $event_type,
			sprintf(
				/* translators: 1: form key, 2: comma-separated signal keys, 3: monitored or blocked. */
				__( 'Bot protection %3$s a %1$s form submission (signals: %2$s).', 'ab-security-shield' ),
				$form,
				implode( ', ', $signals ) ? implode( ', ', $signals ) : 'captcha',
				$monitor ? __( 'monitored (allowed)', 'ab-security-shield' ) : __( 'blocked', 'ab-security-shield' )
			),
			$ip
		);
		$this->record_stat( $monitor ? 'monitored' : 'blocked' );

		if ( $monitor ) {
			return array(
				'allowed'    => true,
				'error_code' => '',
				'message'    => '',
				'signals'    => $signals,
			);
		}

		return array(
			'allowed'    => false,
			'error_code' => 'abss_bot_blocked',
			'message'    => __( 'Your submission could not be verified. Please reload the page, complete the security check if one is shown, and try again.', 'ab-security-shield' ),
			'signals'    => $signals,
		);
	}

	/**
	 * Verify the submitted CAPTCHA (built-in or provider).
	 *
	 * @param string $form Form key.
	 * @param string $ip   Visitor IP.
	 * @return array{status:string,reason:string,score:float|null}
	 */
	public function verify_captcha( $form, $ip ) {
		$provider = $this->effective_provider();

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Public form; the CAPTCHA token itself is verified here / by the provider.
		if ( 'builtin' === $provider ) {
			$answer    = isset( $_POST['abss_captcha_answer'] ) && is_string( $_POST['abss_captcha_answer'] )
				? sanitize_text_field( wp_unslash( $_POST['abss_captcha_answer'] ) ) : '';
			$token     = isset( $_POST['abss_captcha_token'] ) && is_string( $_POST['abss_captcha_token'] )
				? sanitize_text_field( wp_unslash( $_POST['abss_captcha_token'] ) ) : '';
			$signature = isset( $_POST['abss_captcha_signature'] ) && is_string( $_POST['abss_captcha_signature'] )
				? sanitize_text_field( wp_unslash( $_POST['abss_captcha_signature'] ) ) : '';
			// phpcs:enable WordPress.Security.NonceVerification.Missing
			return array(
				'status' => $this->verify_builtin_captcha( $form, $ip, $answer, $token, $signature ) ? 'pass' : 'fail',
				'reason' => 'builtin',
				'score'  => null,
			);
		}

		$field = self::provider_token_field( $provider );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Public form; token verified by the provider.
		$token = isset( $_POST[ $field ] ) && is_string( $_POST[ $field ] )
			? sanitize_text_field( wp_unslash( $_POST[ $field ] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		return $this->verify_provider_token( $provider, $token, $ip, $form );
	}

	/**
	 * Verify a built-in arithmetic answer. Single-use: the
	 * challenge is consumed on any attempt.
	 *
	 * @param string $form      Form key.
	 * @param string $ip        Visitor IP the challenge was issued to.
	 * @param string $answer    Submitted answer.
	 * @param string $token     Challenge token.
	 * @param string $signature Token signature.
	 * @return bool
	 */
	public function verify_builtin_captcha( $form, $ip, $answer, $token, $signature ) {
		if ( '' === (string) $token || '' === trim( (string) $answer )
			|| ! hash_equals( $this->captcha_signature( $token ), (string) $signature ) ) {
			return false;
		}
		$key    = 'abss_captcha_' . hash( 'sha256', (string) $token );
		$stored = get_transient( $key );
		// Consume single-use, whatever happens next.
		set_transient( $key, '', 1 );
		delete_transient( $key );
		if ( ! is_string( $stored ) || '' === $stored ) {
			return false;
		}
		$expected = hash_hmac(
			'sha256',
			trim( (string) $answer ) . '|' . (string) $ip . '|' . $form,
			wp_salt( 'auth' ) . '|abss-captcha'
		);
		return hash_equals( $stored, $expected );
	}

	/**
	 * Signature binding a built-in challenge token to this site.
	 *
	 * @param string $token Challenge token.
	 * @return string
	 */
	private function captcha_signature( $token ) {
		return hash_hmac( 'sha256', (string) $token, wp_salt( 'auth' ) . '|abss-captcha-token' );
	}

	/**
	 * Whether the CAPTCHA should be visible on a form render:
	 * always-on, escalated for this IP, or (login) repeated
	 * failures. Risk at submit time can also require it;
	 * then the blocked attempt escalates so the re-rendered
	 * form shows it.
	 *
	 * @param string $form     Form key.
	 * @param string $ip       Visitor IP.
	 * @param string $username Submitted username (login re-render).
	 * @return bool
	 */
	public function captcha_visible( $form, $ip, $username = '' ) {
		if ( (bool) Settings::get( 'bot_captcha_always', false ) ) {
			return true;
		}
		if ( $this->is_escalated( $form, $ip ) ) {
			return true;
		}
		return 'login' === $form && '' !== (string) $ip
			&& ( new LoginProtection() )->captcha_required( $ip, $username );
	}

	/**
	 * Escalation transient key for an IP + form.
	 *
	 * @param string $form Form key.
	 * @param string $ip   Visitor IP.
	 * @return string
	 */
	private function escalation_key( $form, $ip ) {
		return 'abss_bot_esc_' . hash( 'sha256', $form . '|' . (string) $ip );
	}

	/**
	 * Whether this IP + form is escalated to CAPTCHA.
	 *
	 * @param string $form Form key.
	 * @param string $ip   Visitor IP.
	 * @return bool
	 */
	public function is_escalated( $form, $ip ) {
		return '' !== (string) $ip && false !== get_transient( $this->escalation_key( $form, $ip ) );
	}

	/**
	 * Escalate an IP + form to CAPTCHA for a short window.
	 *
	 * @param string $form Form key.
	 * @param string $ip   Visitor IP.
	 * @return void
	 */
	private function escalate( $form, $ip ) {
		if ( '' !== (string) $ip ) {
			set_transient( $this->escalation_key( $form, $ip ), 1, self::ESCALATION_TTL );
		}
	}

	/**
	 * Clear an escalation after a passed CAPTCHA.
	 *
	 * @param string $form Form key.
	 * @param string $ip   Visitor IP.
	 * @return void
	 */
	private function clear_escalation( $form, $ip ) {
		if ( '' !== (string) $ip ) {
			delete_transient( $this->escalation_key( $form, $ip ) );
		}
	}

	/**
	 * Render bot-protection fields for a form: honeypot,
	 * timing token, proof-of-JS field + inline script, and
	 * the CAPTCHA when it should be visible.
	 *
	 * @param string $form Form key.
	 * @return void
	 */
	public function render_fields( $form ) {
		if ( ! $this->is_enabled() || ! $this->form_covered( $form ) ) {
			return;
		}
		$ip = LoginProtection::current_ip();
		if ( '' !== $ip && ( new LoginProtection() )->is_allowlisted( $ip ) ) {
			return;
		}
		if ( $this->current_user_is_admin() ) {
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Reading the submitted username to decide CAPTCHA visibility on re-render; never output.
		$username = isset( $_POST['log'] ) && is_string( $_POST['log'] )
			? sanitize_text_field( wp_unslash( $_POST['log'] ) ) : '';
		if ( '' === $username ) {
			$username = isset( $_POST['username'] ) && is_string( $_POST['username'] )
				? sanitize_text_field( wp_unslash( $_POST['username'] ) ) : '';
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( (bool) Settings::get( 'bot_honeypot_enabled', true ) ) {
			$field = self::honeypot_field_name();
			?>
			<p style="position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden;" aria-hidden="true">
				<label for="<?php echo esc_attr( $field ); ?>"><?php echo esc_html__( 'Leave this field empty', 'ab-security-shield' ); ?></label>
				<input type="text" name="<?php echo esc_attr( $field ); ?>" id="<?php echo esc_attr( $field ); ?>" autocomplete="off" tabindex="-1" value="" />
			</p>
			<?php
		}

		if ( (bool) Settings::get( 'bot_timing_enabled', true ) ) {
			?>
			<input type="hidden" name="abss_bot_timing" value="<?php echo esc_attr( $this->timing_token( $form ) ); ?>" />
			<?php
		}

		if ( (bool) Settings::get( 'bot_js_challenge_enabled', true ) ) {
			$js_id = 'abss-bot-js-' . $form;
			?>
			<input type="hidden" name="abss_bot_js" id="<?php echo esc_attr( $js_id ); ?>" value="" />
			<?php
			$script = 'document.getElementById(' . wp_json_encode( $js_id ) . ').value=' . wp_json_encode( $this->js_token( $form ) ) . ';';
			if ( function_exists( 'wp_print_inline_script_tag' ) ) {
				wp_print_inline_script_tag( $script );
			} else {
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Both values are JSON-encoded above; no user input.
				echo '<script>' . $script . '</script>';
			}
		}

		if ( $this->captcha_visible( $form, $ip, $username ) ) {
			$this->render_captcha( $form, $ip );
		}
	}

	/**
	 * Render the CAPTCHA widget/question for a form.
	 *
	 * @param string $form Form key.
	 * @param string $ip   Visitor IP.
	 * @return void
	 */
	private function render_captcha( $form, $ip ) {
		$provider = $this->effective_provider();
		$site_key = (string) Settings::get( 'bot_captcha_site_key', '' );

		if ( 'builtin' === $provider ) {
			try {
				$first  = random_int( 11, 29 );
				$second = random_int( 3, 9 );
				$token  = bin2hex( random_bytes( 16 ) );
			} catch ( \Throwable $e ) {
				return;
			}
			set_transient(
				'abss_captcha_' . hash( 'sha256', $token ),
				hash_hmac( 'sha256', (string) ( $first + $second ) . '|' . (string) $ip . '|' . $form, wp_salt( 'auth' ) . '|abss-captcha' ),
				self::CAPTCHA_TTL
			);
			$field_id = 'abss_captcha_answer_' . $form;
			?>
			<p>
				<label for="<?php echo esc_attr( $field_id ); ?>">
					<?php
					echo esc_html(
						sprintf(
							/* translators: 1: first number, 2: second number. */
							__( 'Security question: what is %1$d + %2$d?', 'ab-security-shield' ),
							$first,
							$second
						)
					);
					?>
				</label>
				<input type="text" name="abss_captcha_answer" id="<?php echo esc_attr( $field_id ); ?>" class="input" autocomplete="off" inputmode="numeric" required />
				<input type="hidden" name="abss_captcha_token" value="<?php echo esc_attr( $token ); ?>" />
				<input type="hidden" name="abss_captcha_signature" value="<?php echo esc_attr( $this->captcha_signature( $token ) ); ?>" />
			</p>
			<?php
			return;
		}

		$this->enqueue_provider_script( $provider, $site_key );

		if ( 'turnstile' === $provider ) {
			?>
			<div class="cf-turnstile" data-sitekey="<?php echo esc_attr( $site_key ); ?>" data-action="<?php echo esc_attr( 'abss_' . $form ); ?>"></div>
			<?php
		} elseif ( 'hcaptcha' === $provider ) {
			?>
			<div class="h-captcha" data-sitekey="<?php echo esc_attr( $site_key ); ?>"></div>
			<?php
		} elseif ( 'recaptcha_v2' === $provider ) {
			?>
			<div class="g-recaptcha" data-sitekey="<?php echo esc_attr( $site_key ); ?>"></div>
			<?php
		} elseif ( 'recaptcha_v3' === $provider ) {
			// Score-based: no visible challenge. A token is
			// fetched on load and refreshed before its
			// two-minute validity expires.
			$field_id = 'abss-recaptcha-token-' . $form;
			?>
			<input type="hidden" name="abss_recaptcha_token" id="<?php echo esc_attr( $field_id ); ?>" class="abss-recaptcha-token" data-abss-action="<?php echo esc_attr( 'abss_' . $form ); ?>" value="" />
			<?php
			$script = 'grecaptcha.ready(function(){var f=function(){grecaptcha.execute('
				. wp_json_encode( $site_key ) . ',{action:' . wp_json_encode( 'abss_' . $form ) . '})'
				. '.then(function(t){var e=document.getElementById(' . wp_json_encode( $field_id ) . ');if(e){e.value=t;}});};f();setInterval(f,90000);});';
			if ( function_exists( 'wp_print_inline_script_tag' ) ) {
				wp_print_inline_script_tag( $script );
			} else {
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Values JSON-encoded above; site key is admin-configured and escaped by encoding.
				echo '<script>' . $script . '</script>';
			}
		}
	}

	/**
	 * Enqueue the provider widget script once per request.
	 * Only ever called when that provider is selected and
	 * configured, so no external request happens otherwise.
	 *
	 * @param string $provider Provider key.
	 * @param string $site_key Public site key (reCAPTCHA v3 render key).
	 * @return void
	 */
	private function enqueue_provider_script( $provider, $site_key ) {
		if ( isset( self::$scripts_enqueued[ $provider ] ) || ! function_exists( 'wp_enqueue_script' ) ) {
			return;
		}
		self::$scripts_enqueued[ $provider ] = true;

		// phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- CAPTCHA provider widget scripts must load from the provider (tokens are issued by their service); only enqueued when the owner selects and configures that provider. Disclosed in readme External services.
		$urls = array(
			'turnstile'    => 'https://challenges.cloudflare.com/turnstile/v0/api.js',
			'hcaptcha'     => 'https://js.hcaptcha.com/1/api.js',
			'recaptcha_v2' => 'https://www.google.com/recaptcha/api.js',
			'recaptcha_v3' => 'https://www.google.com/recaptcha/api.js?render=' . rawurlencode( $site_key ),
		);
		// phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent
		if ( isset( $urls[ $provider ] ) ) {
			wp_enqueue_script( 'abss-captcha-' . $provider, $urls[ $provider ], array(), ABSS_VERSION, true );
		}
	}

	/**
	 * Render login fields (core + WooCommerce). The
	 * WooCommerce my-account toggle controls field rendering
	 * on WooCommerce forms; enforcement is shared with login.
	 *
	 * @return void
	 */
	public function render_login_fields() {
		if ( 'woocommerce_login_form' === current_filter()
			&& ! (bool) Settings::get( 'bot_protect_woo_account', true )
			&& ! $this->form_covered( 'login' ) ) {
			return;
		}
		$this->render_fields( 'login' );
	}

	/**
	 * Render registration fields (core + WooCommerce).
	 *
	 * @return void
	 */
	public function render_register_fields() {
		if ( 'woocommerce_register_form' === current_filter()
			&& ! (bool) Settings::get( 'bot_protect_woo_account', true )
			&& ! $this->form_covered( 'register' ) ) {
			return;
		}
		$this->render_fields( 'register' );
	}

	/**
	 * Render lost-password fields.
	 *
	 * @return void
	 */
	public function render_lostpassword_fields() {
		$this->render_fields( 'lostpassword' );
	}

	/**
	 * Render comment fields (guarded against the two hooks
	 * both firing for one form).
	 *
	 * @return void
	 */
	public function render_comment_fields() {
		static $rendered = false;
		if ( $rendered ) {
			return;
		}
		$rendered = true;
		$this->render_fields( 'comment' );
	}

	/**
	 * Render classic-checkout fields.
	 *
	 * @return void
	 */
	public function render_checkout_fields() {
		$this->render_fields( 'checkout' );
	}

	/**
	 * Authenticate filter: bot-check login form submissions.
	 * API/application-password authentication (no form
	 * fields) is never challenged here; lockouts still apply.
	 *
	 * @param mixed  $user     WP_User, WP_Error or null.
	 * @param string $username Submitted username.
	 * @param string $password Submitted password (never read).
	 * @return mixed
	 */
	public function check_login( $user, $username, $password ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Signature parameter; deliberately never read.
		if ( ! $this->is_enabled() || ! is_string( $username ) || '' === trim( $username ) ) {
			return $user;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Detecting form shape only; bot fields verified in evaluate_submission().
		if ( ! isset( $_POST['log'] ) && ! isset( $_POST['username'] ) ) {
			return $user;
		}
		$decision = $this->evaluate_submission( 'login', $username );
		if ( ! $decision['allowed'] ) {
			return new WP_Error( $decision['error_code'], $decision['message'] );
		}
		return $user;
	}

	/**
	 * Core registration errors filter.
	 *
	 * @param mixed  $errors   WP_Error of registration errors.
	 * @param string $username Submitted username.
	 * @param string $email    Submitted email.
	 * @return mixed
	 */
	public function check_registration( $errors, $username, $email ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Filter signature; username/email not needed for the bot decision.
		if ( $errors instanceof WP_Error ) {
			$decision = $this->evaluate_submission( 'register' );
			if ( ! $decision['allowed'] ) {
				$errors->add( $decision['error_code'], $decision['message'] );
			}
		}
		return $errors;
	}

	/**
	 * WooCommerce registration action.
	 *
	 * @param string $username Submitted username.
	 * @param string $email    Submitted email.
	 * @param mixed  $errors   WP_Error of registration errors.
	 * @return void
	 */
	public function check_woo_registration( $username, $email, $errors ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Action signature; only the error object is used.
		if ( $errors instanceof WP_Error ) {
			$decision = $this->evaluate_submission( 'register' );
			if ( ! $decision['allowed'] && ! $errors->get_error_message( $decision['error_code'] ) ) {
				$errors->add( $decision['error_code'], $decision['message'] );
			}
		}
	}

	/**
	 * Lost-password action.
	 *
	 * @param mixed $errors    WP_Error of lost-password errors.
	 * @param mixed $user_data User data or false.
	 * @return void
	 */
	public function check_lostpassword( $errors, $user_data = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Action signature; only the error object is used.
		if ( $errors instanceof WP_Error ) {
			$decision = $this->evaluate_submission( 'lostpassword' );
			if ( ! $decision['allowed'] ) {
				$errors->add( $decision['error_code'], $decision['message'] );
			}
		}
	}

	/**
	 * Comment approval filter. Returning WP_Error stops the
	 * comment with a generic message; nothing is stored.
	 *
	 * @param mixed $approved    Approval state from earlier filters.
	 * @param array $commentdata Comment data.
	 * @return mixed
	 */
	public function check_comment( $approved, $commentdata ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Filter signature; comment content is never inspected here.
		// REST (/wp/v2/comments) and XML-RPC (wp.newComment)
		// submissions never render the comment form, so they
		// cannot carry the honeypot/timing/JS fields and must
		// not be scored as bots for lacking them. Those routes
		// keep their own authentication, capability and WAF
		// checks; only form submissions are challenged here.
		if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			|| ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
			return $approved;
		}
		if ( is_wp_error( $approved ) || 'spam' === $approved || 'trash' === $approved ) {
			return $approved;
		}
		$decision = $this->evaluate_submission( 'comment' );
		if ( ! $decision['allowed'] ) {
			return new WP_Error( $decision['error_code'], $decision['message'], 403 );
		}
		return $approved;
	}

	/**
	 * Classic checkout process action.
	 *
	 * @return void
	 */
	public function check_checkout() {
		$decision = $this->evaluate_submission( 'checkout' );
		if ( ! $decision['allowed'] && function_exists( 'wc_add_notice' ) ) {
			wc_add_notice( $decision['message'], 'error' );
		}
	}

	/**
	 * Daily counters (blocked / monitored / captcha_failed /
	 * provider_errors), pruned to the last 7 days.
	 *
	 * @return array<string,int> Totals for the last 7 days.
	 */
	public function stats_last_7_days() {
		$stats  = get_option( self::STATS_OPTION, array() );
		$totals = array(
			'blocked'         => 0,
			'monitored'       => 0,
			'captcha_failed'  => 0,
			'provider_errors' => 0,
		);
		if ( ! is_array( $stats ) ) {
			return $totals;
		}
		$cutoff = gmdate( 'Y-m-d', $this->now() - ( 6 * DAY_IN_SECONDS ) );
		foreach ( $stats as $day => $counts ) {
			if ( ! is_array( $counts ) || (string) $day < $cutoff ) {
				continue;
			}
			foreach ( array_keys( $totals ) as $key ) {
				$totals[ $key ] += isset( $counts[ $key ] ) ? (int) $counts[ $key ] : 0;
			}
		}
		return $totals;
	}

	/**
	 * Increment one daily counter. Read-modify-write on a
	 * non-autoloaded option; a rare concurrent increment can
	 * be lost, which is acceptable for a statistics counter
	 * (the activity log remains the record of blocks).
	 *
	 * @param string $key Counter key.
	 * @return void
	 */
	private function record_stat( $key ) {
		$stats = get_option( self::STATS_OPTION, array() );
		if ( ! is_array( $stats ) ) {
			$stats = array();
		}
		$today = gmdate( 'Y-m-d', $this->now() );
		if ( ! isset( $stats[ $today ] ) || ! is_array( $stats[ $today ] ) ) {
			$stats[ $today ] = array();
		}
		$stats[ $today ][ $key ] = ( isset( $stats[ $today ][ $key ] ) ? (int) $stats[ $today ][ $key ] : 0 ) + 1;

		$cutoff = gmdate( 'Y-m-d', $this->now() - ( 6 * DAY_IN_SECONDS ) );
		foreach ( array_keys( $stats ) as $day ) {
			if ( (string) $day < $cutoff ) {
				unset( $stats[ $day ] );
			}
		}
		update_option( self::STATS_OPTION, $stats, false );
	}

	/**
	 * Log a bot-protection event. Signals/form/provider only:
	 * never tokens, secrets, answers or user agents.
	 *
	 * @param string $event_type  Activity event type.
	 * @param string $description Event description.
	 * @param string $ip          Visitor IP.
	 * @return void
	 */
	private function log_event( $event_type, $description, $ip ) {
		( new ActivityLog( $this->clock ) )->log(
			$event_type,
			$description,
			array(
				'user_id'    => 0,
				'user_login' => '',
				'ip_address' => (string) $ip,
			)
		);
	}

	/**
	 * Test the configured provider keys with a dummy token.
	 * A reachable provider that rejects the dummy token for
	 * token reasons (not secret reasons) proves the endpoint
	 * and secret are accepted; it does not prove the site
	 * key/domain pairing, and the result says so.
	 *
	 * @return array{status:string,message:string}
	 */
	public function test_provider_keys() {
		$provider = (string) Settings::get( 'bot_captcha_provider', 'builtin' );
		if ( 'builtin' === $provider ) {
			return array(
				'status'  => 'ok',
				'message' => __( 'Built-in arithmetic CAPTCHA is selected: no external keys to test and no external service is contacted.', 'ab-security-shield' ),
			);
		}
		if ( ! $this->provider_configured( $provider ) ) {
			return array(
				'status'  => 'error',
				'message' => __( 'Both the site key and secret key must be saved before testing. Until then the built-in question is used.', 'ab-security-shield' ),
			);
		}
		$verdict = $this->verify_provider_token( $provider, 'abss-dummy-test-token', LoginProtection::current_ip(), 'login' );
		if ( 'fail' === $verdict['status'] ) {
			return array(
				'status'  => 'ok',
				'message' => __( 'Provider reached and the secret key was accepted (the dummy token was rejected as expected). This does not prove the site key is paired with this domain — submit a real form to confirm.', 'ab-security-shield' ),
			);
		}
		if ( 'pass' === $verdict['status'] ) {
			return array(
				'status'  => 'error',
				'message' => __( 'Unexpected: the provider accepted a dummy token. Check that these are real production keys, not always-pass test keys.', 'ab-security-shield' ),
			);
		}
		return array(
			'status'  => 'error',
			'message' => sprintf(
				/* translators: %s: provider error reason. */
				__( 'Provider test failed (%s). Check the secret key and that this server can make outbound HTTPS requests.', 'ab-security-shield' ),
				$verdict['reason']
			),
		);
	}

	/**
	 * Whether the current user is an administrator.
	 *
	 * @return bool
	 */
	private function current_user_is_admin() {
		return function_exists( 'current_user_can' ) && current_user_can( 'manage_options' );
	}

	/**
	 * Whether a user is logged in.
	 *
	 * @return bool
	 */
	private function current_user_logged_in() {
		return function_exists( 'is_user_logged_in' ) && is_user_logged_in();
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
