<?php
/**
 * Web application firewall (WAF).
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Web application firewall (WAF).
 *
 * Inspects each request early (plugins_loaded, priority 1 — the
 * earliest a normal plugin can run) for well-known attack
 * patterns in the URI, GET/POST parameters, raw JSON/XML
 * request bodies (REST, WooCommerce Store API, XML-RPC) and
 * (for scanner rules) the User-Agent. Two modes:
 *
 * - monitor (default): matches are counted and logged, the
 *   request proceeds untouched. Nothing is blocked until the
 *   site owner switches to block mode.
 * - learning: like monitor, plus would-block contexts (rule,
 *   path, parameter name, count — never values) are recorded
 *   in the abss_waf_learning option so the owner can review
 *   false positives and add exclusions before blocking.
 *   Exclusions are only ever added by an administrator;
 *   learning mode never auto-excludes anything.
 * - block: matches get a generic 403 with no rule details
 *   (429 for rate-limit hits).
 *
 * Endpoint policies: wp-login.php, xmlrpc.php, wp-admin and
 * REST authentication routes are strict — the field-level
 * reliefs that exist elsewhere (WooCommerce checkout fields,
 * Gutenberg content fields, front-end search) do not apply
 * there, because those endpoints have no legitimate need for
 * them. Password/nonce/secret fields are still never scanned
 * anywhere. The capability-gated Elementor editor exemption
 * on admin-ajax is kept: Elementor saves legitimately contain
 * markup that would otherwise false-positive on every save.
 *
 * Oversized bodies: a body larger than waf_max_body_kb
 * (default 64 KB) is only partially inspected, and that is
 * never silent — it produces a waf_oversized hit. Size alone
 * is not an attack (a long Gutenberg post or a WooCommerce
 * import is legitimately large), so oversized hits are
 * monitor-only except on wp-login.php and REST auth routes,
 * where no legitimate body is anywhere near the limit and
 * block mode blocks them. Raise the limit if large legitimate
 * bodies are common; the unscanned tail remains a documented
 * evasion bound either way.
 *
 * Honest limits: this is an in-plugin WAF. It inspects requests
 * after WordPress and PHP have loaded; it is NOT a server-level
 * firewall and cannot stop attacks that never reach WordPress.
 * Scanning is bounded (see MAX_* constants): at most the first
 * and last 100 parameter leaves, head+tail of long values, the
 * first 64 KB of a raw body, nesting depth 8. A payload buried
 * in the unscanned middle of a huge value/body, or beyond those
 * bounds, can still evade — the bounds are a performance
 * trade-off, documented rather than hidden. Pattern matching
 * can have false positives, which is why monitor mode is the
 * default and block mode is opt-in.
 *
 * False-positive safeguards: administrators (unless the owner
 * enables waf_inspect_admins), allowlisted IPs, and exact-name
 * password/nonce/secret fields are never inspected. Logged-in
 * users are otherwise inspected like everyone else, including
 * on admin-ajax and REST: a subscriber attack payload is
 * blocked in block mode. Two scoped reliefs remain:
 *
 * - Elementor editor actions (action=elementor*) are exempt
 *   only on the real admin-ajax endpoint AND only for users
 *   who can edit posts.
 * - Users who can edit posts get field-level relief for post
 *   content/title/excerpt fields on REST/admin-ajax (the
 *   Gutenberg editor legitimately saves code blocks containing
 *   script-like text). Trade-off, stated plainly: an editor
 *   account abusing those exact fields is not WAF-inspected;
 *   WordPress capabilities and kses filtering are the control
 *   there. Every other field, and every field for users
 *   without edit capability, is fully inspected.
 *
 * WooCommerce contexts (known wc-ajax action on the real
 * endpoint, anchored Store/WC REST routes, the actual
 * cart/checkout pages) get FIELD-level relief only:
 * billing_/shipping_ address and order-note fields are checked
 * with RCE/LFI rules only, every other field with all
 * categories — a checkout field name or wc-ajax action never
 * exempts the whole body. The core search parameter (s) is
 * exempt from SQLi/LFI rules only on front-end GET searches.
 *
 * Raw bodies: JSON is decoded (bounded size/depth) and scanned
 * field by field with the same sensitive-field exemptions;
 * unparseable JSON falls back to bounded raw-text scanning
 * with sensitive assignments stripped. XML is never parsed
 * with an XML parser (no XXE surface): text nodes, CDATA and
 * attribute values are regex-extracted and scanned, skipping
 * sensitive element names and XML-RPC password members.
 *
 * Logging is throttled per IP + rule (once per hour); daily
 * counters are kept in one option. Log descriptions contain
 * rule ID and path only — never values or secrets.
 *
 * Emergency bypass: define ABSS_DISABLE_WAF as true in
 * wp-config.php and no inspection hooks are registered. (The
 * separate ABSS_DISABLE_LOGIN_PROTECTION constant covers login
 * protection and IP/country blocking; it does not disable
 * the WAF, and ABSS_DISABLE_WAF does not disable those.)
 * The bypass wins over waf_inspect_admins.
 *
 * Pattern-based request inspection with monitor/block modes.
 */
class Waf {

	/**
	 * Option storing daily monitored/blocked counters.
	 */
	const STATS_OPTION = 'abss_waf_stats';

	/**
	 * Minimum gap between activity-log entries per IP + rule.
	 */
	const LOG_THROTTLE_TTL = HOUR_IN_SECONDS;

	/**
	 * Maximum parameter leaf values scanned per request
	 * (first 100 + last 100 when there are more, so padding
	 * the front of a request cannot push a payload out of
	 * the scanned set unless it is buried in the middle).
	 */
	const MAX_PARAMS = 200;

	/**
	 * Maximum characters scanned per parameter value / URI
	 * (head + tail for longer values).
	 */
	const MAX_VALUE_LENGTH = 8192;

	/**
	 * Maximum raw-body bytes scanned (JSON/XML/text).
	 */
	const MAX_BODY_LENGTH = 65536;

	/**
	 * Maximum parameter nesting depth scanned.
	 */
	const MAX_DEPTH = 8;

	/**
	 * Days of daily counters retained.
	 */
	const STATS_RETENTION_DAYS = 30;

	/**
	 * Option storing learning-mode would-block contexts.
	 */
	const LEARNING_OPTION = 'abss_waf_learning';

	/**
	 * Maximum distinct learning-mode contexts retained.
	 * Oldest (least recently seen) entries are dropped first.
	 */
	const MAX_LEARNING_ENTRIES = 100;

	/**
	 * HTTP methods a WordPress site legitimately receives.
	 * Anything else (TRACE, CONNECT, WebDAV verbs, invented
	 * methods) is a waf_invalid_method hit.
	 *
	 * @var string[]
	 */
	const ALLOWED_METHODS = array( 'GET', 'POST', 'HEAD', 'PUT', 'PATCH', 'DELETE', 'OPTIONS' );

	/**
	 * Upload extensions that must never reach the uploads
	 * directory from a non-administrator, whatever the
	 * declared MIME type says. HTML is included because an
	 * uploaded HTML file is stored XSS when served from the
	 * site origin; SVG is deliberately not listed (it is a
	 * legitimate image format some sites enable on purpose,
	 * and WordPress blocks it by default already).
	 *
	 * @var string[]
	 */
	const EXECUTABLE_EXTENSIONS = array(
		'php',
		'php3',
		'php4',
		'php5',
		'php7',
		'php8',
		'phps',
		'phtml',
		'phar',
		'cgi',
		'pl',
		'py',
		'pyc',
		'asp',
		'aspx',
		'ashx',
		'asmx',
		'jsp',
		'jspx',
		'shtml',
		'html',
		'htm',
		'xhtml',
		'htaccess',
		'ini',
		'sh',
		'bash',
		'zsh',
		'exe',
		'com',
		'bat',
		'cmd',
		'ps1',
		'vbs',
		'js',
		'mjs',
		'jar',
		'war',
		'rb',
		'go',
		'dll',
		'so',
		'swf',
	);

	/**
	 * Maximum custom firewall rules applied per request.
	 */
	const MAX_CUSTOM_RULES = 20;

	/**
	 * Maximum custom rule pattern length in characters.
	 */
	const MAX_CUSTOM_PATTERN_LENGTH = 200;

	/**
	 * WooCommerce wc-ajax actions whose POST bodies are exempt
	 * from inspection (URI/query/UA still inspected). These are
	 * the nopriv actions registered by WooCommerce itself
	 * (WC_AJAX::add_ajax_events); unknown actions get no
	 * exemption at all.
	 *
	 * @var string[]
	 */
	const WC_AJAX_BODY_EXEMPT_ACTIONS = array(
		'get_refreshed_fragments',
		'apply_coupon',
		'remove_coupon',
		'update_shipping_method',
		'get_cart_totals',
		'update_order_review',
		'add_to_cart',
		'remove_from_cart',
		'checkout',
		'get_variation',
		'get_customer_location',
	);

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
	 * Register inspection at plugins_loaded priority 1.
	 *
	 * Called from the plugin bootstrap file, before plugins_loaded
	 * fires, so the priority is honoured. Settings are read at
	 * inspection time, not here.
	 *
	 * @return void
	 */
	public function register() {
		if ( self::is_bypassed() ) {
			return;
		}

		add_action( 'plugins_loaded', array( $this, 'inspect' ), 1 );
		add_filter( 'wp_handle_upload_prefilter', array( $this, 'inspect_upload' ) );

		// Weekly Cloudflare range refresh (only scheduled in
		// cloudflare trusted-proxy mode; see ClientIp).
		ClientIp::register();
	}

	/**
	 * Whether the emergency bypass constant is set.
	 *
	 * @return bool
	 */
	public static function is_bypassed() {
		return defined( 'ABSS_DISABLE_WAF' ) && ABSS_DISABLE_WAF;
	}

	/**
	 * Whether the WAF is switched on in settings.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return ! self::is_bypassed() && (bool) Settings::get( 'waf_enabled', true );
	}

	/**
	 * Read a setting, tolerating keys the settings sanitiser
	 * does not know yet (pre-integration fallback): unknown
	 * keys fall back to the raw stored value, which every
	 * caller here validates/clamps before use. Once the keys
	 * are added to Settings::defaults()/sanitize(), the
	 * sanitised value wins automatically.
	 *
	 * @param string $key      Setting key.
	 * @param mixed  $fallback Default when unset everywhere.
	 * @return mixed
	 */
	public static function setting( $key, $fallback ) {
		return WafRateLimit::setting( $key, $fallback );
	}

	/**
	 * Current mode: 'monitor' (default), 'learning' or 'block'.
	 *
	 * @return string
	 */
	public function mode() {
		$mode = Settings::get( 'waf_mode', 'monitor' );

		if ( 'block' === $mode ) {
			return 'block';
		}

		// 'learning' is not in the settings enum yet, so the
		// sanitiser folds it back to 'monitor' and Settings::get()
		// cannot see it; honour the raw stored value (validated
		// against the one extra enum member) until the enum is
		// extended, after which this branch is unreachable.
		$raw = get_option( Settings::OPTION_NAME, array() );
		if ( is_array( $raw ) && isset( $raw['waf_mode'] ) && 'learning' === $raw['waf_mode'] ) {
			return 'learning';
		}

		return 'monitor';
	}

	/**
	 * Maximum raw-body bytes inspected, from waf_max_body_kb
	 * (default 64, clamped to 8-1024 KB).
	 *
	 * @return int
	 */
	public static function max_body_bytes() {
		$kb = self::setting( 'waf_max_body_kb', 64 );
		$kb = is_numeric( $kb ) ? max( 8, min( 1024, (int) $kb ) ) : 64;

		return $kb * 1024;
	}

	/**
	 * Endpoint group for rate limiting and endpoint policy.
	 *
	 * @param string              $path    Lowercased request path.
	 * @param array<string,mixed> $request Request data.
	 * @return string login|xmlrpc|rest|admin|general
	 */
	public static function endpoint_group( $path, array $request = array() ) {
		$home = self::home_path();

		if ( $home . '/wp-login.php' === $path ) {
			return 'login';
		}

		if ( $home . '/xmlrpc.php' === $path ) {
			return 'xmlrpc';
		}

		if ( null !== self::rest_route( $path, $request ) ) {
			return 'rest';
		}

		if ( self::is_wp_admin_path( $path ) ) {
			return 'admin';
		}

		return 'general';
	}

	/**
	 * Whether this request targets a strict endpoint
	 * (wp-login.php, xmlrpc.php, wp-admin, REST auth routes),
	 * where field-level reliefs do not apply.
	 *
	 * @param string              $path    Lowercased request path.
	 * @param array<string,mixed> $request Request data.
	 * @return bool
	 */
	public static function is_strict_endpoint( $path, array $request = array() ) {
		$group = self::endpoint_group( $path, $request );

		if ( in_array( $group, array( 'login', 'xmlrpc', 'admin' ), true ) ) {
			return true;
		}

		if ( 'rest' === $group ) {
			$route = self::rest_route( $path, $request );

			// Authentication-bearing REST routes: core
			// application passwords and current-user, plus
			// the conventional auth/token/login namespaces
			// used by JWT and headless-login plugins.
			return null !== $route
				&& 1 === preg_match( '#^/(?:wp/v2/users/me|wp/v2/application-passwords)(?:/|$)|/(?:auth|token|login)(?:/|$)#', $route );
		}

		return false;
	}

	/**
	 * Rule categories with admin labels, in scan order.
	 *
	 * @return array<string,string>
	 */
	public static function categories() {
		return array(
			'sqli'    => __( 'SQL injection', 'ab-security-shield' ),
			'xss'     => __( 'Cross-site scripting (XSS)', 'ab-security-shield' ),
			'rce'     => __( 'Code / command execution', 'ab-security-shield' ),
			'lfi'     => __( 'File inclusion / path traversal', 'ab-security-shield' ),
			'scanner' => __( 'Known scanner user agents', 'ab-security-shield' ),
		);
	}

	/**
	 * Inspect the current request (or an injected one, for tests).
	 *
	 * Monitor mode returns the hit and lets the request proceed.
	 * Block mode records the hit, then dies with a generic 403.
	 *
	 * @param array<string,mixed>|null $request Request data; null reads superglobals.
	 * @return array<string,string>|null Hit (rule, category, source) or null.
	 */
	public function inspect( $request = null ) {
		// plugins_loaded passes an empty string argument; anything
		// that is not an injected request array means "read the
		// real request from superglobals".
		if ( ! is_array( $request ) ) {
			$request = $this->build_request();
		}

		$mode = $this->mode();

		// Rate limiting runs before rule evaluation so a flood
		// is counted even when individual requests are clean.
		// In monitor/learning mode an exceeded limit is logged
		// and evaluation continues; in block mode it is a 429.
		$rate_hit = $this->rate_limit_hit( $request );
		if ( null !== $rate_hit ) {
			$this->record_hit( $rate_hit, $request, $mode );

			if ( 'block' === $mode ) {
				$this->die_forbidden( $request, 429 );
			}
		}

		$hit = $this->evaluate( $request );

		if ( null === $hit ) {
			return $rate_hit;
		}

		$this->record_hit( $hit, $request, $mode );

		// A hit blocks only in block mode, and only when the
		// hit's own action allows blocking: monitor-action
		// custom rules and oversized bodies outside strict
		// auth endpoints log in every mode (see file header).
		$blocks = 'block' === $mode
			&& ( ! isset( $hit['action'] ) || 'monitor' !== $hit['action'] );

		if ( $blocks ) {
			$this->die_forbidden( $request, 403 );
		}

		return $hit;
	}

	/**
	 * Die with a generic 403/429, with no rule details.
	 *
	 * @param array<string,mixed> $request Request data.
	 * @param int                 $status  HTTP status (403 or 429).
	 * @return void
	 */
	private function die_forbidden( array $request, $status ) {
		// Plain English, deliberately untranslated: the WAF
		// runs at plugins_loaded priority 1, before init, and
		// translating here triggers WordPress's
		// _load_textdomain_just_in_time notice.
		$message = 429 === $status
			? 'Too many requests. Please wait a moment and try again.'
			: 'Your request was blocked by this site\'s security rules. If you believe this is a mistake, please contact the site owner.';

		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			// Core's XML-RPC wp_die handler needs
			// $wp_xmlrpc_server, which xmlrpc.php only
			// creates after plugins_loaded; at this point
			// wp_die() would die silently with HTTP 200.
			// Send the generic status as an XML-RPC fault
			// directly instead.
			status_header( $status );
			header( 'Content-Type: text/xml; charset=UTF-8' );
			echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
				. '<methodResponse><fault><value><struct>'
				. '<member><name>faultCode</name><value><int>' . esc_html( (string) (int) $status ) . '</int></value></member>'
				. '<member><name>faultString</name><value><string>' . esc_html( $message ) . '</string></value></member>'
				. '</struct></value></fault></methodResponse>';
			exit;
		}

		if ( 429 === $status && function_exists( 'status_header' ) && ! headers_sent() ) {
			header( 'Retry-After: 60' );
		}

		wp_die(
			esc_html( $message ),
			esc_html( 429 === $status ? 'Too Many Requests' : 'Forbidden' ),
			array( 'response' => 429 === $status ? 429 : 403 )
		);
	}

	/**
	 * Rate-limit hit for this request, or null.
	 *
	 * Administrators (unless waf_inspect_admins) and
	 * allowlisted IPs are exempt, matching rule evaluation.
	 * Login/XML-RPC limits count POST only; REST/general
	 * limits exist only when the owner configured them.
	 *
	 * @param array<string,mixed> $request Request data.
	 * @return array<string,string>|null
	 */
	private function rate_limit_hit( array $request ) {
		if ( ! $this->is_enabled() ) {
			return null;
		}

		if ( ! empty( $request['can_manage_options'] )
			&& ! (bool) Settings::get( 'waf_inspect_admins', false ) ) {
			return null;
		}

		$uri    = isset( $request['uri'] ) && is_string( $request['uri'] ) ? $request['uri'] : '';
		$method = isset( $request['method'] ) && is_string( $request['method'] )
			? strtoupper( $request['method'] ) : 'GET';
		$group  = self::endpoint_group( self::request_path( $uri ), $request );

		// admin-ajax/admin screens count as general traffic.
		if ( 'admin' === $group ) {
			$group = 'general';
		}

		if ( in_array( $group, array( 'login', 'xmlrpc' ), true ) && 'POST' !== $method ) {
			return null;
		}

		$ip     = isset( $request['ip'] ) && is_string( $request['ip'] ) ? $request['ip'] : '';
		$result = ( new WafRateLimit( $this->clock ) )->check( $ip, $group );

		if ( $result['allowed'] ) {
			return null;
		}

		$hit = array(
			'rule'     => 'waf_rate_limit',
			'category' => 'rate_limit',
			'source'   => $group,
			'param'    => '',
		);

		return $this->is_excluded( $hit, self::request_path( $uri ) ) ? null : $hit;
	}


	/**
	 * Evaluate a request against exemptions and rules.
	 *
	 * Pure with respect to the request array (settings are read);
	 * no logging, counting or dying happens here.
	 *
	 * @param array<string,mixed> $request Request data (see build_request()).
	 * @return array<string,string>|null First hit, or null when clean/exempt.
	 */
	public function evaluate( array $request ) {
		if ( ! $this->is_enabled() ) {
			return null;
		}

		$uri    = isset( $request['uri'] ) && is_string( $request['uri'] ) ? $request['uri'] : '';
		$ip     = isset( $request['ip'] ) && is_string( $request['ip'] ) ? $request['ip'] : '';
		$method = isset( $request['method'] ) && is_string( $request['method'] )
			? strtoupper( $request['method'] ) : 'GET';
		$logged = ! empty( $request['logged_in'] );
		$path   = self::request_path( $uri );

		if ( '' === $uri && empty( $request['get'] ) && empty( $request['post'] ) && empty( $request['raw_body'] ) ) {
			return null;
		}

		// Administrators are exempt unless the owner opted in
		// to inspecting them (waf_inspect_admins, default off).
		// ABSS_DISABLE_WAF still wins via is_enabled().
		if ( ! empty( $request['can_manage_options'] )
			&& ! (bool) Settings::get( 'waf_inspect_admins', false ) ) {
			return null;
		}

		// Allowlisted IPs are always exempt.
		if ( '' !== $ip && ( new LoginProtection() )->is_allowlisted( $ip ) ) {
			return null;
		}

		// HTTP method validation: WordPress only ever needs
		// the standard verbs. TRACE/CONNECT/WebDAV/invented
		// methods are probing or smuggling attempts.
		if ( ! in_array( $method, self::ALLOWED_METHODS, true ) ) {
			$hit = array(
				'rule'     => 'waf_invalid_method',
				'category' => 'method',
				'source'   => 'method',
				'param'    => '',
			);
			return $this->is_excluded( $hit, $path ) ? null : $hit;
		}

		// Sensitive files routed through WordPress (pretty
		// permalinks): wp-config, .env, .git, debug.log and
		// friends. Static-file requests that never reach PHP
		// cannot be stopped by a plugin — that needs server
		// rules; see Hardening::sensitive_files_status().
		if ( Hardening::is_sensitive_file_request( $path ) ) {
			$hit = array(
				'rule'     => 'sensitive_file_access',
				'category' => 'lfi',
				'source'   => 'uri',
				'param'    => '',
			);
			if ( ! $this->is_excluded( $hit, $path ) ) {
				return $hit;
			}
		}

		$route      = self::rest_route( $path, $request );
		$admin_ajax = self::is_admin_ajax_path( $path );
		$can_edit   = $logged && ! empty( $request['can_edit_posts'] );
		$action     = isset( $request['post']['action'] ) && is_string( $request['post']['action'] )
			? $request['post']['action'] : '';

		// Elementor editor saves: exempt ONLY on the real
		// admin-ajax endpoint and ONLY for users who can edit
		// posts. A subscriber posting action=elementor* to any
		// path (the old widening) is inspected.
		if ( $can_edit && $admin_ajax && 0 === strpos( $action, 'elementor' ) ) {
			return null;
		}

		// Gutenberg content relief: editors saving posts via
		// REST/admin-ajax legitimately send code blocks with
		// script-like text in content/title/excerpt fields.
		// Field-level only; see the file header trade-off.
		// Strict endpoints (login, XML-RPC, wp-admin, REST
		// auth) get no field-level relief at all: no checkout
		// field, content field or search parameter there has a
		// legitimate reason to carry attack-shaped text. The
		// Elementor editor exemption above is the one kept
		// exception (capability-gated, real endpoint only).
		$strict = self::is_strict_endpoint( $path, $request );

		// Gutenberg relief survives on admin-ajax (classic-editor
		// autosave posts content there) but not on strict REST
		// auth routes, login or XML-RPC.
		$content_relief = $can_edit && ( $admin_ajax || ( null !== $route && ! $strict ) );

		// WooCommerce context earns FIELD-level relief in the
		// parameter/body scan, never whole-body exemption.
		$woo_context = ! $strict && self::is_woocommerce_context( $path, $request );

		$enabled = $this->enabled_categories();

		if ( empty( $enabled ) && empty( $this->custom_rules() ) ) {
			return $this->oversized_hit( $request, $path, $strict );
		}

		// Scanner rules inspect the User-Agent only.
		if ( in_array( 'scanner', $enabled, true )
			&& isset( $request['user_agent'] ) && is_string( $request['user_agent'] ) ) {
			$hit = self::match_rules( self::normalize( $request['user_agent'] ), array( 'scanner' ) );
			if ( null !== $hit ) {
				$hit['source'] = 'user_agent';
				$hit['param']  = '';
				if ( ! $this->is_excluded( $hit, $path ) ) {
					return $hit;
				}
			}
		}

		$body_categories = array_values( array_diff( $enabled, array( 'scanner' ) ) );

		if ( empty( $body_categories ) && empty( $this->custom_rules() ) ) {
			return $this->oversized_hit( $request, $path, $strict );
		}

		// URI (path + query string). The core search parameter
		// is removed for SQLi/LFI purposes only on front-end
		// GET searches (see scan_params).
		$search_exempt = ! $strict && 'GET' === $method
			&& ! self::is_wp_admin_path( $path )
			&& null === $route;
		$uri_to_scan   = $search_exempt ? self::uri_without_search_param( $uri ) : $uri;
		$hit           = self::match_rules(
			self::normalize( $uri_to_scan ),
			$body_categories,
			$this->excluded_rule_ids( $path, '' )
		);
		if ( null === $hit ) {
			$hit = $this->match_custom_rules( self::normalize( $uri_to_scan ), $path, '' );
		}
		if ( null !== $hit ) {
			$hit['source'] = 'uri';
			$hit['param']  = isset( $hit['param'] ) ? $hit['param'] : '';
			return $hit;
		}

		// Uploaded file names in the request itself (cheap
		// check; the upload prefilter does the full job).
		if ( isset( $request['files'] ) && is_array( $request['files'] ) ) {
			foreach ( array_slice( $request['files'], 0, 20 ) as $file_name ) {
				if ( is_string( $file_name ) ) {
					$hit = self::upload_filename_hit( $file_name );
					if ( null !== $hit && ! $this->is_excluded( $hit, $path ) ) {
						$hit['source'] = 'upload';
						return $hit;
					}
				}
			}
		}

		// GET parameters (names scanned too, like POST).
		if ( isset( $request['get'] ) && is_array( $request['get'] ) ) {
			$hit = $this->scan_params( $request['get'], $body_categories, true, $search_exempt, false, $content_relief, $path );
			if ( null !== $hit ) {
				$hit['source'] = 'get';
				return $hit;
			}
		}

		// Form parameters on write methods.
		if ( in_array( $method, array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true )
			&& isset( $request['post'] ) && is_array( $request['post'] ) && ! empty( $request['post'] ) ) {
			$hit = $this->scan_params( $request['post'], $body_categories, true, false, $woo_context, $content_relief, $path );
			if ( null !== $hit ) {
				$hit['source'] = 'post';
				return $hit;
			}
		}

		// Raw JSON/XML/text body (REST, Store API, XML-RPC).
		if ( in_array( $method, array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true )
			&& isset( $request['raw_body'] ) && is_string( $request['raw_body'] )
			&& '' !== trim( $request['raw_body'] ) ) {
			$content_type = isset( $request['content_type'] ) && is_string( $request['content_type'] )
				? strtolower( $request['content_type'] ) : '';
			$form_encoded = false !== strpos( $content_type, 'application/x-www-form-urlencoded' )
				&& ! empty( $request['post'] );

			if ( ! $form_encoded ) {
				$hit = $this->scan_raw_body( $request['raw_body'], $content_type, $body_categories, $woo_context, $content_relief, $path );
				if ( null !== $hit ) {
					$hit['source'] = 'raw_body';
					$hit['param']  = isset( $hit['param'] ) ? $hit['param'] : '';
					return $hit;
				}
			}
		}

		// Nothing matched in the inspected portion. If the
		// body was larger than the inspection limit, say so
		// with a waf_oversized hit instead of silently
		// passing a partially-inspected request.
		return $this->oversized_hit( $request, $path, $strict );
	}

	/**
	 * Oversized/partially-inspected body hit, or null.
	 *
	 * Monitor-only by default (size alone is not an attack);
	 * on wp-login.php and REST auth routes it blocks in block
	 * mode, because no legitimate auth body approaches the
	 * limit. See the file header for the full decision.
	 *
	 * @param array<string,mixed> $request Request data.
	 * @param string              $path    Lowercased request path.
	 * @param bool                $strict  Whether this is a strict endpoint.
	 * @return array<string,string>|null
	 */
	private function oversized_hit( array $request, $path, $strict ) {
		$limit    = self::max_body_bytes();
		$declared = isset( $request['content_length'] ) && is_numeric( $request['content_length'] )
			? (int) $request['content_length'] : 0;
		$body_len = isset( $request['raw_body'] ) && is_string( $request['raw_body'] )
			? strlen( $request['raw_body'] ) : 0;

		// Multipart bodies are not read into raw_body, and a
		// large media upload is legitimate; upload inspection
		// covers them instead.
		$content_type = isset( $request['content_type'] ) && is_string( $request['content_type'] )
			? strtolower( $request['content_type'] ) : '';
		if ( false !== strpos( $content_type, 'multipart/' ) ) {
			return null;
		}

		if ( empty( $request['body_truncated'] ) && $declared <= $limit && $body_len <= $limit ) {
			return null;
		}

		$group  = self::endpoint_group( $path, $request );
		$blocks = $strict && in_array( $group, array( 'login', 'rest' ), true );

		$hit = array(
			'rule'     => 'waf_oversized',
			'category' => 'oversized',
			'source'   => 'raw_body',
			'param'    => '',
			'action'   => $blocks ? 'block' : 'monitor',
		);

		return $this->is_excluded( $hit, $path ) ? null : $hit;
	}

	// ------------------------------------------------------------------
	// Custom firewall rules.
	// ------------------------------------------------------------------

	/**
	 * Validate one custom rule.
	 *
	 * A rule is array{pattern, action, label}. The pattern is
	 * a regular-expression body without delimiters, matched
	 * case-insensitively against normalized text. Validation
	 * is deliberately strict because an admin-supplied regex
	 * runs on every request: length cap, it must compile, no
	 * backreferences, and a heuristic rejection of nested
	 * quantifiers — the classic catastrophic-backtracking
	 * shape ((a+)+, (.*)*, ([a-z]+)*, (a|aa)+). The heuristic
	 * can reject some safe patterns; that is the right way
	 * round for a per-request firewall rule. Matching is
	 * additionally bounded (normalized text length, rule
	 * count, lowered pcre.backtrack_limit).
	 *
	 * @param mixed $rule Candidate rule.
	 * @return true|string True when valid, else an error message.
	 */
	public static function validate_custom_rule( $rule ) {
		if ( ! is_array( $rule ) || ! isset( $rule['pattern'] ) || ! is_string( $rule['pattern'] ) ) {
			return __( 'Each custom rule needs a pattern.', 'ab-security-shield' );
		}

		$pattern = trim( $rule['pattern'] );

		if ( '' === $pattern ) {
			return __( 'Custom rule pattern must not be empty.', 'ab-security-shield' );
		}

		if ( strlen( $pattern ) > self::MAX_CUSTOM_PATTERN_LENGTH ) {
			return sprintf(
				/* translators: %d: maximum pattern length. */
				__( 'Custom rule pattern is longer than %d characters.', 'ab-security-shield' ),
				self::MAX_CUSTOM_PATTERN_LENGTH
			);
		}

		if ( false !== strpos( $pattern, '#' ) ) {
			return __( 'Custom rule pattern must not contain # (write the pattern without delimiters).', 'ab-security-shield' );
		}

		if ( 1 === preg_match( '/\\\\[1-9]/', $pattern ) ) {
			return __( 'Custom rule pattern must not use backreferences.', 'ab-security-shield' );
		}

		// Nested quantifiers: a quantified group whose body
		// itself contains a quantifier, e.g. (a+)+ or (.*)*.
		if ( 1 === preg_match( '/\([^()]*[+*][^()]*\)\s*(?:[+*]|\{\d*,\d*\})/', $pattern )
			|| 1 === preg_match( '/\([^()]*\|[^()]*\)\s*(?:[+*]|\{\d*,\d*\})/', $pattern ) ) {
			return __( 'Custom rule pattern uses nested quantifiers, which can cause catastrophic backtracking. Rewrite it without quantifying a group that already contains + or *.', 'ab-security-shield' );
		}

		$action = isset( $rule['action'] ) && is_string( $rule['action'] ) ? $rule['action'] : 'monitor';
		if ( ! in_array( $action, array( 'monitor', 'block' ), true ) ) {
			return __( 'Custom rule action must be monitor or block.', 'ab-security-shield' );
		}

		if ( ! self::pattern_compiles( $pattern ) ) {
			return __( 'Custom rule pattern is not a valid regular expression.', 'ab-security-shield' );
		}

		return true;
	}

	/**
	 * Sanitise a list of custom rules for storage: invalid
	 * entries dropped, labels cleaned and capped, count capped.
	 * Settings integration should call this and surface
	 * validate_custom_rule() errors to the administrator.
	 *
	 * @param mixed $rules Raw rules.
	 * @return array<int,array{pattern:string,action:string,label:string}>
	 */
	public static function sanitize_custom_rules( $rules ) {
		if ( ! is_array( $rules ) ) {
			return array();
		}

		$clean = array();

		foreach ( $rules as $rule ) {
			if ( count( $clean ) >= self::MAX_CUSTOM_RULES ) {
				break;
			}
			if ( true !== self::validate_custom_rule( $rule ) ) {
				continue;
			}
			$label   = isset( $rule['label'] ) && is_string( $rule['label'] )
				? substr( sanitize_text_field( $rule['label'] ), 0, 80 ) : '';
			$clean[] = array(
				'pattern' => trim( $rule['pattern'] ),
				'action'  => isset( $rule['action'] ) && 'block' === $rule['action'] ? 'block' : 'monitor',
				'label'   => '' !== $label ? $label : 'custom rule',
			);
		}

		return $clean;
	}

	/**
	 * Whether a pattern body compiles, without emitting warnings.
	 *
	 * @param string $pattern Pattern body (no delimiters).
	 * @return bool
	 */
	private static function pattern_compiles( $pattern ) {
		$ok = true;
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Temporary handler so an invalid admin regex cannot emit warnings on every request; restored immediately.
		set_error_handler(
			static function () use ( &$ok ) {
				$ok = false;
				return true;
			}
		);
		$result = preg_match( '#' . $pattern . '#i', '' );
		restore_error_handler();

		return $ok && false !== $result;
	}

	/**
	 * Validated custom rules from settings (cached per request).
	 *
	 * @return array<int,array{pattern:string,action:string,label:string}>
	 */
	private function custom_rules() {
		// Cached per distinct stored value, so a settings
		// change takes effect on the next request (and in
		// tests) without re-validating on every leaf.
		static $cache = array();

		$raw = self::setting( 'waf_custom_rules', array() );
		$key = hash( 'sha256', is_array( $raw ) ? (string) wp_json_encode( $raw ) : '' );

		if ( ! isset( $cache[ $key ] ) ) {
			$cache = array( $key => self::sanitize_custom_rules( $raw ) );
		}

		return $cache[ $key ];
	}

	/**
	 * First custom rule matching normalized text, or null.
	 *
	 * A monitor-action rule never blocks; a block-action rule
	 * blocks only when the WAF itself is in block mode, so
	 * adding a rule can never turn monitor mode into blocking.
	 *
	 * @param string $text  Normalized text.
	 * @param string $path  Request path, for exclusions.
	 * @param string $param Parameter name, for exclusions.
	 * @return array<string,string>|null
	 */
	private function match_custom_rules( $text, $path, $param ) {
		$rules = $this->custom_rules();

		if ( empty( $rules ) || '' === $text ) {
			return null;
		}

		$text = substr( $text, 0, self::MAX_VALUE_LENGTH );

		// Bound backtracking cost per rule; restored after.
		$previous = ini_get( 'pcre.backtrack_limit' );
		// phpcs:ignore WordPress.PHP.IniSet.Risky, Squiz.PHP.DiscouragedFunctions.Discouraged -- Lowering (never raising) the backtrack limit for admin-supplied patterns, restored immediately after.
		ini_set( 'pcre.backtrack_limit', '100000' );

		$hit = null;
		foreach ( $rules as $index => $rule ) {
			$rule_id = 'custom_' . ( $index + 1 );
			if ( in_array( $rule_id, $this->excluded_rule_ids( $path, $param ), true ) ) {
				continue;
			}
			if ( 1 === preg_match( '#' . $rule['pattern'] . '#i', $text ) ) {
				$hit = array(
					'rule'     => $rule_id,
					'category' => 'custom',
					'param'    => $param,
					'action'   => $rule['action'],
					'label'    => $rule['label'],
				);
				break;
			}
		}

		if ( false !== $previous ) {
			// phpcs:ignore WordPress.PHP.IniSet.Risky, Squiz.PHP.DiscouragedFunctions.Discouraged -- Restoring the previous backtrack limit.
			ini_set( 'pcre.backtrack_limit', (string) $previous );
		}

		return $hit;
	}

	// ------------------------------------------------------------------
	// Exclusions and learning mode.
	// ------------------------------------------------------------------

	/**
	 * Sanitise one exclusion entry.
	 *
	 * An exclusion is array{path, param, rule}; every non-empty
	 * field must match for the exclusion to apply. Path is an
	 * exact lowercased path, or a prefix when it ends in *.
	 * At least one field must be set — an all-empty exclusion
	 * would disable the WAF and is rejected.
	 *
	 * @param mixed $entry Candidate entry.
	 * @return array{path:string,param:string,rule:string}|null
	 */
	public static function sanitize_exclusion( $entry ) {
		if ( ! is_array( $entry ) ) {
			return null;
		}

		$path  = isset( $entry['path'] ) && is_string( $entry['path'] )
			? substr( strtolower( trim( $entry['path'] ) ), 0, 200 ) : '';
		$param = isset( $entry['param'] ) && is_string( $entry['param'] )
			? substr( trim( $entry['param'] ), 0, 100 ) : '';
		$rule  = isset( $entry['rule'] ) && is_string( $entry['rule'] )
			? substr( sanitize_key( $entry['rule'] ), 0, 100 ) : '';

		if ( '' === $path && '' === $param && '' === $rule ) {
			return null;
		}

		if ( '' !== $path && '/' !== $path[0] ) {
			return null;
		}

		return array(
			'path'  => $path,
			'param' => $param,
			'rule'  => $rule,
		);
	}

	/**
	 * Sanitise a list of exclusions for storage.
	 *
	 * @param mixed $entries Raw entries.
	 * @return array<int,array{path:string,param:string,rule:string}>
	 */
	public static function sanitize_exclusions( $entries ) {
		if ( ! is_array( $entries ) ) {
			return array();
		}

		$clean = array();
		foreach ( array_slice( $entries, 0, 100 ) as $entry ) {
			$exclusion = self::sanitize_exclusion( $entry );
			if ( null !== $exclusion && ! in_array( $exclusion, $clean, true ) ) {
				$clean[] = $exclusion;
			}
		}

		return $clean;
	}

	/**
	 * Current exclusions from settings.
	 *
	 * @return array<int,array{path:string,param:string,rule:string}>
	 */
	public static function exclusions() {
		// Cached per distinct stored value: this is consulted
		// for every scanned leaf.
		static $cache = array();

		$raw = self::setting( 'waf_exclusions', array() );
		$key = hash( 'sha256', is_array( $raw ) ? (string) wp_json_encode( $raw ) : '' );

		if ( ! isset( $cache[ $key ] ) ) {
			$cache = array( $key => self::sanitize_exclusions( $raw ) );
		}

		return $cache[ $key ];
	}

	/**
	 * Add an exclusion (administrator action; the caller must
	 * also verify a nonce). Never called automatically —
	 * learning mode records contexts, a human decides.
	 *
	 * @param array<string,string> $entry Exclusion entry.
	 * @return bool Whether it was added.
	 */
	public static function add_exclusion( array $entry ) {
		if ( function_exists( 'current_user_can' ) && ! current_user_can( 'manage_options' ) ) {
			return false;
		}

		$exclusion = self::sanitize_exclusion( $entry );
		if ( null === $exclusion ) {
			return false;
		}

		$exclusions = self::exclusions();
		if ( in_array( $exclusion, $exclusions, true ) ) {
			return true;
		}
		$exclusions[] = $exclusion;

		return self::store_exclusions( $exclusions );
	}

	/**
	 * Remove an exclusion by index (administrator action;
	 * the caller must also verify a nonce).
	 *
	 * @param int $index Index from exclusions().
	 * @return bool Whether it was removed.
	 */
	public static function remove_exclusion( $index ) {
		if ( function_exists( 'current_user_can' ) && ! current_user_can( 'manage_options' ) ) {
			return false;
		}

		$exclusions = self::exclusions();
		if ( ! isset( $exclusions[ (int) $index ] ) ) {
			return false;
		}
		unset( $exclusions[ (int) $index ] );

		return self::store_exclusions( array_values( $exclusions ) );
	}

	/**
	 * Persist exclusions into the settings option. Writes the
	 * raw option (preserving every other key untouched) until
	 * waf_exclusions is a known settings key, after which
	 * Settings::sanitize() must preserve it via
	 * sanitize_exclusions().
	 *
	 * @param array<int,array{path:string,param:string,rule:string}> $exclusions Exclusions.
	 * @return bool
	 */
	private static function store_exclusions( array $exclusions ) {
		$raw = get_option( Settings::OPTION_NAME, array() );
		$raw = is_array( $raw ) ? $raw : array();

		$raw['waf_exclusions'] = self::sanitize_exclusions( $exclusions );

		return update_option( Settings::OPTION_NAME, $raw, false );
	}

	/**
	 * Whether a hit is excluded for this path.
	 *
	 * @param array<string,string> $hit  Hit (rule, param).
	 * @param string               $path Lowercased request path.
	 * @return bool
	 */
	private function is_excluded( array $hit, $path ) {
		$param = isset( $hit['param'] ) ? (string) $hit['param'] : '';

		return in_array( $hit['rule'], $this->excluded_rule_ids( $path, $param ), true )
			|| in_array( '*', $this->excluded_rule_ids( $path, $param ), true );
	}

	/**
	 * Rule IDs excluded for a path + parameter combination.
	 * '*' means every rule is excluded in this context.
	 *
	 * @param string $path  Lowercased request path.
	 * @param string $param Parameter name ('' for URI-level).
	 * @return string[]
	 */
	private function excluded_rule_ids( $path, $param ) {
		$ids = array();

		foreach ( self::exclusions() as $exclusion ) {
			if ( '' !== $exclusion['path'] ) {
				$pattern = $exclusion['path'];
				$matches = '*' === substr( $pattern, -1 )
					? 0 === strpos( $path, substr( $pattern, 0, -1 ) )
					: $path === $pattern;
				if ( ! $matches ) {
					continue;
				}
			}
			if ( '' !== $exclusion['param'] && $exclusion['param'] !== $param ) {
				continue;
			}
			$ids[] = '' !== $exclusion['rule'] ? $exclusion['rule'] : '*';
		}

		return $ids;
	}

	/**
	 * Learning-mode would-block contexts, most recent first.
	 *
	 * @return array<int,array{rule:string,path:string,param:string,count:int,first_seen:int,last_seen:int}>
	 */
	public static function learning_entries() {
		$stored  = get_option( self::LEARNING_OPTION, array() );
		$entries = array();

		if ( is_array( $stored ) ) {
			foreach ( $stored as $entry ) {
				if ( is_array( $entry ) && isset( $entry['rule'], $entry['path'] ) ) {
					$entries[] = array(
						'rule'       => substr( sanitize_key( (string) $entry['rule'] ), 0, 100 ),
						'path'       => substr( (string) $entry['path'], 0, 200 ),
						'param'      => isset( $entry['param'] ) ? substr( (string) $entry['param'], 0, 100 ) : '',
						'count'      => isset( $entry['count'] ) ? max( 1, (int) $entry['count'] ) : 1,
						'first_seen' => isset( $entry['first_seen'] ) ? (int) $entry['first_seen'] : 0,
						'last_seen'  => isset( $entry['last_seen'] ) ? (int) $entry['last_seen'] : 0,
					);
				}
			}
		}

		usort(
			$entries,
			static function ( $a, $b ) {
				return $b['last_seen'] <=> $a['last_seen'];
			}
		);

		return $entries;
	}

	/**
	 * Clear learning-mode contexts (administrator action;
	 * the caller must also verify a nonce).
	 *
	 * @return bool
	 */
	public static function clear_learning_entries() {
		if ( function_exists( 'current_user_can' ) && ! current_user_can( 'manage_options' ) ) {
			return false;
		}

		return delete_option( self::LEARNING_OPTION );
	}

	/**
	 * Record one would-block context in learning mode.
	 * Rule, path and parameter name only — never values.
	 *
	 * @param array<string,string> $hit     Hit.
	 * @param array<string,mixed>  $request Request data.
	 * @return void
	 */
	private function record_learning( array $hit, array $request ) {
		$path  = substr( self::request_path( isset( $request['uri'] ) ? (string) $request['uri'] : '' ), 0, 200 );
		$param = isset( $hit['param'] ) ? substr( (string) $hit['param'], 0, 100 ) : '';
		$key   = hash( 'sha256', $hit['rule'] . '|' . $path . '|' . $param );
		$now   = $this->now();

		$stored = get_option( self::LEARNING_OPTION, array() );
		$stored = is_array( $stored ) ? $stored : array();

		if ( isset( $stored[ $key ] ) && is_array( $stored[ $key ] ) ) {
			$stored[ $key ]['count']     = ( isset( $stored[ $key ]['count'] ) ? (int) $stored[ $key ]['count'] : 0 ) + 1;
			$stored[ $key ]['last_seen'] = $now;
		} else {
			$stored[ $key ] = array(
				'rule'       => $hit['rule'],
				'path'       => '' !== $path ? $path : '/',
				'param'      => $param,
				'count'      => 1,
				'first_seen' => $now,
				'last_seen'  => $now,
			);
		}

		if ( count( $stored ) > self::MAX_LEARNING_ENTRIES ) {
			uasort(
				$stored,
				static function ( $a, $b ) {
					$a_seen = is_array( $a ) && isset( $a['last_seen'] ) ? (int) $a['last_seen'] : 0;
					$b_seen = is_array( $b ) && isset( $b['last_seen'] ) ? (int) $b['last_seen'] : 0;
					return $b_seen <=> $a_seen;
				}
			);
			$stored = array_slice( $stored, 0, self::MAX_LEARNING_ENTRIES, true );
		}

		update_option( self::LEARNING_OPTION, $stored, false );
	}

	// ------------------------------------------------------------------
	// Upload inspection.
	// ------------------------------------------------------------------

	/**
	 * Hit for a dangerous upload file name, or null.
	 *
	 * Catches a final executable extension (shell.php), a
	 * double extension with an executable segment anywhere
	 * (shell.php.jpg, shell.php.123 — some servers execute
	 * the middle segment), and dotfiles (.htaccess).
	 * Ordinary multi-dot names (archive.tar.gz,
	 * my.photo.2024.jpg) pass.
	 *
	 * @param string $file_name Uploaded file name.
	 * @return array<string,string>|null
	 */
	public static function upload_filename_hit( $file_name ) {
		$name = strtolower( basename( str_replace( '\\', '/', (string) $file_name ) ) );
		$name = trim( $name );

		if ( '' === $name ) {
			return null;
		}

		$hit = array(
			'rule'     => 'waf_upload_executable',
			'category' => 'upload',
			'param'    => 'file',
		);

		if ( '.htaccess' === $name || '.user.ini' === $name || 0 === strpos( $name, '.env' ) ) {
			return $hit;
		}

		$parts = explode( '.', $name );

		// No extension at all: WordPress rejects these for
		// non-admins already; not this check's job.
		if ( count( $parts ) < 2 ) {
			return null;
		}

		$extensions = array_slice( $parts, 1 );

		foreach ( $extensions as $extension ) {
			if ( in_array( $extension, self::EXECUTABLE_EXTENSIONS, true ) ) {
				// A double extension gets its own rule ID so
				// logs/learning distinguish the two shapes.
				if ( end( $extensions ) !== $extension ) {
					$hit['rule'] = 'waf_upload_double_extension';
				}
				return $hit;
			}
		}

		return null;
	}

	/**
	 * Upload prefilter callback (wp_handle_upload_prefilter):
	 * inspect uploads
	 * from non-administrators (administrators are exempt
	 * unless waf_inspect_admins is on, matching the WAF).
	 *
	 * Monitor/learning mode logs and lets the upload proceed
	 * (WordPress's own extension checks still apply); block
	 * mode rejects executable/double extensions and clear
	 * MIME mismatches with a generic error. This is a second
	 * layer over core's checks, not a replacement: core
	 * already blocks .php for most users, but plugins that
	 * widen allowed types can reopen the hole.
	 *
	 * @param array<string,mixed> $file Upload array (name/type/tmp_name/error/size).
	 * @return array<string,mixed>
	 */
	public function inspect_upload( $file ) {
		if ( ! is_array( $file ) || ! $this->is_enabled() ) {
			return $file;
		}

		if ( ! empty( $file['error'] ) || ! isset( $file['name'] ) || ! is_string( $file['name'] ) ) {
			return $file;
		}

		$is_admin = function_exists( 'current_user_can' ) && current_user_can( 'manage_options' );
		if ( $is_admin && ! (bool) Settings::get( 'waf_inspect_admins', false ) ) {
			return $file;
		}

		$ip = LoginProtection::current_ip();
		if ( '' !== $ip && ( new LoginProtection() )->is_allowlisted( $ip ) ) {
			return $file;
		}

		$hit = self::upload_filename_hit( $file['name'] );

		if ( null === $hit ) {
			$hit = self::upload_mime_hit( $file );
		}

		if ( null === $hit ) {
			return $file;
		}

		$request = array(
			'uri' => '/wp-admin/upload.php',
			'ip'  => $ip,
		);
		$mode    = $this->mode();
		$this->record_hit( $hit, $request, $mode );

		if ( 'block' === $mode ) {
			$file['error'] = __( 'This file type is not allowed for security reasons.', 'ab-security-shield' );
		}

		return $file;
	}

	/**
	 * Clear MIME mismatch hit, or null. Conservative on
	 * purpose: only flags when the declared or detected type
	 * is an executable/HTML type hiding behind a harmless
	 * extension, or a detected type from a completely
	 * different family than the extension claims. Browser
	 * quirks (image/jpg, application/x-zip-compressed,
	 * octet-stream) are not mismatches.
	 *
	 * @param array<string,mixed> $file Upload array.
	 * @return array<string,string>|null
	 */
	private static function upload_mime_hit( array $file ) {
		$name      = strtolower( (string) $file['name'] );
		$extension = false !== strrpos( $name, '.' ) ? substr( $name, strrpos( $name, '.' ) + 1 ) : '';

		$expected = array(
			'jpg'  => 'image/',
			'jpeg' => 'image/',
			'png'  => 'image/',
			'gif'  => 'image/',
			'webp' => 'image/',
			'avif' => 'image/',
			'pdf'  => 'application/pdf',
			'zip'  => 'application/zip',
			'txt'  => 'text/plain',
			'mp3'  => 'audio/',
			'mp4'  => 'video/',
		);

		if ( ! isset( $expected[ $extension ] ) ) {
			return null;
		}

		$declared = isset( $file['type'] ) && is_string( $file['type'] )
			? strtolower( trim( $file['type'] ) ) : '';
		$detected = '';
		if ( isset( $file['tmp_name'] ) && is_string( $file['tmp_name'] )
			&& '' !== $file['tmp_name'] && is_readable( $file['tmp_name'] )
			&& function_exists( 'mime_content_type' ) ) {
			$mime     = mime_content_type( $file['tmp_name'] );
			$detected = is_string( $mime ) ? strtolower( $mime ) : '';
		}

		$dangerous = array(
			'application/x-httpd-php',
			'application/x-php',
			'text/x-php',
			'text/html',
			'application/xhtml+xml',
			'application/x-executable',
			'application/x-sh',
		);

		foreach ( array( $declared, $detected ) as $mime ) {
			if ( '' !== $mime && in_array( $mime, $dangerous, true ) ) {
				return array(
					'rule'     => 'waf_upload_mime_mismatch',
					'category' => 'upload',
					'param'    => 'file',
				);
			}
		}

		// Detected family completely different from the claim
		// (e.g. a text file renamed to .png). octet-stream
		// means "unknown" and is not evidence either way.
		if ( '' !== $detected && 'application/octet-stream' !== $detected
			&& 0 !== strpos( $detected, $expected[ $extension ] )
			&& ! ( 'zip' === $extension && 'application/x-zip' === substr( $detected, 0, 17 ) ) ) {
			return array(
				'rule'     => 'waf_upload_mime_mismatch',
				'category' => 'upload',
				'param'    => 'file',
			);
		}

		return null;
	}

	/**
	 * Daily counters, oldest first, pruned to the retention window.
	 *
	 * @return array<string,array{monitored:int,blocked:int}>
	 */
	public function stats() {
		$stored = get_option( self::STATS_OPTION, array() );
		$stats  = array();

		if ( is_array( $stored ) ) {
			foreach ( $stored as $date => $counts ) {
				if ( is_string( $date ) && 1 === preg_match( '/^\d{4}-\d{2}-\d{2}$/', $date ) && is_array( $counts ) ) {
					$stats[ $date ] = array(
						'monitored' => isset( $counts['monitored'] ) ? max( 0, (int) $counts['monitored'] ) : 0,
						'blocked'   => isset( $counts['blocked'] ) ? max( 0, (int) $counts['blocked'] ) : 0,
					);
				}
			}
		}

		ksort( $stats );

		return $stats;
	}

	/**
	 * Today's counters (site timezone).
	 *
	 * @return array{monitored:int,blocked:int}
	 */
	public function today_counts() {
		$stats = $this->stats();
		$today = wp_date( 'Y-m-d', $this->now() );

		return isset( $stats[ $today ] ) ? $stats[ $today ] : array(
			'monitored' => 0,
			'blocked'   => 0,
		);
	}

	/**
	 * Counters summed over the last N days including today.
	 *
	 * @param int $days Number of days to include.
	 * @return array{monitored:int,blocked:int}
	 */
	public function counts_last_days( $days ) {
		$cutoff = wp_date( 'Y-m-d', $this->now() - ( ( max( 1, (int) $days ) - 1 ) * DAY_IN_SECONDS ) );
		$totals = array(
			'monitored' => 0,
			'blocked'   => 0,
		);

		foreach ( $this->stats() as $date => $counts ) {
			if ( $date >= $cutoff ) {
				$totals['monitored'] += $counts['monitored'];
				$totals['blocked']   += $counts['blocked'];
			}
		}

		return $totals;
	}

	/**
	 * Rule definitions: category => rule ID => regex.
	 *
	 * Patterns run against normalize()d text (URL-decoded,
	 * entity-decoded, lowercased, bounded length). They are
	 * deliberately conservative well-known attack signatures,
	 * not a claim to catch every possible payload.
	 *
	 * @return array<string,array<string,string>>
	 */
	public static function rules() {
		return array(
			'sqli'    => array(
				'sqli_union_select'    => '/\bunion\s*\(?\s*(?:all\s+|distinct\s+)?select\b/',
				'sqli_tautology'       => '/\b(?:or|and)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+/',
				'sqli_tautology_cmp'   => '/\b(?:or|and)\s+(?:\d+|\'[^\']*\'|char\s*\([^)]*\)|0x[0-9a-f]+)\s*(?:=|<|>|<>|!=|\blike\b)\s*(?:\d+|\'[^\']*\'|char\s*\(|0x[0-9a-f]+)/',
				'sqli_tautology_true'  => '/[\'"]\s*(?:or|and)\s+(?:true|false)\b|\b(?:or|and)\s+true\s*(?:--|#|\/\*|;|$)/',
				'sqli_quote_tautology' => '/\'\s*(?:or|and)\s+\'[^\']*\'\s*=\s*\'/',
				'sqli_char_concat'     => '/\bchar\s*\(\s*\d+\s*(?:,|\))|\bconcat(?:_ws)?\s*\(\s*(?:\'[^\']*\'\s*,|\d+\s*,)/',
				'sqli_subquery'        => '/\(\s*select\b[^)]{0,200}\bfrom\b|\bcase\s+when\b[^;]{0,120}\bthen\b[^;]{0,120}\belse\b/',
				'sqli_time_based'      => '/\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b/',
				'sqli_schema'          => '/\binformation_schema\b|\bload_file\s*\(|\binto\s+(?:out|dump)file\b|\b(?:extractvalue|updatexml)\s*\(/',
				'sqli_stacked'         => '/;\s*(?:drop|delete|update|insert|alter|truncate)\s+(?:table|from|into)\b|;\s*select\b[^;]{0,200}\bfrom\b/',
				'sqli_comment'         => '/[\'"]\s*(?:--(?:\s|$)|#(?:\s|$|--)|\/\*)/',
			),
			'xss'     => array(
				'xss_script_tag'     => '/<\s*script\b/',
				'xss_javascript_uri' => '/j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:\s*[a-z(]|\bvbscript\s*:/',
				'xss_event_handler'  => '/<[a-z][^>]*[\s\/]on[a-z]+\s*=/',
				'xss_svg_math'       => '/<\s*(?:svg|math)\b[^>]*[\s\/]on[a-z]+\s*=/',
				'xss_data_html'      => '/data\s*:\s*text\/html/',
			),
			'rce'     => array(
				'rce_php_function'  => '/\b(?:eval|assert|create_function|base64_decode|shell_exec|passthru|proc_open|phpinfo|unserialize|call_user_func|move_uploaded_file)\s*\(/',
				'rce_system_call'   => '/\b(?:system|exec|popen)\s*\(\s*(?:[\'"]|\$)/',
				'rce_include_var'   => '/\b(?:include|require)(?:_once)?\s*\(?\s*\$/',
				'rce_file_write'    => '/\bfile_put_contents\s*\(\s*[\'"][^\'"]*\.php/',
				'rce_shell_command' => '/[;|&`]\s*(?:(?:\/[\w.\-]+)*\/)?(?:whoami|uname|curl|wget|bash|sh|nc|chmod|rm|php|python3?|perl|ruby|node)\b/',
				'rce_shell_file'    => '/[;|&`]\s*(?:(?:\/[\w.\-]+)*\/)?(?:cat|ls|id)\s+(?:[-\/~.]|\w+\.\w+)|[;|&`]\s*(?:\/[\w.\-]+)+\/(?:cat|ls|id)\b|[;|&`]\s*(?:id|whoami)\s*(?:$|[;|&])/',
				'rce_command_subst' => '/\$\(\s*(?:cat|ls|id|whoami|curl|wget|bash|sh)\b/',
				'rce_php_tag'       => '/<\?(?:php|=)/',
			),
			'lfi'     => array(
				'lfi_traversal'      => '/(?:\.\.[\/\\\\]){2,}|\.\.[\/\\\\](?:etc|proc|boot|windows|wp-config)/',
				'lfi_sensitive_file' => '/\/etc\/+(?:\.\/+)?(?:passwd|shadow)|\bwp-config(?:\.php(?:\.\w+)?|\.bak)\b|\bboot\.ini\b|\bwin\.ini\b|\/proc\/self\/|(?:[\/\\\\=])\.(?:env|htaccess)\b|\.git\/(?:config|head|index)\b|\bweb\.config\b|\bid_rsa\b/',
				'lfi_wrapper'        => '/\b(?:php|data|expect|zip|phar|glob|file|compress\.zlib|ssh2(?:\.(?:shell|exec|sftp))?|rar|ogg):\/\//',
			),
			'scanner' => array(
				'scanner_user_agent' => '/\b(?:sqlmap|nikto|nmap|masscan|zgrab|hydra|dirbuster|gobuster|nessus|openvas|acunetix|netsparker|wpscan)\b/',
			),
		);
	}

	/**
	 * Categories switched on in settings.
	 *
	 * @return string[]
	 */
	private function enabled_categories() {
		$enabled = array();

		// Fixed key list, not categories(): that method translates
		// labels, which must not happen before init.
		foreach ( array( 'sqli', 'xss', 'rce', 'lfi', 'scanner' ) as $category ) {
			if ( (bool) Settings::get( 'waf_rule_' . $category, true ) ) {
				$enabled[] = $category;
			}
		}

		return $enabled;
	}

	/**
	 * Build the request array from superglobals.
	 *
	 * Parameter values are unslashed for inspection only; they
	 * are never output, stored or logged.
	 *
	 * @return array<string,mixed>
	 */
	private function build_request() {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Inspected against attack patterns only; never output or stored. Path-only truncation happens before logging.
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? substr( (string) wp_unslash( $_SERVER['REQUEST_URI'] ), 0, 8192 ) : '';
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.NonceVerification.Recommended -- Read-only inspection; a nonce cannot exist on attacker requests. Values are never output or stored.
		$get = isset( $_GET ) && is_array( $_GET ) ? wp_unslash( $_GET ) : array(); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- See above.

		// Application-password authentication only runs on API
		// requests, and core decides that from REST_REQUEST —
		// not defined yet at plugins_loaded. Without this, an
		// administrator/editor signing in with an application
		// password looks anonymous to the WAF and loses the
		// admin exemption / editor content relief. This
		// request really is REST (anchored route match), so
		// tell core so before determining the current user.
		if ( null !== self::rest_route( self::request_path( $uri ), array( 'get' => $get ) ) ) {
			add_filter( 'application_password_is_api_request', '__return_true' );
		}

		$logged_in = is_user_logged_in();
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared to a fixed method list in evaluate(); never output.
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( (string) wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET';
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Matched against fixed content-type substrings only; never output.
		$content_type = isset( $_SERVER['CONTENT_TYPE'] ) ? substr( (string) wp_unslash( $_SERVER['CONTENT_TYPE'] ), 0, 200 ) : '';

		// Raw body for JSON/XML/text payloads (REST, Store API,
		// XML-RPC). Bounded read; multipart uploads are not read
		// (php://input is empty for them anyway) and form-encoded
		// bodies are already in $_POST. The body is inspected
		// only — never output, stored or logged.
		$raw_body       = '';
		$body_truncated = false;
		$max_body       = self::max_body_bytes();
		if ( in_array( $method, array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true )
			&& false === strpos( strtolower( $content_type ), 'multipart/' ) ) {
			// Read one byte past the limit so an oversized
			// body is detected (waf_oversized) rather than
			// silently partially inspected.
			$body = file_get_contents( 'php://input', false, null, 0, $max_body + 1 );
			if ( is_string( $body ) ) {
				$body_truncated = strlen( $body ) > $max_body;
				$raw_body       = substr( $body, 0, $max_body );
			}
		}

		// Declared body size, for oversized detection when the
		// body itself is not read (e.g. form-encoded posts).
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Cast to int and compared to the inspection limit only.
		$content_length = isset( $_SERVER['CONTENT_LENGTH'] ) ? (int) $_SERVER['CONTENT_LENGTH'] : 0;

		// Uploaded file names only (never contents), for the
		// cheap filename check in evaluate().
		$file_names = array();
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Read-only inspection of file names; a nonce cannot exist on attacker requests.
		if ( isset( $_FILES ) && is_array( $_FILES ) ) {
			foreach ( $_FILES as $upload ) {
				if ( is_array( $upload ) && isset( $upload['name'] ) ) {
					$names = is_array( $upload['name'] ) ? $upload['name'] : array( $upload['name'] );
					foreach ( $names as $name ) {
						if ( is_string( $name ) && count( $file_names ) < 20 ) {
							$file_names[] = substr( $name, 0, 255 );
						}
					}
				}
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		return array(
			'uri'                => $uri,
			'get'                => $get,
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.NonceVerification.Missing -- Read-only inspection; a nonce cannot exist on attacker requests. Values are never output or stored.
			'post'               => isset( $_POST ) && is_array( $_POST ) ? wp_unslash( $_POST ) : array(), // phpcs:ignore WordPress.Security.NonceVerification.Missing -- See above.
			'raw_body'           => $raw_body,
			'body_truncated'     => $body_truncated,
			'content_length'     => $content_length,
			'files'              => $file_names,
			'content_type'       => $content_type,
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Matched against scanner names only; never output or stored.
			'user_agent'         => isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ), 0, 512 ) : '',
			'method'             => $method,
			'ip'                 => LoginProtection::current_ip(),
			'logged_in'          => $logged_in,
			'can_manage_options' => $logged_in && current_user_can( 'manage_options' ),
			'can_edit_posts'     => $logged_in && current_user_can( 'edit_posts' ),
		);
	}

	/**
	 * Scan parameter leaf values against the enabled rules.
	 *
	 * Bounded: at most MAX_PARAMS leaves (first + last when
	 * there are more), each value head+tail truncated.
	 * Password, nonce, token and secret fields are skipped
	 * entirely — never scanned or logged.
	 *
	 * @param array<string,mixed> $params         Parameters to scan.
	 * @param string[]            $categories     Enabled categories.
	 * @param bool                $scan_keys      Also scan parameter names.
	 * @param bool                $search_exempt  Front-end GET search: s exempt from SQLi/LFI.
	 * @param bool                $woo_context    WooCommerce context: checkout fields RCE/LFI only.
	 * @param bool                $content_relief Editor content/title/excerpt fields skipped.
	 * @param string              $path           Request path, for exclusions.
	 * @return array<string,string>|null
	 */
	private function scan_params( array $params, array $categories, $scan_keys = false, $search_exempt = false, $woo_context = false, $content_relief = false, $path = '' ) {
		$leaves = array();
		$this->collect_leaves( $params, $leaves );

		return $this->scan_leaves( $leaves, $categories, $scan_keys, $search_exempt, $woo_context, $content_relief, $path );
	}

	/**
	 * Scan collected leaves (shared by form, JSON and XML scans).
	 *
	 * @param array<int,array<string,string>> $leaves         Collected leaves.
	 * @param string[]                        $categories     Enabled categories.
	 * @param bool                            $scan_keys      Also scan field names.
	 * @param bool                            $search_exempt  Search-parameter relief.
	 * @param bool                            $woo_context    Checkout-field relief.
	 * @param bool                            $content_relief Editor content-field relief.
	 * @param string                          $path           Request path, for exclusions.
	 * @return array<string,string>|null
	 */
	private function scan_leaves( array $leaves, array $categories, $scan_keys = false, $search_exempt = false, $woo_context = false, $content_relief = false, $path = '' ) {
		if ( count( $leaves ) > self::MAX_PARAMS ) {
			// First 100 + last 100: front-padding a request with
			// clean fields cannot push the payload out of the
			// scanned set; only a payload buried in the middle
			// of a >200-field request evades (documented bound).
			$half   = intdiv( self::MAX_PARAMS, 2 );
			$leaves = array_merge( array_slice( $leaves, 0, $half ), array_slice( $leaves, -$half ) );
		}

		foreach ( $leaves as $leaf ) {
			// Editor content relief (Gutenberg): content, title
			// and excerpt fields only, and only when the caller
			// verified edit capability + REST/admin-ajax.
			if ( $content_relief && in_array( $leaf['key'], array( 'content', 'title', 'excerpt' ), true ) ) {
				continue;
			}

			$text            = $scan_keys ? $leaf['key'] . ' ' . $leaf['value'] : $leaf['value'];
			$leaf_categories = $categories;

			// Core search parameter, front-end GET only: SQLi
			// and LFI rules exempt so searching for "union
			// select tutorial" or "wp-config.php" is not
			// blocked. A POST field named s gets no exemption.
			// Trade-off: a payload placed only in GET s is not
			// SQLi/LFI-inspected; WordPress search
			// parameterises the query, and XSS/RCE still apply.
			if ( $search_exempt && isset( $leaf['top_key'] ) && 's' === $leaf['top_key'] ) {
				$leaf_categories = array_values( array_diff( $leaf_categories, array( 'sqli', 'lfi' ) ) );
			}

			// WooCommerce checkout fields (addresses, order
			// notes) legitimately contain apostrophes and
			// symbols that trip SQLi/XSS signatures, so in a
			// genuine WooCommerce context they are checked with
			// the RCE/LFI categories only. Every other field
			// keeps all categories, wherever the request is sent.
			if ( $woo_context && isset( $leaf['top_key'] )
				&& self::is_woocommerce_relaxed_field( $leaf['top_key'] ) ) {
				$leaf_categories = array_values( array_intersect( $leaf_categories, array( 'rce', 'lfi' ) ) );
			}

			$param      = isset( $leaf['top_key'] ) ? (string) $leaf['top_key'] : (string) $leaf['key'];
			$normalized = self::normalize( $text, self::MAX_VALUE_LENGTH + 200 );
			$hit        = self::match_rules(
				$normalized,
				$leaf_categories,
				$this->excluded_rule_ids( $path, $param )
			);

			if ( null === $hit ) {
				$hit = $this->match_custom_rules( $normalized, $path, $param );
			}

			if ( null !== $hit ) {
				$hit['param'] = $param;
				return $hit;
			}
		}

		return null;
	}

	/**
	 * Scan a raw JSON/XML/text request body.
	 *
	 * JSON: decoded with size/depth caps and scanned field by
	 * field (sensitive fields skipped, checkout/content relief
	 * applied per field). Unparseable JSON or plain text:
	 * bounded raw-text scan in chunks, with exact sensitive-key
	 * assignments stripped first so a malformed body cannot
	 * turn a password value into a log entry (values are never
	 * logged either way; this avoids false positives on them).
	 * XML: regex-extracted text/CDATA/attributes only — no XML
	 * parser is invoked, so there is no XXE surface at all.
	 *
	 * @param string   $raw_body       Raw body (already size-capped by caller).
	 * @param string   $content_type   Lowercased Content-Type.
	 * @param string[] $categories     Enabled categories.
	 * @param bool     $woo_context    Checkout-field relief.
	 * @param bool     $content_relief Editor content-field relief.
	 * @param string   $path           Request path, for exclusions.
	 * @return array<string,string>|null
	 */
	private function scan_raw_body( $raw_body, $content_type, array $categories, $woo_context, $content_relief, $path = '' ) {
		$body    = substr( $raw_body, 0, self::max_body_bytes() );
		$trimmed = ltrim( $body );
		$is_json = false !== strpos( $content_type, 'json' )
			|| ( '' !== $trimmed && ( '{' === $trimmed[0] || '[' === $trimmed[0] ) );
		$is_xml  = false !== strpos( $content_type, 'xml' )
			|| ( '' !== $trimmed && '<' === $trimmed[0] );

		if ( $is_json ) {
			$decoded = json_decode( $body, true, 64 );

			if ( is_array( $decoded ) ) {
				return $this->scan_params( $decoded, $categories, true, false, $woo_context, $content_relief, $path );
			}

			if ( is_string( $decoded ) ) {
				$hit = self::match_rules( self::normalize( $decoded ), $categories, $this->excluded_rule_ids( $path, '' ) );
				return null !== $hit ? $hit : $this->match_custom_rules( self::normalize( $decoded ), $path, '' );
			}

			// Parse failure: inspect the raw text, bounded,
			// with sensitive assignments removed.
			$body = self::strip_sensitive_assignments( $body );
			$hit  = self::match_rules_chunked( $body, $categories );
			return null !== $hit && ! $this->is_excluded( $hit, $path )
				? $hit
				: $this->match_custom_rules( self::normalize( $body ), $path, '' );
		}

		if ( $is_xml ) {
			return $this->scan_xml_body( $body, $categories, $woo_context, $content_relief, $path );
		}

		// Plain text / form-encoded without parsed params.
		if ( false !== strpos( $content_type, 'application/x-www-form-urlencoded' ) ) {
			$parsed = array();
			parse_str( $body, $parsed );
			if ( ! empty( $parsed ) ) {
				return $this->scan_params( $parsed, $categories, true, false, $woo_context, $content_relief, $path );
			}
		}

		$hit = self::match_rules_chunked( self::strip_sensitive_assignments( $body ), $categories );
		return null !== $hit && ! $this->is_excluded( $hit, $path )
			? $hit
			: $this->match_custom_rules( self::normalize( self::strip_sensitive_assignments( $body ) ), $path, '' );
	}

	/**
	 * Scan an XML body by regex extraction (never parsed).
	 *
	 * @param string   $body           Raw XML, size-capped.
	 * @param string[] $categories     Enabled categories.
	 * @param bool     $woo_context    Checkout-field relief.
	 * @param bool     $content_relief Editor content-field relief.
	 * @param string   $path           Request path, for exclusions.
	 * @return array<string,string>|null
	 */
	private function scan_xml_body( $body, array $categories, $woo_context, $content_relief, $path = '' ) {
		// XML-RPC struct members: drop whole members whose name
		// is a sensitive field (e.g. the password member), so
		// the value under <string> is never scanned.
		$body = preg_replace_callback(
			'/<member>.*?<name>\s*([^<]+?)\s*<\/name>.*?<\/member>/s',
			static function ( $matches ) {
				return self::is_sensitive_key( trim( $matches[1] ) ) ? '' : $matches[0];
			},
			$body
		);

		// DOCTYPE/ENTITY declarations are never honoured (no
		// parser runs), but their text is scanned raw so an
		// XXE probe (file:///etc/passwd etc.) is still caught.
		if ( 1 === preg_match( '/<!DOCTYPE|<!ENTITY/i', $body ) ) {
			$hit = self::match_rules_chunked( self::strip_sensitive_assignments( $body ), $categories );
			if ( null !== $hit && ! $this->is_excluded( $hit, $path ) ) {
				return $hit;
			}
		}

		$leaves = array();

		// CDATA sections.
		if ( preg_match_all( '/<!\[CDATA\[(.*?)\]\]>/s', $body, $matches ) ) {
			foreach ( $matches[1] as $text ) {
				$leaves[] = array(
					'key'     => 'cdata',
					'top_key' => 'cdata',
					'value'   => self::truncate_value( $text ),
				);
			}
		}

		// Element text nodes, keyed by element name so
		// sensitive elements are skipped and field reliefs work.
		if ( preg_match_all( '/<([a-zA-Z_][\w:.-]*)(?:\s[^>]*)?>([^<]+)</', $body, $matches, PREG_SET_ORDER ) ) {
			foreach ( $matches as $match ) {
				$name = $match[1];
				// Strip namespace prefix for field checks.
				$colon = strrpos( $name, ':' );
				if ( false !== $colon ) {
					$name = substr( $name, $colon + 1 );
				}
				if ( self::is_sensitive_key( $name ) ) {
					continue;
				}
				$leaves[] = array(
					'key'     => substr( $name, 0, 100 ),
					'top_key' => $name,
					'value'   => self::truncate_value( $match[2] ),
				);
			}
		}

		// Attribute values.
		if ( preg_match_all( '/\b([a-zA-Z_][\w:.-]*)\s*=\s*"([^"]*)"/', $body, $matches, PREG_SET_ORDER ) ) {
			foreach ( $matches as $match ) {
				if ( self::is_sensitive_key( $match[1] ) ) {
					continue;
				}
				$leaves[] = array(
					'key'     => substr( $match[1], 0, 100 ),
					'top_key' => $match[1],
					'value'   => self::truncate_value( $match[2] ),
				);
			}
		}

		if ( empty( $leaves ) ) {
			// Nothing extractable (e.g. payload split by tags):
			// fall back to bounded raw-text scanning.
			$hit = self::match_rules_chunked( self::strip_sensitive_assignments( $body ), $categories );
			return null !== $hit && ! $this->is_excluded( $hit, $path ) ? $hit : null;
		}

		return $this->scan_leaves( $leaves, $categories, true, false, $woo_context, $content_relief, $path );
	}

	/**
	 * Remove exact sensitive-key assignments from raw text
	 * before fallback scanning (JSON and form shapes).
	 *
	 * @param string $text Raw text.
	 * @return string
	 */
	private static function strip_sensitive_assignments( $text ) {
		$keys = 'pwd|pass|password|user_pass|pass1|pass2|new_password|confirm_password|current_password|account_password|password_current|password_1|password_2|_wpnonce|_nonce|abss_2fa_code|application_password|card_number|card_cvc|cvv|cvc';

		$text = preg_replace(
			'/"(?:' . $keys . ')"\s*:\s*"(?:[^"\\\\]|\\\\.)*"/i',
			'""',
			$text
		);
		$text = preg_replace(
			'/\b(?:' . $keys . ')=[^&\s]*/i',
			'',
			$text
		);

		return is_string( $text ) ? $text : '';
	}

	/**
	 * Match rules against long raw text in overlapping chunks,
	 * bounding regex cost per chunk.
	 *
	 * @param string   $text       Raw text (size-capped by caller).
	 * @param string[] $categories Categories to test.
	 * @return array<string,string>|null
	 */
	private static function match_rules_chunked( $text, array $categories ) {
		$length = strlen( $text );
		$chunk  = 8192;
		$step   = $chunk - 512;

		for ( $offset = 0; $offset < $length; $offset += $step ) {
			$hit = self::match_rules( self::normalize( substr( $text, $offset, $chunk ), $chunk ), $categories );
			if ( null !== $hit ) {
				return $hit;
			}
			if ( $offset + $chunk >= $length ) {
				break;
			}
		}

		return null;
	}

	/**
	 * Head+tail truncation for long values: padding the front
	 * of a value cannot push a payload past the scanned set
	 * unless it sits in the unscanned middle.
	 *
	 * @param string $value Raw value.
	 * @return string
	 */
	private static function truncate_value( $value ) {
		$value = (string) $value;

		if ( strlen( $value ) <= self::MAX_VALUE_LENGTH ) {
			return $value;
		}

		$half = intdiv( self::MAX_VALUE_LENGTH, 2 );

		return substr( $value, 0, $half ) . ' ' . substr( $value, -$half );
	}

	/**
	 * Flatten parameters into bounded key/value leaves.
	 *
	 * @param array<string,mixed>             $params  Parameters.
	 * @param array<int,array<string,string>> $leaves  Collected leaves, by reference.
	 * @param int                             $depth   Recursion depth.
	 * @param string|null                     $top_key Top-level parameter name.
	 * @return void
	 */
	private function collect_leaves( array $params, array &$leaves, $depth = 0, $top_key = null ) {
		if ( $depth > self::MAX_DEPTH ) {
			return;
		}

		foreach ( $params as $key => $value ) {
			// Collect more than MAX_PARAMS so scan_leaves can
			// take the first + last; hard cap for performance.
			if ( count( $leaves ) >= 1000 ) {
				return;
			}

			$key = (string) $key;

			if ( self::is_sensitive_key( $key ) ) {
				continue;
			}

			if ( is_array( $value ) ) {
				$this->collect_leaves( $value, $leaves, $depth + 1, null === $top_key ? $key : $top_key );
			} elseif ( is_string( $value ) || is_numeric( $value ) || is_bool( $value ) ) {
				$leaves[] = array(
					'key'     => substr( $key, 0, 100 ),
					'top_key' => null === $top_key ? $key : $top_key,
					'value'   => self::truncate_value( (string) $value ),
				);
			}
		}
	}

	/**
	 * Whether a parameter name marks a secret value.
	 *
	 * @param string $key Parameter name.
	 * @return bool
	 */
	private static function is_sensitive_key( $key ) {
		// EXACT field names only. A substring match exempted
		// fields like "author" and any *auth*/*pass*/*token*
		// name an attacker chose — a confirmed bypass.
		$sensitive = array(
			'pwd',
			'pass',
			'password',
			'user_pass',
			'pass1',
			'pass2',
			'new_password',
			'confirm_password',
			'current_password',
			'_wpnonce',
			'account_password',
			'password_current',
			'password_1',
			'password_2',
			'woocommerce-login-nonce',
			'woocommerce-register-nonce',
			'woocommerce-process-checkout-nonce',
			'woocommerce_cart_nonce',
			'woocommerce-add-to-cart-nonce',
			'save-account-details-nonce',
			'save-address-nonce',
			'_nonce',
			'abss_2fa_code',
			'g-recaptcha-response',
			'h-captcha-response',
			'cf-turnstile-response',
			'application_password',
			'card_number',
			'card_cvc',
			'cvv',
			'cvc',
		);

		return in_array( (string) $key, $sensitive, true );
	}

	/**
	 * First rule matching normalized text, or null.
	 *
	 * @param string   $text              Normalized text.
	 * @param string[] $categories        Categories to test.
	 * @param string[] $excluded_rule_ids Rule IDs excluded for this context.
	 * @return array<string,string>|null
	 */
	private static function match_rules( $text, array $categories, array $excluded_rule_ids = array() ) {
		if ( '' === $text ) {
			return null;
		}

		$rules = self::rules();

		foreach ( $categories as $category ) {
			if ( ! isset( $rules[ $category ] ) ) {
				continue;
			}

			foreach ( $rules[ $category ] as $rule_id => $pattern ) {
				if ( in_array( $rule_id, $excluded_rule_ids, true ) ) {
					continue;
				}
				if ( 1 === preg_match( $pattern, $text ) ) {
					return array(
						'rule'     => $rule_id,
						'category' => $category,
					);
				}
			}
		}

		return null;
	}

	/**
	 * Normalize text for pattern matching.
	 *
	 * Bounded length, null bytes stripped, repeated URL-decoding
	 * (double-encoding evasion), unicode-escape and HTML entity
	 * decoding (including semicolon-less numeric entities),
	 * SQL block comments collapsed to whitespace (MySQL
	 * conditional comments keep their inner SQL), dot-segments
	 * collapsed, lowercased. Only ever matched against
	 * patterns — never output or stored.
	 *
	 * @param string $text       Raw text.
	 * @param int    $max_length Maximum characters to scan.
	 * @return string
	 */
	private static function normalize( $text, $max_length = self::MAX_VALUE_LENGTH ) {
		$text = substr( (string) $text, 0, $max_length );
		$text = str_replace( "\0", '', $text );

		for ( $i = 0; $i < 3; $i++ ) {
			$decoded = urldecode( $text );
			if ( $decoded === $text ) {
				break;
			}
			$text = $decoded;
		}

		// Unicode escapes (\u003cscript\u003e) as used in JSON.
		$text = preg_replace_callback(
			'/\\\\u([0-9a-fA-F]{4})/',
			static function ( $matches ) {
				$code = hexdec( $matches[1] );
				return $code < 128 ? chr( $code ) : '&#x' . $matches[1] . ';';
			},
			$text
		);

		// Numeric HTML entities without semicolons (browsers
		// still parse &#60script&#62; html_entity_decode does not).
		$text = preg_replace_callback(
			'/&#x([0-9a-fA-F]+);?|&#(\d+);?/',
			static function ( $matches ) {
				$code = '' !== $matches[1] ? hexdec( $matches[1] ) : (int) $matches[2];
				return $code > 0 && $code < 128 ? chr( $code ) : ' ';
			},
			$text
		);

		// Named entities, twice for double-encoding.
		for ( $i = 0; $i < 2; $i++ ) {
			$decoded = html_entity_decode( $text, ENT_QUOTES, 'UTF-8' );
			if ( $decoded === $text ) {
				break;
			}
			$text = $decoded;
		}

		// MySQL conditional comments keep their inner SQL
		// (/*!50000UNION*/ is UNION to MySQL); other block
		// comments are whitespace (union/*x*/select).
		$text = preg_replace( '/\/\*!\d*\s*(.*?)\*\//s', ' $1 ', $text );
		$text = preg_replace( '/\/\*.*?\*\//s', ' ', $text );

		// Path dot-segments (/etc/./passwd).
		while ( false !== strpos( $text, '/./' ) ) {
			$text = str_replace( '/./', '/', $text );
		}

		$text = str_replace( '+', ' ', $text );
		$text = preg_replace( '/[\t\r\n]+/', ' ', $text );

		return strtolower( is_string( $text ) ? $text : '' );
	}

	/**
	 * Path component of a request URI, lowercased.
	 *
	 * @param string $uri Request URI.
	 * @return string
	 */
	private static function request_path( $uri ) {
		$path = wp_parse_url( $uri, PHP_URL_PATH );

		return is_string( $path ) ? strtolower( urldecode( $path ) ) : '';
	}

	/**
	 * Site home path ('' for root installs, '/shop' etc.),
	 * lowercased without trailing slash.
	 *
	 * @return string
	 */
	private static function home_path() {
		if ( ! function_exists( 'home_url' ) ) {
			return '';
		}

		$parsed = wp_parse_url( home_url( '/' ), PHP_URL_PATH );

		return is_string( $parsed ) ? rtrim( strtolower( $parsed ), '/' ) : '';
	}

	/**
	 * Whether this path is the real wp-admin admin-ajax endpoint
	 * (anchored to the home path; /foo/wp-admin/admin-ajax.php
	 * and encoded lookalikes earn nothing).
	 *
	 * @param string $path Lowercased request path.
	 * @return bool
	 */
	private static function is_admin_ajax_path( $path ) {
		return self::home_path() . '/wp-admin/admin-ajax.php' === $path;
	}

	/**
	 * Whether this path is inside the real wp-admin.
	 *
	 * @param string $path Lowercased request path.
	 * @return bool
	 */
	private static function is_wp_admin_path( $path ) {
		$prefix = self::home_path() . '/wp-admin';

		return $path === $prefix || 0 === strpos( $path, $prefix . '/' );
	}

	/**
	 * Whether this is a genuine WooCommerce wc-ajax request.
	 *
	 * WooCommerce builds wc-ajax URLs on the home URL
	 * (/?wc-ajax=<action>) or as /wc-ajax/<action>/, with
	 * exact-case action names. Appending ?wc-ajax=checkout to
	 * admin-ajax or any other endpoint, or using the wrong
	 * case, earns no relief.
	 *
	 * @param string              $path    Lowercased request path.
	 * @param array<string,mixed> $request Request data.
	 * @return bool
	 */
	private static function is_genuine_wc_ajax( $path, array $request ) {
		$home = self::home_path();

		// Path form: <home>/wc-ajax/<action>[/], exact case
		// taken from the raw URI (the path here is lowercased).
		if ( isset( $request['uri'] ) && is_string( $request['uri'] ) ) {
			$raw_path = wp_parse_url( $request['uri'], PHP_URL_PATH );
			if ( is_string( $raw_path )
				&& 1 === preg_match( '#^' . preg_quote( $home, '#' ) . '/wc-ajax/([A-Za-z0-9_]+)/?$#', $raw_path, $matches ) ) {
				return in_array( $matches[1], self::WC_AJAX_BODY_EXEMPT_ACTIONS, true );
			}
		}

		// Query form: only on the home URL itself.
		if ( $path !== $home && $path !== $home . '/' && '' !== $path ) {
			return false;
		}

		$action = '';
		if ( isset( $request['get']['wc-ajax'] ) && is_string( $request['get']['wc-ajax'] ) ) {
			$action = trim( $request['get']['wc-ajax'] );
		} elseif ( isset( $request['uri'] ) && is_string( $request['uri'] )
			&& 1 === preg_match( '/[?&]wc-ajax=([A-Za-z0-9_]+)/', $request['uri'], $matches ) ) {
			$action = $matches[1];
		}

		return '' !== $action && in_array( $action, self::WC_AJAX_BODY_EXEMPT_ACTIONS, true );
	}

	/**
	 * URI with the core search parameter (s, including s[...])
	 * removed, for SQLi/LFI matching. The value is still
	 * inspected by the parameter scan for other categories.
	 *
	 * @param string $uri Request URI.
	 * @return string
	 */
	private static function uri_without_search_param( $uri ) {
		$query_pos = strpos( $uri, '?' );

		if ( false === $query_pos ) {
			return $uri;
		}

		$path  = substr( $uri, 0, $query_pos );
		$query = substr( $uri, $query_pos + 1 );
		$kept  = array();

		foreach ( explode( '&', $query ) as $pair ) {
			$name = $pair;
			$eq   = strpos( $pair, '=' );
			if ( false !== $eq ) {
				$name = substr( $pair, 0, $eq );
			}
			$name = urldecode( $name );
			if ( 's' !== $name && 0 !== strpos( $name, 's[' ) ) {
				$kept[] = $pair;
			}
		}

		return empty( $kept ) ? $path : $path . '?' . implode( '&', $kept );
	}

	/**
	 * REST route for this request, or null when it is not REST.
	 *
	 * Anchored parsing only: the path must be exactly
	 * <home-path>/wp-json/<route> (home path honoured for
	 * subdirectory installs), or the plain-permalink
	 * ?rest_route=/<route> form. A path merely containing
	 * /wp-json/ somewhere (e.g. /anything/wp-json/wc/) is not
	 * a REST request and earns no relief, and routes with ..
	 * segments (e.g. /wc/../wp/v2/users) are rejected outright.
	 *
	 * @param string              $path    Lowercased request path.
	 * @param array<string,mixed> $request Request data.
	 * @return string|null Route (leading slash) or null.
	 */
	private static function rest_route( $path, array $request ) {
		if ( isset( $request['get']['rest_route'] ) && is_string( $request['get']['rest_route'] )
			&& '' !== $request['get']['rest_route'] && '/' === $request['get']['rest_route'][0] ) {
			$route = strtolower( $request['get']['rest_route'] );
			return false === strpos( $route, '..' ) ? $route : null;
		}

		$prefix = self::home_path() . '/wp-json';

		if ( $path === $prefix ) {
			return '/';
		}

		if ( 0 === strpos( $path, $prefix . '/' ) ) {
			$route = substr( $path, strlen( $prefix ) );
			return false === strpos( $route, '..' ) ? $route : null;
		}

		return null;
	}

	/**
	 * Whether this request is in a genuine WooCommerce context
	 * that earns field-level relief (never whole-body
	 * exemption): a known wc-ajax action on the real endpoint,
	 * an anchored WooCommerce Store/REST route, or the actual
	 * cart/checkout page. Checkout field names alone, a
	 * cart/checkout segment anywhere in the path, or a forged
	 * wc-ajax parameter on another endpoint earn nothing.
	 *
	 * @param string              $path    Lowercased request path.
	 * @param array<string,mixed> $request Request data.
	 * @return bool
	 */
	private static function is_woocommerce_context( $path, array $request ) {
		if ( self::is_genuine_wc_ajax( $path, $request ) ) {
			return true;
		}

		$route = self::rest_route( $path, $request );
		if ( null !== $route
			&& 1 === preg_match( '#^/wc/(?:store/v\d+|v\d+)(?:/|$)#', $route ) ) {
			return true;
		}

		$trimmed = rtrim( $path, '/' );

		foreach ( self::woocommerce_page_paths() as $page_path ) {
			if ( $trimmed === $page_path ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Paths of the WooCommerce cart/checkout pages.
	 *
	 * Derived from the configured WooCommerce pages when
	 * WooCommerce is active (custom/translated slugs work);
	 * otherwise the conventional root-level /cart and
	 * /checkout under the home path. Never any-segment matches.
	 *
	 * @return string[] Lowercased paths without trailing slash.
	 */
	private static function woocommerce_page_paths() {
		$paths = array();
		$home  = self::home_path();

		// The WAF runs at plugins_loaded priority 1, before
		// rewrite rules exist, so get_permalink() is unsafe
		// here (it fatals on a null rewrite object). Derive
		// the slug from the configured page IDs instead;
		// this covers custom/translated slugs under pretty
		// permalinks. Nested parent/child page paths and
		// plain-permalink checkouts rely on the wc-ajax and
		// Store API contexts above.
		if ( function_exists( 'get_option' ) && function_exists( 'get_post_field' ) ) {
			foreach ( array( 'cart', 'checkout' ) as $page ) {
				$page_id = (int) get_option( 'woocommerce_' . $page . '_page_id', 0 );
				if ( $page_id > 0 ) {
					$slug = get_post_field( 'post_name', $page_id );
					if ( is_string( $slug ) && '' !== $slug ) {
						$paths[] = $home . '/' . strtolower( $slug );
					}
				}
			}
		}

		if ( empty( $paths ) ) {
			$paths = array( $home . '/cart', $home . '/checkout' );
		}

		return array_values( array_unique( $paths ) );
	}

	/**
	 * Checkout fields relaxed to RCE/LFI-only checks in a
	 * WooCommerce context. Includes Store API JSON shapes
	 * (billing_address/shipping_address objects, customer_note).
	 * Nonce/token/password fields are already skipped entirely
	 * as sensitive keys.
	 *
	 * @param string $key Top-level parameter name.
	 * @return bool
	 */
	private static function is_woocommerce_relaxed_field( $key ) {
		return 1 === preg_match( '/^(?:billing|shipping)_/', $key )
			|| in_array(
				$key,
				array(
					'billing_address',
					'shipping_address',
					'order_comments',
					'customer_note',
					'woocommerce_checkout_place_order',
					'add-to-cart',
				),
				true
			);
	}

	/**
	 * Count a hit and log it, throttled per IP + rule.
	 *
	 * The counter is a single option update (no log insert or
	 * pruning), so counting every hit cannot flood the activity
	 * log. The log entry itself is throttled to once per hour
	 * per IP + rule, like ip_blocked.
	 *
	 * @param array<string,string> $hit     Rule hit.
	 * @param array<string,mixed>  $request Request data.
	 * @param string               $mode    'monitor' or 'block'.
	 * @return void
	 */
	private function record_hit( array $hit, array $request, $mode ) {
		$blocks = 'block' === $mode
			&& ( ! isset( $hit['action'] ) || 'monitor' !== $hit['action'] );

		$this->record_stat( $blocks ? 'blocked' : 'monitored' );

		if ( 'learning' === $mode ) {
			$this->record_learning( $hit, $request );
		}

		$ip = isset( $request['ip'] ) && is_string( $request['ip'] ) ? $request['ip'] : '';

		$throttle_key = 'abss_waf_log_' . hash( 'sha256', $ip . '|' . $hit['rule'] );

		if ( false !== get_transient( $throttle_key ) ) {
			return;
		}

		set_transient( $throttle_key, 1, self::LOG_THROTTLE_TTL );

		$path = self::request_path( isset( $request['uri'] ) ? (string) $request['uri'] : '' );
		$path = substr( '' !== $path ? $path : '/', 0, 120 );

		// Untranslated category key: see wp_die note above.
		$label = $hit['category'];

		if ( $blocks ) {
			$description = sprintf(
				'WAF blocked request: rule %1$s (%2$s) on path %3$s from IP %4$s.',
				$hit['rule'],
				$label,
				$path,
				'' !== $ip ? $ip : 'unknown'
			);
			$event       = 'waf_blocked';
		} else {
			$description = sprintf(
				'WAF %1$s: request matching rule %2$s (%3$s) on path %4$s from IP %5$s was allowed (%1$s mode).',
				$mode,
				$hit['rule'],
				$label,
				$path,
				'' !== $ip ? $ip : 'unknown'
			);
			$event       = 'waf_monitored';
		}

		// Prefer the specific event types once the activity
		// log knows them; until then the generic WAF events
		// carry the rule ID in the description, so nothing is
		// lost and no unknown event is silently dropped.
		$specific = array(
			'waf_oversized'  => 'waf_oversized',
			'waf_rate_limit' => 'waf_rate_limited',
		);
		if ( isset( $specific[ $hit['rule'] ] )
			&& ActivityLog::is_known_event_type( $specific[ $hit['rule'] ] ) ) {
			$event = $specific[ $hit['rule'] ];
		} elseif ( 'learning' === $mode && ActivityLog::is_known_event_type( 'waf_learning' ) ) {
			$event = 'waf_learning';
		} elseif ( 'upload' === $hit['category'] && $blocks
			&& ActivityLog::is_known_event_type( 'waf_upload_blocked' ) ) {
			$event = 'waf_upload_blocked';
		}

		( new ActivityLog() )->log(
			$event,
			$description,
			array( 'ip_address' => $ip )
		);
	}

	/**
	 * Increment today's counter and prune old days.
	 *
	 * @param string $kind 'monitored' or 'blocked'.
	 * @return void
	 */
	private function record_stat( $kind ) {
		$stats = $this->stats();
		$today = wp_date( 'Y-m-d', $this->now() );

		if ( ! isset( $stats[ $today ] ) ) {
			$stats[ $today ] = array(
				'monitored' => 0,
				'blocked'   => 0,
			);
		}

		++$stats[ $today ][ $kind ];

		$cutoff = wp_date( 'Y-m-d', $this->now() - ( ( self::STATS_RETENTION_DAYS - 1 ) * DAY_IN_SECONDS ) );

		foreach ( array_keys( $stats ) as $date ) {
			if ( $date < $cutoff ) {
				unset( $stats[ $date ] );
			}
		}

		ksort( $stats );
		update_option( self::STATS_OPTION, $stats, false );
	}

	/**
	 * Current timestamp, via the injected clock when present.
	 *
	 * @return int
	 */
	private function now() {
		return null !== $this->clock ? (int) call_user_func( $this->clock ) : time();
	}
}
