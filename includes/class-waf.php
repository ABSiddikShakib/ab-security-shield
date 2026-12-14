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
 * - block: matches get a generic 403 with no rule details.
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
	 * Current mode: 'monitor' (default) or 'block'.
	 *
	 * @return string
	 */
	public function mode() {
		return 'block' === Settings::get( 'waf_mode', 'monitor' ) ? 'block' : 'monitor';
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

		$hit = $this->evaluate( $request );

		if ( null === $hit ) {
			return null;
		}

		$mode = $this->mode();
		$this->record_hit( $hit, $request, $mode );

		if ( 'block' === $mode ) {
			// Plain English, deliberately untranslated: the WAF
			// runs at plugins_loaded priority 1, before init, and
			// translating here triggers WordPress's
			// _load_textdomain_just_in_time notice.
			$message = 'Your request was blocked by this site\'s security rules. If you believe this is a mistake, please contact the site owner.';

			if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
				// Core's XML-RPC wp_die handler needs
				// $wp_xmlrpc_server, which xmlrpc.php only
				// creates after plugins_loaded; at this point
				// wp_die() would die silently with HTTP 200.
				// Send the generic 403 as an XML-RPC fault
				// directly instead.
				status_header( 403 );
				header( 'Content-Type: text/xml; charset=UTF-8' );
				echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
					. '<methodResponse><fault><value><struct>'
					. '<member><name>faultCode</name><value><int>403</int></value></member>'
					. '<member><name>faultString</name><value><string>' . esc_html( $message ) . '</string></value></member>'
					. '</struct></value></fault></methodResponse>';
				exit;
			}

			wp_die(
				esc_html( $message ),
				esc_html( 'Forbidden' ),
				array( 'response' => 403 )
			);
		}

		return $hit;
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
		$content_relief = $can_edit && ( null !== $route || $admin_ajax );

		// WooCommerce context earns FIELD-level relief in the
		// parameter/body scan, never whole-body exemption.
		$woo_context = self::is_woocommerce_context( $path, $request );

		$enabled = $this->enabled_categories();

		if ( empty( $enabled ) ) {
			return null;
		}

		// Scanner rules inspect the User-Agent only.
		if ( in_array( 'scanner', $enabled, true )
			&& isset( $request['user_agent'] ) && is_string( $request['user_agent'] ) ) {
			$hit = self::match_rules( self::normalize( $request['user_agent'] ), array( 'scanner' ) );
			if ( null !== $hit ) {
				$hit['source'] = 'user_agent';
				return $hit;
			}
		}

		$body_categories = array_values( array_diff( $enabled, array( 'scanner' ) ) );

		if ( empty( $body_categories ) ) {
			return null;
		}

		// URI (path + query string). The core search parameter
		// is removed for SQLi/LFI purposes only on front-end
		// GET searches (see scan_params).
		$search_exempt = 'GET' === $method
			&& ! self::is_wp_admin_path( $path )
			&& null === $route;
		$uri_to_scan   = $search_exempt ? self::uri_without_search_param( $uri ) : $uri;
		$hit           = self::match_rules( self::normalize( $uri_to_scan ), $body_categories );
		if ( null !== $hit ) {
			$hit['source'] = 'uri';
			return $hit;
		}

		// GET parameters (names scanned too, like POST).
		if ( isset( $request['get'] ) && is_array( $request['get'] ) ) {
			$hit = $this->scan_params( $request['get'], $body_categories, true, $search_exempt, false, $content_relief );
			if ( null !== $hit ) {
				$hit['source'] = 'get';
				return $hit;
			}
		}

		// Form parameters on write methods.
		if ( in_array( $method, array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true )
			&& isset( $request['post'] ) && is_array( $request['post'] ) && ! empty( $request['post'] ) ) {
			$hit = $this->scan_params( $request['post'], $body_categories, true, false, $woo_context, $content_relief );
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
				$hit = $this->scan_raw_body( $request['raw_body'], $content_type, $body_categories, $woo_context, $content_relief );
				if ( null !== $hit ) {
					$hit['source'] = 'raw_body';
					return $hit;
				}
			}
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
		$raw_body = '';
		if ( in_array( $method, array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true )
			&& false === strpos( strtolower( $content_type ), 'multipart/' ) ) {
			$body = file_get_contents( 'php://input', false, null, 0, self::MAX_BODY_LENGTH );
			if ( is_string( $body ) ) {
				$raw_body = $body;
			}
		}

		return array(
			'uri'                => $uri,
			'get'                => $get,
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.NonceVerification.Missing -- Read-only inspection; a nonce cannot exist on attacker requests. Values are never output or stored.
			'post'               => isset( $_POST ) && is_array( $_POST ) ? wp_unslash( $_POST ) : array(), // phpcs:ignore WordPress.Security.NonceVerification.Missing -- See above.
			'raw_body'           => $raw_body,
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
	 * @return array<string,string>|null
	 */
	private function scan_params( array $params, array $categories, $scan_keys = false, $search_exempt = false, $woo_context = false, $content_relief = false ) {
		$leaves = array();
		$this->collect_leaves( $params, $leaves );

		return $this->scan_leaves( $leaves, $categories, $scan_keys, $search_exempt, $woo_context, $content_relief );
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
	 * @return array<string,string>|null
	 */
	private function scan_leaves( array $leaves, array $categories, $scan_keys = false, $search_exempt = false, $woo_context = false, $content_relief = false ) {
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

			$hit = self::match_rules( self::normalize( $text, self::MAX_VALUE_LENGTH + 200 ), $leaf_categories );

			if ( null !== $hit ) {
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
	 * @return array<string,string>|null
	 */
	private function scan_raw_body( $raw_body, $content_type, array $categories, $woo_context, $content_relief ) {
		$body    = substr( $raw_body, 0, self::MAX_BODY_LENGTH );
		$trimmed = ltrim( $body );
		$is_json = false !== strpos( $content_type, 'json' )
			|| ( '' !== $trimmed && ( '{' === $trimmed[0] || '[' === $trimmed[0] ) );
		$is_xml  = false !== strpos( $content_type, 'xml' )
			|| ( '' !== $trimmed && '<' === $trimmed[0] );

		if ( $is_json ) {
			$decoded = json_decode( $body, true, 64 );

			if ( is_array( $decoded ) ) {
				return $this->scan_params( $decoded, $categories, true, false, $woo_context, $content_relief );
			}

			if ( is_string( $decoded ) ) {
				return self::match_rules( self::normalize( $decoded ), $categories );
			}

			// Parse failure: inspect the raw text, bounded,
			// with sensitive assignments removed.
			$body = self::strip_sensitive_assignments( $body );
			return self::match_rules_chunked( $body, $categories );
		}

		if ( $is_xml ) {
			return $this->scan_xml_body( $body, $categories, $woo_context, $content_relief );
		}

		// Plain text / form-encoded without parsed params.
		if ( false !== strpos( $content_type, 'application/x-www-form-urlencoded' ) ) {
			$parsed = array();
			parse_str( $body, $parsed );
			if ( ! empty( $parsed ) ) {
				return $this->scan_params( $parsed, $categories, true, false, $woo_context, $content_relief );
			}
		}

		return self::match_rules_chunked( self::strip_sensitive_assignments( $body ), $categories );
	}

	/**
	 * Scan an XML body by regex extraction (never parsed).
	 *
	 * @param string   $body           Raw XML, size-capped.
	 * @param string[] $categories     Enabled categories.
	 * @param bool     $woo_context    Checkout-field relief.
	 * @param bool     $content_relief Editor content-field relief.
	 * @return array<string,string>|null
	 */
	private function scan_xml_body( $body, array $categories, $woo_context, $content_relief ) {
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
			if ( null !== $hit ) {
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
			return self::match_rules_chunked( self::strip_sensitive_assignments( $body ), $categories );
		}

		return $this->scan_leaves( $leaves, $categories, true, false, $woo_context, $content_relief );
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
	 * @param string   $text       Normalized text.
	 * @param string[] $categories Categories to test.
	 * @return array<string,string>|null
	 */
	private static function match_rules( $text, array $categories ) {
		if ( '' === $text ) {
			return null;
		}

		$rules = self::rules();

		foreach ( $categories as $category ) {
			if ( ! isset( $rules[ $category ] ) ) {
				continue;
			}

			foreach ( $rules[ $category ] as $rule_id => $pattern ) {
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
		$this->record_stat( 'block' === $mode ? 'blocked' : 'monitored' );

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

		if ( 'block' === $mode ) {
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
				'WAF monitor: request matching rule %1$s (%2$s) on path %3$s from IP %4$s was allowed (monitor mode).',
				$hit['rule'],
				$label,
				$path,
				'' !== $ip ? $ip : 'unknown'
			);
			$event       = 'waf_monitored';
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
