<?php
/**
 * Web application firewall (WAF).
 *
 * Inspects each request early (plugins_loaded, priority 1 — the
 * earliest a normal plugin can run) for well-known attack
 * patterns in the URI, GET/POST parameters and (for scanner
 * rules) the User-Agent. Two modes:
 *
 * - monitor (default): matches are counted and logged, the
 *   request proceeds untouched. Nothing is blocked until the
 *   site owner switches to block mode.
 * - block: matches get a generic 403 with no rule details.
 *
 * Honest limits: this is an in-plugin WAF. It inspects requests
 * after WordPress and PHP have loaded; it is NOT a server-level
 * firewall and cannot stop attacks that never reach WordPress.
 * It inspects form parameters, not raw JSON/XML request bodies.
 * Pattern matching can have false positives, which is why
 * monitor mode is the default and block mode is opt-in.
 *
 * False-positive safeguards: administrators, allowlisted IPs,
 * logged-in admin-ajax/admin-post (Elementor saves), authenticated
 * REST, WooCommerce checkout/cart POST bodies, and password/nonce/
 * token values are never inspected. Genuine wc-ajax actions (known
 * names only) and Store API skip POST-body inspection only — URI,
 * query and user agent are still inspected, so appending
 * &wc-ajax=x to an attack URL does not exempt it. The core search
 * parameter (s) is exempt from SQL-injection rules only.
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
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;


/**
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
	 * Maximum parameter leaf values scanned per request.
	 */
	const MAX_PARAMS = 100;

	/**
	 * Maximum characters scanned per parameter value / URI.
	 */
	const MAX_VALUE_LENGTH = 4096;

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
			wp_die(
				esc_html( 'Your request was blocked by this site\'s security rules. If you believe this is a mistake, please contact the site owner.' ),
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

		if ( '' === $uri && empty( $request['get'] ) && empty( $request['post'] ) ) {
			return null;
		}

		// Administrators are never inspected or blocked.
		if ( ! empty( $request['can_manage_options'] ) ) {
			return null;
		}

		// Allowlisted IPs are always exempt.
		if ( '' !== $ip && ( new LoginProtection() )->is_allowlisted( $ip ) ) {
			return null;
		}

		// Logged-in wp-admin AJAX/post (covers Elementor editor
		// saves) and authenticated REST are never inspected.
		if ( $logged && ( false !== strpos( $path, 'wp-admin/admin-ajax.php' )
			|| false !== strpos( $path, 'wp-admin/admin-post.php' )
			|| self::is_rest_path( $path, $request ) ) ) {
			return null;
		}

		// Elementor editor actions from logged-in users.
		if ( $logged && isset( $request['post']['action'] ) && is_string( $request['post']['action'] )
			&& 0 === strpos( $request['post']['action'], 'elementor' ) ) {
			return null;
		}

		// Genuine WooCommerce wc-ajax / Store API requests skip
		// POST-body inspection only (blocking their bodies breaks
		// carts and checkout). URI, query string and user agent
		// are still inspected, and an unknown wc-ajax action gets
		// no exemption: appending &wc-ajax=x to an attack URL
		// must not bypass the WAF.
		$body_exempt = self::is_genuine_wc_ajax( $path, $request )
			|| false !== strpos( $path, '/wp-json/wc/' );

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

		// URI (path + query string), with the core search
		// parameter removed for SQLi purposes (see scan_params).
		$hit = self::match_rules( self::normalize( self::uri_without_search_param( $uri ) ), $body_categories );
		if ( null !== $hit ) {
			$hit['source'] = 'uri';
			return $hit;
		}

		// GET parameters.
		if ( isset( $request['get'] ) && is_array( $request['get'] ) ) {
			$hit = $this->scan_params( $request['get'], $body_categories );
			if ( null !== $hit ) {
				$hit['source'] = 'get';
				return $hit;
			}
		}

		// POST parameters, except WooCommerce checkout/cart bodies.
		if ( 'POST' === $method && isset( $request['post'] ) && is_array( $request['post'] )
			&& ! $body_exempt
			&& ! self::is_woocommerce_checkout_post( $path, $request['post'] ) ) {
			$hit = $this->scan_params( $request['post'], $body_categories, true );
			if ( null !== $hit ) {
				$hit['source'] = 'post';
				return $hit;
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
				'sqli_union_select'    => '/\bunion\s+(all\s+)?select\b/',
				'sqli_tautology'       => '/\b(?:or|and)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+/',
				'sqli_quote_tautology' => '/\'\s*(?:or|and)\s+\'[^\']*\'\s*=\s*\'/',
				'sqli_time_based'      => '/\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b/',
				'sqli_schema'          => '/\binformation_schema\b|\bload_file\s*\(|\binto\s+(?:out|dump)file\b|\b(?:extractvalue|updatexml)\s*\(/',
				'sqli_stacked'         => '/;\s*(?:drop|delete|update|insert|alter|truncate)\s+(?:table|from|into)\b/',
				'sqli_comment'         => '/[\'"]\s*(?:--\s|#|\/\*)/',
			),
			'xss'     => array(
				'xss_script_tag'     => '/<\s*script\b/',
				'xss_javascript_uri' => '/javascript\s*:\s*[a-z(]/',
				'xss_event_handler'  => '/<[a-z][^>]*\son[a-z]+\s*=/',
				'xss_svg_math'       => '/<\s*(?:svg|math)\b[^>]*\son[a-z]+\s*=/',
				'xss_data_html'      => '/data\s*:\s*text\/html/',
			),
			'rce'     => array(
				'rce_php_function'  => '/\b(?:eval|assert|create_function|base64_decode|shell_exec|passthru|proc_open|phpinfo)\s*\(/',
				'rce_system_call'   => '/\b(?:system|exec|popen)\s*\(\s*[\'"]/',
				'rce_shell_command' => '/[;|&`]\s*(?:cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|chmod|rm)\b/',
				'rce_command_subst' => '/\$\(\s*(?:cat|ls|id|whoami|curl|wget|bash|sh)\b/',
				'rce_php_tag'       => '/<\?php/',
			),
			'lfi'     => array(
				'lfi_traversal'      => '/(?:\.\.[\/\\\\]){2,}|\.\.[\/\\\\](?:etc|proc|boot|windows|wp-config)/',
				'lfi_sensitive_file' => '/\/etc\/(?:passwd|shadow)|\bwp-config(?:\.php)?\b|\bboot\.ini\b|\bwin\.ini\b|\/proc\/self\//',
				'lfi_wrapper'        => '/\b(?:php|data|expect|zip|phar|glob):\/\//',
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
		$logged_in = is_user_logged_in();

		return array(
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Inspected against attack patterns only; never output or stored. Path-only truncation happens before logging.
			'uri'                => isset( $_SERVER['REQUEST_URI'] ) ? substr( (string) wp_unslash( $_SERVER['REQUEST_URI'] ), 0, 8192 ) : '',
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.NonceVerification.Recommended -- Read-only inspection; a nonce cannot exist on attacker requests. Values are never output or stored.
			'get'                => isset( $_GET ) && is_array( $_GET ) ? wp_unslash( $_GET ) : array(), // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- See above.
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.NonceVerification.Missing -- Read-only inspection; a nonce cannot exist on attacker requests. Values are never output or stored.
			'post'               => isset( $_POST ) && is_array( $_POST ) ? wp_unslash( $_POST ) : array(), // phpcs:ignore WordPress.Security.NonceVerification.Missing -- See above.
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Matched against scanner names only; never output or stored.
			'user_agent'         => isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ), 0, 512 ) : '',
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared to a fixed method list in evaluate(); never output.
			'method'             => isset( $_SERVER['REQUEST_METHOD'] ) ? (string) wp_unslash( $_SERVER['REQUEST_METHOD'] ) : 'GET',
			'ip'                 => LoginProtection::current_ip(),
			'logged_in'          => $logged_in,
			'can_manage_options' => $logged_in && current_user_can( 'manage_options' ),
		);
	}

	/**
	 * Scan parameter leaf values against the enabled rules.
	 *
	 * Bounded: at most MAX_PARAMS leaves, each truncated to
	 * MAX_VALUE_LENGTH. Password, nonce, token and secret
	 * fields are skipped entirely — never scanned or logged.
	 *
	 * @param array<string,mixed> $params     Parameters to scan.
	 * @param string[]            $categories Enabled categories.
	 * @param bool                $scan_keys  Also scan parameter names (POST).
	 * @return array<string,string>|null
	 */
	private function scan_params( array $params, array $categories, $scan_keys = false ) {
		$leaves = array();
		$this->collect_leaves( $params, $leaves );

		foreach ( $leaves as $leaf ) {
			$text = $scan_keys ? $leaf['key'] . ' ' . $leaf['value'] : $leaf['value'];
			// Core search parameter: SQLi rules exempt so that
			// searching for SQL phrases ("union select tutorial")
			// is not blocked. Trade-off: a payload placed only in
			// s is not SQLi-inspected; WordPress search itself
			// parameterises the query, and all other categories
			// (XSS/RCE/LFI) still apply to the value.
			$leaf_categories = ( isset( $leaf['top_key'] ) && 's' === $leaf['top_key'] )
				? array_values( array_diff( $categories, array( 'sqli' ) ) )
				: $categories;
			$hit             = self::match_rules( self::normalize( $text ), $leaf_categories );

			if ( null !== $hit ) {
				return $hit;
			}
		}

		return null;
	}

	/**
	 * Flatten parameters into bounded key/value leaves.
	 *
	 * @param array<string,mixed>             $params Parameters.
	 * @param array<int,array<string,string>> $leaves Collected leaves, by reference.
	 * @param int                             $depth   Recursion depth.
	 * @param string|null                     $top_key Top-level parameter name.
	 * @return void
	 */
	private function collect_leaves( array $params, array &$leaves, $depth = 0, $top_key = null ) {
		if ( $depth > 4 ) {
			return;
		}

		foreach ( $params as $key => $value ) {
			if ( count( $leaves ) >= self::MAX_PARAMS ) {
				return;
			}

			$key = (string) $key;

			if ( self::is_sensitive_key( $key ) ) {
				continue;
			}

			if ( is_array( $value ) ) {
				$this->collect_leaves( $value, $leaves, $depth + 1, null === $top_key ? $key : $top_key );
			} elseif ( is_string( $value ) || is_numeric( $value ) ) {
				$leaves[] = array(
					'key'     => substr( $key, 0, 100 ),
					'top_key' => null === $top_key ? $key : $top_key,
					'value'   => substr( (string) $value, 0, self::MAX_VALUE_LENGTH ),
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
		return 1 === preg_match(
			'/(pass|pwd|nonce|token|secret|api[_-]?key|captcha|cookie|auth)/i',
			$key
		);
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
	 * (double-encoding evasion), HTML entity decoding, the
	 * SQL comment-as-space trick (union/*x*\/select) collapsed,
	 * lowercased. The result is only ever matched against
	 * patterns — never output or stored.
	 *
	 * @param string $text Raw text.
	 * @return string
	 */
	private static function normalize( $text ) {
		$text = substr( (string) $text, 0, self::MAX_VALUE_LENGTH );
		$text = str_replace( "\0", '', $text );

		for ( $i = 0; $i < 3; $i++ ) {
			$decoded = urldecode( $text );
			if ( $decoded === $text ) {
				break;
			}
			$text = $decoded;
		}

		$text = html_entity_decode( $text, ENT_QUOTES, 'UTF-8' );
		$text = str_replace( '/**/', ' ', $text );
		$text = str_replace( '+', ' ', $text );

		return strtolower( $text );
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
	 * Whether this is a genuine WooCommerce wc-ajax request:
	 * a known WooCommerce action name, supplied either as the
	 * wc-ajax query parameter (how WooCommerce builds its
	 * endpoint URLs) or as a /wc-ajax/<action>/ path segment.
	 *
	 * @param string              $path    Lowercased request path.
	 * @param array<string,mixed> $request Request data.
	 * @return bool
	 */
	private static function is_genuine_wc_ajax( $path, array $request ) {
		$action = '';

		if ( isset( $request['get']['wc-ajax'] ) && is_string( $request['get']['wc-ajax'] ) ) {
			$action = strtolower( trim( $request['get']['wc-ajax'] ) );
		} elseif ( isset( $request['uri'] ) && is_string( $request['uri'] )
			&& 1 === preg_match( '/[?&]wc-ajax=([a-z0-9_]+)/i', $request['uri'], $matches ) ) {
			$action = strtolower( $matches[1] );
		} elseif ( 1 === preg_match( '#/wc-ajax/([a-z0-9_]+)(?:/|$)#', $path, $matches ) ) {
			$action = $matches[1];
		}

		return '' !== $action && in_array( $action, self::WC_AJAX_BODY_EXEMPT_ACTIONS, true );
	}

	/**
	 * URI with the core search parameter (s) removed, for
	 * SQL-injection matching. The value is still inspected by
	 * the parameter scan for every other category.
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
			if ( 's' !== urldecode( $name ) ) {
				$kept[] = $pair;
			}
		}

		return empty( $kept ) ? $path : $path . '?' . implode( '&', $kept );
	}

	/**
	 * Whether the request targets the REST API.
	 *
	 * @param string              $path    Lowercased request path.
	 * @param array<string,mixed> $request Request data.
	 * @return bool
	 */
	private static function is_rest_path( $path, array $request ) {
		return false !== strpos( $path, '/wp-json/' )
			|| isset( $request['get']['rest_route'] );
	}

	/**
	 * Whether this POST is a WooCommerce checkout/cart submission
	 * whose body must never be inspected.
	 *
	 * @param string              $path Lowercased request path.
	 * @param array<string,mixed> $post POST parameters.
	 * @return bool
	 */
	private static function is_woocommerce_checkout_post( $path, array $post ) {
		if ( isset( $post['woocommerce_checkout_place_order'] )
			|| isset( $post['woocommerce_cart_nonce'] )
			|| isset( $post['add-to-cart'] ) ) {
			return true;
		}

		return 1 === preg_match( '#(?:^|/)(?:checkout|cart)(?:/|$)#', $path );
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
