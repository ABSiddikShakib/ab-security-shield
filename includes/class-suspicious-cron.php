<?php
/**
 * Suspicious scheduled-task (WP-Cron) analysis.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
 * Suspicious scheduled-task (WP-Cron) analysis.
 *
 * Malware persistence often hides in WP-Cron: a hook nobody
 * recognises, firing a callback that fetches or executes remote
 * code. This analyser is report-only and conservative:
 *
 * - Unknown hooks (not WordPress core, not this plugin, not a
 *   well-known plugin prefix) are MEDIUM review items, never
 *   proof of infection: any plugin may schedule its own hook,
 *   and a deactivated plugin can leave an orphaned event.
 * - Hooks with no registered callback at all are MEDIUM
 *   (orphaned); combined with suspicious arguments they rise.
 * - Suspicious arguments are HIGH: eval-like or shell function
 *   names, PHP code, external URLs, long base64 blobs, paths
 *   into uploads ending in .php, serialized objects. Argument
 *   VALUES are never stored or shown — only the reason category.
 * - Hook names that look like webshell markers are HIGH;
 *   random-looking names (long hex/base64-ish, no separators)
 *   are MEDIUM.
 * - Recently added hooks are MEDIUM: first-seen times are
 *   tracked in an option (hook name + timestamp only, capped).
 *   The very first observation seeds the tracker silently, so
 *   installing this plugin does not flag every existing hook;
 *   hooks first seen afterwards are flagged for 7 days.
 *
 * Nothing is unscheduled or deleted automatically.
 */

/**
 * Analyses the WP-Cron array for suspicious hooks.
 */
class SuspiciousCron {

	/**
	 * Option tracking first-seen hook times.
	 */
	const FIRST_SEEN_OPTION = 'abss_cron_first_seen';

	/**
	 * Maximum tracked hooks.
	 */
	const MAX_TRACKED_HOOKS = 500;

	/**
	 * How long a hook counts as recently added (7 days).
	 */
	const RECENT_SECONDS = 604800;

	/**
	 * Maximum cron events examined per check.
	 */
	const MAX_EVENTS = 1000;

	/**
	 * WordPress core cron hooks (never flagged as unknown).
	 */
	const CORE_HOOKS = array(
		'wp_version_check',
		'wp_update_plugins',
		'wp_update_themes',
		'wp_scheduled_delete',
		'delete_expired_transients',
		'wp_privacy_delete_old_export_files',
		'wp_scheduled_auto_draft_delete',
		'wp_site_health_scheduled_check',
		'recovery_mode_clean_expired_keys',
		'wp_https_detection',
		'do_pings',
		'publish_future_post',
		'wp_import_cleanup',
		'wp_delete_temp_updater_backups',
		'wp_orphan_comments_recount',
		'wp_update_user_counts',
		'wp_scheduled_split_terms',
		'wp_maybe_auto_update',
		'wp_scheduled_maybe_auto_update',
		'wp_fatal_error_handler_cleanup',
		'wp_privacy_cron',
		'wp_privacy_personal_data_cleanup_requests',
		'wp_oembed_cron',
		'wp_cron',
		'wp_network_version_check',
		'wp_network_update_plugins',
		'wp_network_update_themes',
		'wp_network_scheduled_delete',
	);

	/**
	 * Hook prefixes from widely used plugins/frameworks. A hook
	 * with one of these prefixes is treated as known (its
	 * arguments are still checked for suspicious content).
	 */
	const KNOWN_PREFIXES = array(
		'abss_',
		'woocommerce_',
		'wc_',
		'action_scheduler_',
		'as_',
		'jetpack_',
		'elementor',
		'wpforms_',
		'rank_math',
		'yoast',
		'wpseo_',
		'akismet_',
		'updraft',
		'wordfence',
		'ithemes',
		'backup',
		'wp_rocket',
		'litespeed',
		'cache',
		'google',
		'mailchimp',
		'stripe_',
		'paypal_',
		'edd_',
		'learndash',
		'wpml_',
		'icl_',
		'polylang',
		'fluent',
		'gravityforms',
		'gform_',
		'contact_form_7',
		'wpcf7_',
	);

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Callback-existence checker: fn(string $hook): bool|null
	 * (null = cannot tell). Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $callback_checker;

	/**
	 * Site host for external-URL argument checks.
	 *
	 * @var string
	 */
	private $site_host;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock            Optional clock for tests.
	 * @param callable|null $callback_checker Optional checker for tests.
	 * @param string        $site_host        Site host ('' = any absolute URL is external).
	 */
	public function __construct( $clock = null, $callback_checker = null, $site_host = '' ) {
		$this->clock            = $clock;
		$this->callback_checker = $callback_checker;
		$this->site_host        = strtolower( (string) $site_host );
	}

	/**
	 * Whether a hook is core / this plugin / a known prefix.
	 *
	 * @param string $hook Cron hook name.
	 * @return bool
	 */
	public static function is_known_hook( $hook ) {
		$hook = (string) $hook;
		if ( in_array( $hook, self::CORE_HOOKS, true ) ) {
			return true;
		}
		foreach ( self::KNOWN_PREFIXES as $prefix ) {
			if ( 0 === strpos( $hook, $prefix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Suspicious-argument reason categories for one event's
	 * args. Values themselves are never returned.
	 *
	 * @param mixed $args Cron event arguments.
	 * @return string[] Reason codes.
	 */
	public function suspicious_arg_reasons( $args ) {
		$reasons = array();
		$strings = array();
		$this->collect_strings( $args, $strings, 0 );
		foreach ( $strings as $value ) {
			if ( 1 === preg_match( '/\b(?:eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_open|base64_decode|gzinflate|call_user_func)\s*\(/i', $value )
				|| 1 === preg_match( '/<\?php/i', $value ) ) {
				$reasons['eval_like'] = true;
			}
			if ( preg_match_all( '#https?://([a-z0-9.-]+)#i', $value, $hosts ) ) {
				foreach ( $hosts[1] as $host ) {
					$host = strtolower( $host );
					if ( '' === $this->site_host || $host !== $this->site_host ) {
						$reasons['external_url'] = true;
					}
				}
			}
			if ( 1 === preg_match( '/[A-Za-z0-9+\/]{200,}={0,2}/', $value ) ) {
				$reasons['encoded_blob'] = true;
			}
			if ( 1 === preg_match( '#uploads/[^"\']*\.(?:php|phtml|php\d|phar)\b#i', $value ) ) {
				$reasons['uploads_php_path'] = true;
			}
			if ( 1 === preg_match( '/(^|;)O:\d+:"/', $value ) ) {
				$reasons['serialized_object'] = true;
			}
		}
		return array_keys( $reasons );
	}

	/**
	 * Analyse a WP-Cron array.
	 *
	 * @param array<string,mixed> $cron_array _get_cron_array() shape:
	 *                                        timestamp => hook => key => {schedule,args}.
	 * @param bool                $track_first_seen Update the first-seen tracker.
	 * @return array{checked:int,truncated:bool,findings:array<int,array{hook:string,rule:string,severity:string,label:string,next_run:int,schedule:string}>}
	 */
	public function analyze( array $cron_array, $track_first_seen = true ) {
		$now      = $this->now();
		$findings = array();
		$checked  = 0;
		$seen     = array();

		// First-seen tracking: seed silently on first ever run.
		$tracker = get_option( self::FIRST_SEEN_OPTION, null );
		$seeded  = is_array( $tracker ) && isset( $tracker['seeded_at'] );
		$hooks   = $seeded && isset( $tracker['hooks'] ) && is_array( $tracker['hooks'] ) ? $tracker['hooks'] : array();

		foreach ( $cron_array as $timestamp => $events ) {
			if ( ! is_array( $events ) ) {
				continue;
			}
			foreach ( $events as $hook => $instances ) {
				$hook = (string) $hook;
				if ( isset( $seen[ $hook ] ) || ! is_array( $instances ) ) {
					continue;
				}
				$seen[ $hook ] = true;
				if ( $checked >= self::MAX_EVENTS ) {
					break 2;
				}
				++$checked;

				$first_seen = isset( $hooks[ $hook ] ) ? (int) $hooks[ $hook ] : 0;
				if ( 0 === $first_seen ) {
					$first_seen     = $now;
					$hooks[ $hook ] = $now;
				}
				$recently_added = $seeded && ( $now - $first_seen ) < self::RECENT_SECONDS
					&& $first_seen > (int) $tracker['seeded_at'];

				$schedule = '';
				$reasons  = array();
				foreach ( $instances as $instance ) {
					if ( ! is_array( $instance ) ) {
						continue;
					}
					if ( isset( $instance['schedule'] ) && is_string( $instance['schedule'] ) ) {
						$schedule = $instance['schedule'];
					}
					$args    = isset( $instance['args'] ) ? $instance['args'] : array();
					$reasons = array_merge( $reasons, $this->suspicious_arg_reasons( $args ) );
				}
				$reasons = array_values( array_unique( $reasons ) );

				$known        = self::is_known_hook( $hook );
				$has_callback = $this->has_callback( $hook );
				$next_run     = is_numeric( $timestamp ) ? (int) $timestamp : 0;

				// phpcs:ignore Generic.Strings.UnnecessaryStringConcat.Found -- Marker split so this file does not flag itself in the malware scan.
				if ( 1 === preg_match( '/(?:c99|r57|wso|b37' . '4k|webshell|backdoor|shell_exec|eval)/i' /* Split marker so this file does not flag itself in the malware scan. */, $hook ) ) {
					$findings[] = $this->finding( $hook, 'suspicious_cron_hook_name', 'high', __( 'Scheduled task hook name matches a webshell/backdoor marker', 'ab-security-shield' ), $next_run, $schedule );
				}
				if ( ! empty( $reasons ) ) {
					$findings[] = $this->finding(
						$hook,
						'suspicious_cron_args',
						'high',
						sprintf(
							/* translators: %s: comma-separated reason codes, never argument values. */
							__( 'Scheduled task arguments look suspicious (%s). Argument values are withheld; inspect the hook with a cron manager plugin.', 'ab-security-shield' ),
							implode( ', ', $reasons )
						),
						$next_run,
						$schedule
					);
				}
				if ( ! $known && false === $has_callback ) {
					$findings[] = $this->finding( $hook, 'suspicious_cron_orphaned', 'medium', __( 'Unknown scheduled task with no registered callback (orphaned event, or its plugin/theme is inactive or deleted)', 'ab-security-shield' ), $next_run, $schedule );
				} elseif ( ! $known ) {
					$findings[] = $this->finding( $hook, 'suspicious_cron_unknown', 'medium', __( 'Unknown scheduled task hook (not WordPress core or a recognised plugin prefix). Legitimate plugins schedule their own hooks — review, do not assume infection.', 'ab-security-shield' ), $next_run, $schedule );
				}
				if ( ! $known && $recently_added ) {
					$findings[] = $this->finding( $hook, 'suspicious_cron_recent', 'medium', __( 'Unknown scheduled task first seen within the last 7 days', 'ab-security-shield' ), $next_run, $schedule );
				}
				if ( ! $known && strlen( $hook ) >= 24
					&& 1 === preg_match( '/^[a-z0-9+\/_-]+$/i', $hook )
					&& false === strpos( $hook, '_' )
					&& 1 !== preg_match( '/[aeiou]/i', $hook ) ) {
					$findings[] = $this->finding( $hook, 'suspicious_cron_random_name', 'medium', __( 'Scheduled task hook name looks randomly generated', 'ab-security-shield' ), $next_run, $schedule );
				}
			}
		}

		if ( $track_first_seen ) {
			// Prune to the cap, oldest first; keep hooks still
			// scheduled even when old.
			if ( count( $hooks ) > self::MAX_TRACKED_HOOKS ) {
				asort( $hooks );
				foreach ( array_keys( $hooks ) as $tracked ) {
					if ( count( $hooks ) <= self::MAX_TRACKED_HOOKS ) {
						break;
					}
					if ( ! isset( $seen[ $tracked ] ) ) {
						unset( $hooks[ $tracked ] );
					}
				}
			}
			update_option(
				self::FIRST_SEEN_OPTION,
				array(
					'seeded_at' => $seeded ? (int) $tracker['seeded_at'] : $now,
					'hooks'     => $hooks,
				),
				false
			);
		}

		return array(
			'checked'   => $checked,
			'truncated' => $checked >= self::MAX_EVENTS,
			'findings'  => $findings,
		);
	}

	/**
	 * Build one finding row.
	 *
	 * @param string $hook     Hook name.
	 * @param string $rule     Rule ID.
	 * @param string $severity critical|high|medium.
	 * @param string $label    Human label.
	 * @param int    $next_run Next run timestamp.
	 * @param string $schedule Recurrence name or ''.
	 * @return array{hook:string,rule:string,severity:string,label:string,next_run:int,schedule:string}
	 */
	private function finding( $hook, $rule, $severity, $label, $next_run, $schedule ) {
		return array(
			'hook'     => substr( (string) $hook, 0, 128 ),
			'rule'     => $rule,
			'severity' => $severity,
			'label'    => $label,
			'next_run' => (int) $next_run,
			'schedule' => substr( (string) $schedule, 0, 64 ),
		);
	}

	/**
	 * Whether a callback is registered for a hook, or null when
	 * it cannot be determined.
	 *
	 * @param string $hook Hook name.
	 * @return bool|null
	 */
	private function has_callback( $hook ) {
		if ( null !== $this->callback_checker ) {
			$result = call_user_func( $this->callback_checker, $hook );
			return is_bool( $result ) ? $result : null;
		}
		if ( function_exists( 'has_action' ) ) {
			return (bool) has_action( $hook );
		}
		return null;
	}

	/**
	 * Collect string values from nested args, bounded.
	 *
	 * @param mixed    $value   Args value.
	 * @param string[] $strings Collected strings (by reference).
	 * @param int      $depth   Recursion depth.
	 * @return void
	 */
	private function collect_strings( $value, array &$strings, $depth ) {
		if ( $depth > 4 || count( $strings ) >= 50 ) {
			return;
		}
		if ( is_string( $value ) ) {
			$strings[] = substr( $value, 0, 4096 );
			return;
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $item ) {
				$this->collect_strings( $item, $strings, $depth + 1 );
			}
		} elseif ( is_object( $value ) ) {
			$strings[] = 'O:8:"object"';
		}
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
