<?php
/**
 * Suspicious-activity correlation over recent activity-log
 * events.
 *
 * Rules (all bounded, read-only, evaluated on insert of a
 * relevant event — no cron):
 *
 * (a) ip_attack_burst: failed logins + a lockout + WAF hits
 *     from the same IP within one hour.
 * (b) admin_login_after_lockouts: an administrator login
 *     shortly after lockouts (same or different IP).
 * (c) plugin_plus_admin_user: a plugin install/activate and
 *     an administrator creation/role elevation within
 *     10 minutes (same IP when both are known).
 * (d) settings_plus_new_admin: a settings change and a new
 *     administrator within 30 minutes (same IP when both
 *     are known).
 * (e) two_factor_disabled_admin_login: two-factor disabled
 *     and an administrator login for the same user within
 *     30 minutes (weakening then using the account).
 * (f) lockout_burst_multi_ip: 3+ lockouts for one username
 *     from 2+ different IPs within one hour (distributed
 *     guessing against a single account).
 *
 * A hit records a suspicious_activity event, which the
 * existing throttled email-alert system picks up. Hits are
 * deduplicated per rule + subject for the rule window via
 * a transient, so one incident produces one event/alert.
 * Correlation never blocks anything; it only reports.
 * It needs the activity log switched on (it correlates
 * stored events) and can be switched off in settings.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Correlates recent security events into suspicious-activity hits.
 */
class ActivityCorrelation {

	/**
	 * Event types that trigger a correlation check.
	 *
	 * @var string[]
	 */
	const TRIGGER_TYPES = array(
		'failed_login',
		'lockout_created',
		'waf_blocked',
		'waf_monitored',
		'bot_blocked',
		'admin_login',
		'plugin_installed',
		'plugin_activated',
		'user_created',
		'user_role_changed',
		'settings_changed',
		'settings_reset',
		'settings_imported',
		'two_factor_disabled',
	);

	/**
	 * Rule windows in seconds.
	 */
	const WINDOW_ATTACK_BURST = 3600;
	const WINDOW_ADMIN_LOGIN  = 3600;
	const WINDOW_PLUGIN_ADMIN = 600;
	const WINDOW_SETTINGS     = 1800;
	const WINDOW_TWO_FACTOR   = 1800;
	const WINDOW_MULTI_IP     = 3600;

	/**
	 * Hard cap on events fetched per check.
	 */
	const MAX_EVENTS = 200;

	/**
	 * Re-entrancy guard: emitting a suspicious_activity
	 * event must never trigger another correlation check.
	 *
	 * @var bool
	 */
	private static $running = false;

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
	 * Whether correlation is switched on.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'activity_correlation_enabled', true );
	}

	/**
	 * Check the rules after a relevant event was stored.
	 * Never throws; logging/alerting failures are swallowed
	 * so the recorded action can never break.
	 *
	 * @param string              $event_type  Trigger event type.
	 * @param array<string,mixed> $context     user_login / ip_address of the trigger.
	 * @param string              $description Trigger description.
	 * @return string[] Rule keys that fired (after dedupe).
	 */
	public function check_after_event( $event_type, array $context = array(), $description = '' ) {
		if ( self::$running || ! $this->is_enabled() || ! in_array( $event_type, self::TRIGGER_TYPES, true ) ) {
			return array();
		}

		try {
			$now     = $this->now();
			$trigger = array(
				'event_type'  => $event_type,
				'user_login'  => isset( $context['user_login'] ) ? (string) $context['user_login'] : '',
				'ip_address'  => isset( $context['ip_address'] ) ? (string) $context['ip_address'] : '',
				'description' => (string) $description,
				'created_at'  => gmdate( 'Y-m-d H:i:s', $now ),
			);

			// Cheap dedupe pre-checks for the IP/username
			// centric rules, so a flood from an already
			// reported IP does not even query.
			if ( in_array( $event_type, array( 'failed_login', 'lockout_created', 'waf_blocked', 'waf_monitored', 'bot_blocked' ), true )
				&& '' !== $trigger['ip_address']
				&& $this->is_deduped( 'ip_attack_burst', $trigger['ip_address'] ) ) {
				return array();
			}
			if ( 'admin_login' === $event_type
				&& $this->is_deduped( 'admin_login_after_lockouts', $trigger['user_login'] . '|' . $trigger['ip_address'] ) ) {
				return array();
			}

			$events = $this->recent_events( $now - self::WINDOW_ATTACK_BURST, $now );
			$hits   = self::evaluate( $events, $trigger, $now );
			$fired  = array();

			foreach ( $hits as $hit ) {
				if ( $this->is_deduped( $hit['rule'], $hit['subject'] ) ) {
					continue;
				}
				$this->mark_deduped( $hit['rule'], $hit['subject'], $hit['window'] );

				self::$running = true;
				( new ActivityLog( $this->clock ) )->log(
					'suspicious_activity',
					$hit['description'],
					array(
						'user_id'    => isset( $context['user_id'] ) ? (int) $context['user_id'] : 0,
						'user_login' => $trigger['user_login'],
						'ip_address' => $trigger['ip_address'],
					)
				);
				self::$running = false;

				$fired[] = $hit['rule'];
			}

			return $fired;
		} catch ( Throwable $e ) {
			self::$running = false;
			return array();
		}
	}

	/**
	 * Evaluate every rule against a set of recent events.
	 * Pure decision logic (plus an administrator lookup for
	 * user events), separated for testing.
	 *
	 * @param array<int,object|array<string,mixed>> $events  Recent events, any order.
	 * @param array<string,mixed>                   $trigger Trigger event.
	 * @param int                                   $now     Current Unix timestamp.
	 * @return array<int,array{rule:string,subject:string,window:int,description:string}>
	 */
	public static function evaluate( array $events, array $trigger, $now ) {
		$rows = array();
		foreach ( $events as $event ) {
			$row = self::normalise_event( $event );
			if ( null !== $row ) {
				$rows[] = $row;
			}
		}

		$trigger_row = self::normalise_event( $trigger );
		if ( null === $trigger_row ) {
			return array();
		}

		$hits = array();

		$hit = self::rule_ip_attack_burst( $rows, $trigger_row, (int) $now );
		if ( null !== $hit ) {
			$hits[] = $hit;
		}

		$hit = self::rule_admin_login_after_lockouts( $rows, $trigger_row, (int) $now );
		if ( null !== $hit ) {
			$hits[] = $hit;
		}

		$hit = self::rule_plugin_plus_admin_user( $rows, $trigger_row, (int) $now );
		if ( null !== $hit ) {
			$hits[] = $hit;
		}

		$hit = self::rule_settings_plus_new_admin( $rows, $trigger_row, (int) $now );
		if ( null !== $hit ) {
			$hits[] = $hit;
		}

		$hit = self::rule_two_factor_disabled_admin_login( $rows, $trigger_row, (int) $now );
		if ( null !== $hit ) {
			$hits[] = $hit;
		}

		$hit = self::rule_lockout_burst_multi_ip( $rows, $trigger_row, (int) $now );
		if ( null !== $hit ) {
			$hits[] = $hit;
		}

		return $hits;
	}

	/**
	 * Rule (a): failed logins + lockout + WAF hits, same IP, 1 hour.
	 *
	 * Failed-login entries are sampled (one per IP per
	 * 5 minutes), so 3 stored entries mean a sustained
	 * attempt, not three typos.
	 *
	 * @param array<int,array<string,mixed>> $rows    Recent events.
	 * @param array<string,mixed>            $trigger Trigger event.
	 * @param int                            $now     Current timestamp.
	 * @return array<string,mixed>|null
	 */
	private static function rule_ip_attack_burst( array $rows, array $trigger, $now ) {
		if ( ! in_array( $trigger['event_type'], array( 'failed_login', 'lockout_created', 'waf_blocked', 'waf_monitored', 'bot_blocked' ), true )
			|| '' === $trigger['ip_address'] ) {
			return null;
		}

		$failed   = 0;
		$lockouts = 0;
		$waf      = 0;

		foreach ( self::within( $rows, $now - self::WINDOW_ATTACK_BURST, $now ) as $row ) {
			if ( $row['ip_address'] !== $trigger['ip_address'] ) {
				continue;
			}
			if ( 'failed_login' === $row['event_type'] ) {
				++$failed;
			} elseif ( 'lockout_created' === $row['event_type'] ) {
				++$lockouts;
			} elseif ( in_array( $row['event_type'], array( 'waf_blocked', 'waf_monitored', 'bot_blocked' ), true ) ) {
				++$waf;
			}
		}

		if ( $failed < 3 || $lockouts < 1 || $waf < 1 ) {
			return null;
		}

		return array(
			'rule'        => 'ip_attack_burst',
			'subject'     => $trigger['ip_address'],
			'window'      => self::WINDOW_ATTACK_BURST,
			'description' => sprintf(
				/* translators: 1: IP address, 2: failed login count, 3: lockout count, 4: WAF hit count. */
				__( 'Suspicious activity: IP %1$s had %2$d failed logins, %3$d lockout(s) and %4$d WAF/bot-protection hit(s) within one hour. Review the activity log; consider blocklisting the IP.', 'ab-security-shield' ),
				$trigger['ip_address'],
				$failed,
				$lockouts,
				$waf
			),
		);
	}

	/**
	 * Rule (b): admin login shortly after lockouts.
	 *
	 * Fires on 2+ lockouts in the previous hour (any IP —
	 * an attacker who finally guessed right may log in
	 * from a different address) or 1+ lockout against the
	 * same username that just logged in.
	 *
	 * @param array<int,array<string,mixed>> $rows    Recent events.
	 * @param array<string,mixed>            $trigger Trigger event.
	 * @param int                            $now     Current timestamp.
	 * @return array<string,mixed>|null
	 */
	private static function rule_admin_login_after_lockouts( array $rows, array $trigger, $now ) {
		if ( 'admin_login' !== $trigger['event_type'] ) {
			return null;
		}

		$lockouts     = 0;
		$same_user    = 0;
		$same_ip      = 0;
		$window_start = $now - self::WINDOW_ADMIN_LOGIN;

		foreach ( self::within( $rows, $window_start, $now ) as $row ) {
			if ( 'lockout_created' !== $row['event_type'] ) {
				continue;
			}
			++$lockouts;
			if ( '' !== $trigger['user_login'] && $row['user_login'] === $trigger['user_login'] ) {
				++$same_user;
			}
			if ( '' !== $trigger['ip_address'] && $row['ip_address'] === $trigger['ip_address'] ) {
				++$same_ip;
			}
		}

		if ( $lockouts < 2 && $same_user < 1 ) {
			return null;
		}

		return array(
			'rule'        => 'admin_login_after_lockouts',
			'subject'     => $trigger['user_login'] . '|' . $trigger['ip_address'],
			'window'      => self::WINDOW_ADMIN_LOGIN,
			'description' => sprintf(
				/* translators: 1: username, 2: IP address, 3: lockout count, 4: lockouts from the same IP. */
				__( 'Suspicious activity: administrator %1$s logged in from %2$s shortly after %3$d lockout(s) in the previous hour (%4$d from the same IP). If this was not you, change administrator passwords and review users.', 'ab-security-shield' ),
				$trigger['user_login'],
				'' !== $trigger['ip_address'] ? $trigger['ip_address'] : __( 'an unknown IP', 'ab-security-shield' ),
				$lockouts,
				$same_ip
			),
		);
	}

	/**
	 * Rule (c): plugin install/activate + admin creation/elevation.
	 *
	 * @param array<int,array<string,mixed>> $rows    Recent events.
	 * @param array<string,mixed>            $trigger Trigger event.
	 * @param int                            $now     Current timestamp.
	 * @return array<string,mixed>|null
	 */
	private static function rule_plugin_plus_admin_user( array $rows, array $trigger, $now ) {
		if ( ! in_array( $trigger['event_type'], array( 'plugin_installed', 'plugin_activated', 'user_created', 'user_role_changed' ), true ) ) {
			return null;
		}

		$plugin_event = null;
		$admin_event  = null;

		foreach ( self::within( $rows, $now - self::WINDOW_PLUGIN_ADMIN, $now ) as $row ) {
			if ( null === $plugin_event && in_array( $row['event_type'], array( 'plugin_installed', 'plugin_activated' ), true ) ) {
				$plugin_event = $row;
			}
			if ( null === $admin_event && self::is_admin_user_event( $row ) ) {
				$admin_event = $row;
			}
		}

		if ( null === $plugin_event || null === $admin_event || ! self::ips_compatible( $plugin_event, $admin_event ) ) {
			return null;
		}

		return array(
			'rule'        => 'plugin_plus_admin_user',
			'subject'     => $admin_event['user_login'],
			'window'      => self::WINDOW_PLUGIN_ADMIN,
			'description' => sprintf(
				/* translators: %s: administrator username. */
				__( 'Suspicious activity: a plugin was installed/activated and administrator %s was created or promoted within 10 minutes. If you did not do both, review plugins and users now.', 'ab-security-shield' ),
				$admin_event['user_login']
			),
		);
	}

	/**
	 * Rule (d): settings change + new administrator.
	 *
	 * @param array<int,array<string,mixed>> $rows    Recent events.
	 * @param array<string,mixed>            $trigger Trigger event.
	 * @param int                            $now     Current timestamp.
	 * @return array<string,mixed>|null
	 */
	private static function rule_settings_plus_new_admin( array $rows, array $trigger, $now ) {
		if ( ! in_array( $trigger['event_type'], array( 'settings_changed', 'settings_reset', 'settings_imported', 'user_created' ), true ) ) {
			return null;
		}

		$settings_event = null;
		$admin_event    = null;

		foreach ( self::within( $rows, $now - self::WINDOW_SETTINGS, $now ) as $row ) {
			if ( null === $settings_event && in_array( $row['event_type'], array( 'settings_changed', 'settings_reset', 'settings_imported' ), true ) ) {
				$settings_event = $row;
			}
			if ( null === $admin_event && 'user_created' === $row['event_type'] && self::is_admin_user_event( $row ) ) {
				$admin_event = $row;
			}
		}

		if ( null === $settings_event || null === $admin_event || ! self::ips_compatible( $settings_event, $admin_event ) ) {
			return null;
		}

		return array(
			'rule'        => 'settings_plus_new_admin',
			'subject'     => $admin_event['user_login'],
			'window'      => self::WINDOW_SETTINGS,
			'description' => sprintf(
				/* translators: %s: administrator username. */
				__( 'Suspicious activity: Security Shield settings changed and new administrator %s was created within 30 minutes. If you did not do both, review settings and users now.', 'ab-security-shield' ),
				$admin_event['user_login']
			),
		);
	}

	/**
	 * Rule (e): two-factor disabled + admin login, same user, 30 min.
	 *
	 * @param array<int,array<string,mixed>> $rows    Recent events.
	 * @param array<string,mixed>            $trigger Trigger event.
	 * @param int                            $now     Current timestamp.
	 * @return array<string,mixed>|null
	 */
	private static function rule_two_factor_disabled_admin_login( array $rows, array $trigger, $now ) {
		if ( ! in_array( $trigger['event_type'], array( 'two_factor_disabled', 'admin_login' ), true ) ) {
			return null;
		}

		$disabled = null;
		$login    = null;

		foreach ( self::within( $rows, $now - self::WINDOW_TWO_FACTOR, $now ) as $row ) {
			if ( null === $disabled && 'two_factor_disabled' === $row['event_type'] ) {
				$disabled = $row;
			}
			if ( null === $login && 'admin_login' === $row['event_type'] ) {
				$login = $row;
			}
		}

		if ( null === $disabled || null === $login
			|| '' === $disabled['user_login']
			|| $disabled['user_login'] !== $login['user_login'] ) {
			return null;
		}

		return array(
			'rule'        => 'two_factor_disabled_admin_login',
			'subject'     => $login['user_login'],
			'window'      => self::WINDOW_TWO_FACTOR,
			'description' => sprintf(
				/* translators: %s: administrator username. */
				__( 'Suspicious activity: two-factor authentication was disabled for administrator %s and the account logged in within 30 minutes. If you did not do both, re-enable two-factor and change the password.', 'ab-security-shield' ),
				$login['user_login']
			),
		);
	}

	/**
	 * Rule (f): 3+ lockouts, one username, 2+ IPs, one hour.
	 *
	 * @param array<int,array<string,mixed>> $rows    Recent events.
	 * @param array<string,mixed>            $trigger Trigger event.
	 * @param int                            $now     Current timestamp.
	 * @return array<string,mixed>|null
	 */
	private static function rule_lockout_burst_multi_ip( array $rows, array $trigger, $now ) {
		if ( 'lockout_created' !== $trigger['event_type'] || '' === $trigger['user_login'] ) {
			return null;
		}

		$lockouts = 0;
		$ips      = array();

		foreach ( self::within( $rows, $now - self::WINDOW_MULTI_IP, $now ) as $row ) {
			if ( 'lockout_created' !== $row['event_type'] || $row['user_login'] !== $trigger['user_login'] ) {
				continue;
			}
			++$lockouts;
			if ( '' !== $row['ip_address'] ) {
				$ips[ $row['ip_address'] ] = true;
			}
		}

		if ( $lockouts < 3 || count( $ips ) < 2 ) {
			return null;
		}

		return array(
			'rule'        => 'lockout_burst_multi_ip',
			'subject'     => $trigger['user_login'],
			'window'      => self::WINDOW_MULTI_IP,
			'description' => sprintf(
				/* translators: 1: username, 2: lockout count, 3: distinct IP count. */
				__( 'Suspicious activity: account %1$s was locked out %2$d times from %3$d different IP addresses within one hour (distributed guessing). Review the activity log and consider a stronger password and two-factor authentication.', 'ab-security-shield' ),
				$trigger['user_login'],
				$lockouts,
				count( $ips )
			),
		);
	}

	/**
	 * Whether an event is an administrator creation or a
	 * role elevation to administrator.
	 *
	 * The stored description is checked first (fast, and
	 * what the admin sees); because descriptions are
	 * translated, a current-role lookup by username is the
	 * locale-independent fallback.
	 *
	 * @param array<string,mixed> $row Normalised event.
	 * @return bool
	 */
	private static function is_admin_user_event( array $row ) {
		if ( 'user_created' === $row['event_type'] ) {
			if ( 1 === preg_match( '/with role (.+)\.$/', $row['description'], $matches ) ) {
				$roles = array_map( 'trim', explode( ',', $matches[1] ) );
				if ( in_array( 'administrator', $roles, true ) ) {
					return true;
				}
			}
			return self::user_is_administrator( $row['user_login'] );
		}

		if ( 'user_role_changed' === $row['event_type'] ) {
			if ( 1 === preg_match( '/changed from (.+) to ([a-z0-9_-]+)\.$/', $row['description'], $matches ) ) {
				$old_roles = array_map( 'trim', explode( ',', $matches[1] ) );
				return 'administrator' === $matches[2] && ! in_array( 'administrator', $old_roles, true );
			}
			return self::user_is_administrator( $row['user_login'] );
		}

		return false;
	}

	/**
	 * Whether a username currently belongs to an administrator.
	 *
	 * @param string $user_login Username.
	 * @return bool
	 */
	private static function user_is_administrator( $user_login ) {
		if ( '' === $user_login || ! function_exists( 'get_user_by' ) ) {
			return false;
		}

		$user = get_user_by( 'login', $user_login );

		return is_object( $user ) && ! empty( $user->roles )
			&& in_array( 'administrator', (array) $user->roles, true );
	}

	/**
	 * Same-IP requirement for admin-action pairs: when both
	 * IPs are known they must match (two different admins
	 * working at once is normal); an unknown IP (CLI/cron)
	 * does not block the rule.
	 *
	 * @param array<string,mixed> $a First event.
	 * @param array<string,mixed> $b Second event.
	 * @return bool
	 */
	private static function ips_compatible( array $a, array $b ) {
		return '' === $a['ip_address'] || '' === $b['ip_address'] || $a['ip_address'] === $b['ip_address'];
	}

	/**
	 * Events inside a time window (inclusive).
	 *
	 * @param array<int,array<string,mixed>> $rows  Normalised events.
	 * @param int                            $from  Window start timestamp.
	 * @param int                            $until Window end timestamp.
	 * @return array<int,array<string,mixed>>
	 */
	private static function within( array $rows, $from, $until ) {
		return array_values(
			array_filter(
				$rows,
				static function ( $row ) use ( $from, $until ) {
					return $row['timestamp'] >= $from && $row['timestamp'] <= $until;
				}
			)
		);
	}

	/**
	 * Normalise an event row (object or array) for the rules.
	 *
	 * @param mixed $event Event row.
	 * @return array<string,mixed>|null
	 */
	private static function normalise_event( $event ) {
		if ( is_object( $event ) ) {
			$event = get_object_vars( $event );
		}
		if ( ! is_array( $event ) || empty( $event['event_type'] ) ) {
			return null;
		}

		$created = isset( $event['created_at'] ) ? (string) $event['created_at'] : '';
		$time    = '' !== $created ? strtotime( $created . ' UTC' ) : false;

		return array(
			'event_type'  => (string) $event['event_type'],
			'user_login'  => isset( $event['user_login'] ) ? (string) $event['user_login'] : '',
			'ip_address'  => isset( $event['ip_address'] ) ? (string) $event['ip_address'] : '',
			'description' => isset( $event['description'] ) ? (string) $event['description'] : '',
			'timestamp'   => false !== $time ? $time : 0,
		);
	}

	/**
	 * Bounded fetch of recent relevant events: one prepared
	 * query over the indexed event_type/created_at columns,
	 * hard-capped at MAX_EVENTS rows.
	 *
	 * @param int $from  Window start timestamp.
	 * @param int $until Window end timestamp.
	 * @return array<int,object>
	 */
	private function recent_events( $from, $until ) {
		global $wpdb;

		$types        = self::TRIGGER_TYPES;
		$placeholders = implode( ', ', array_fill( 0, count( $types ), '%s' ) );
		$args         = array_merge(
			array( ActivityLog::table_name() ),
			$types,
			array( gmdate( 'Y-m-d H:i:s', $from ), gmdate( 'Y-m-d H:i:s', $until ), self::MAX_EVENTS )
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table; prepared statement below.
		$rows = $wpdb->get_results(
			// phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- One %s placeholder per fixed trigger type is generated above; sniff cannot count them.
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Only generated %s placeholders are interpolated; every value goes through prepare().
				"SELECT event_type, user_login, ip_address, description, created_at FROM %i WHERE event_type IN ({$placeholders}) AND created_at >= %s AND created_at <= %s ORDER BY created_at DESC, id DESC LIMIT %d",
				$args
			)
		);

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Dedupe transient key for a rule + subject.
	 *
	 * @param string $rule    Rule key.
	 * @param string $subject IP address or username.
	 * @return string
	 */
	private function dedupe_key( $rule, $subject ) {
		return 'abss_corr_' . hash( 'sha256', $rule . '|' . $subject );
	}

	/**
	 * Whether this rule + subject already fired in its window.
	 *
	 * @param string $rule    Rule key.
	 * @param string $subject IP address or username.
	 * @return bool
	 */
	private function is_deduped( $rule, $subject ) {
		return false !== get_transient( $this->dedupe_key( $rule, $subject ) );
	}

	/**
	 * Mark a rule + subject as fired for its window.
	 *
	 * @param string $rule    Rule key.
	 * @param string $subject IP address or username.
	 * @param int    $window  Dedupe TTL in seconds.
	 * @return void
	 */
	private function mark_deduped( $rule, $subject, $window ) {
		set_transient( $this->dedupe_key( $rule, $subject ), 1, $window );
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
