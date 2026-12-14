<?php
/**
 * Throttled email alerts for high-signal security events.
 *
 * Driven by the abss_security_event action fired by the activity
 * log, so alerts work even when log storage is switched off.
 * Alertable events are a fixed, deliberately small set: login
 * lockouts, file integrity issues, known vulnerabilities, and
 * administrator logins from a previously unseen IP address.
 *
 * Throttling is the core requirement: a per-event-type cooldown
 * (alerts_throttle_minutes) plus a hard daily cap, so an attacker
 * cannot flood the inbox. Suppressed alerts are counted and
 * summarised in the next email that does go out. A failed
 * wp_mail() is logged and still counts against the throttle, so
 * broken mail cannot retry in a loop.
 *
 * Emails never contain passwords, tokens or API keys; event
 * descriptions are already secret-redacted by the activity log.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Sends throttled security alert emails.
 */
class EmailAlerts {

	/**
	 * Option storing throttle, suppression and known-IP state.
	 */
	const STATE_OPTION = 'abss_alerts_state';

	/**
	 * Hard cap on alert emails per day, all types combined.
	 */
	const DAILY_CAP = 10;

	/**
	 * Known admin IPs remembered per user.
	 */
	const MAX_KNOWN_IPS = 10;

	/**
	 * Event types that can trigger an email. admin_login is
	 * special-cased: only unseen IP addresses alert.
	 *
	 * @var string[]
	 */
	const ALERTABLE = array(
		'lockout_created',
		'file_integrity_issues',
		'malware_found',
		'vulnerability_found',
		'admin_login',
		'suspicious_activity',
		'baseline_tampered',
		'suspicious_login',
		'credential_stuffing',
		'quarantine_reconcile_issue',
		'activity_log_chain_broken',
		'integrity_watchdog_change',
		'suspicious_cron',
	);

	/**
	 * Clock callback. Injectable for tests.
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
	 * Register the security-event listener.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'abss_security_event', array( $this, 'handle_event' ), 10, 2 );
	}

	/**
	 * Whether alerts are switched on.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) Settings::get( 'alerts_enabled', true );
	}

	/**
	 * Alert recipient: configured address or site admin email.
	 *
	 * @return string Valid email or empty string.
	 */
	public function recipient() {
		$email = trim( (string) Settings::get( 'alerts_email', '' ) );

		if ( '' === $email ) {
			$email = trim( (string) get_option( 'admin_email', '' ) );
		}

		return is_email( $email ) ? $email : '';
	}

	/**
	 * Handle one security event. Never throws.
	 *
	 * @param string              $event_type Event type key.
	 * @param array<string,mixed> $event      user_login, ip_address, description.
	 * @return bool Whether an email was sent.
	 */
	public function handle_event( $event_type, $event = array() ) {
		try {
			if ( ! $this->is_enabled() || ! in_array( $event_type, self::ALERTABLE, true ) ) {
				return false;
			}

			$event = is_array( $event ) ? $event : array();
			$state = $this->get_state();

			if ( 'admin_login' === $event_type && ! $this->is_new_admin_ip( $event, $state ) ) {
				$this->save_state( $state );
				return false;
			}

			return $this->maybe_send( $event_type, $event, $state );
		} catch ( Throwable $e ) {
			return false;
		}
	}

	/**
	 * Send a test email to the configured recipient.
	 * Bypasses throttling; capability/nonce checked by caller.
	 *
	 * @return bool Whether wp_mail accepted the message.
	 */
	public function send_test_email() {
		$recipient = $this->recipient();

		if ( '' === $recipient ) {
			return false;
		}

		$subject = sprintf(
			/* translators: %s: site name. */
			__( '[%s] Security Shield test alert', 'ab-security-shield' ),
			$this->site_name()
		);

		$body = sprintf(
			/* translators: 1: site name, 2: site URL. */
			__( "This is a test alert from AB Security Shield on %1\$s (%2\$s).\n\nIf you received this, security alerts can reach this inbox. Real alerts cover login lockouts, file integrity issues, known vulnerabilities, administrator logins from new IP addresses and correlated suspicious activity, throttled so an attack cannot flood you.", 'ab-security-shield' ),
			$this->site_name(),
			home_url( '/' )
		);

		try {
			return (bool) wp_mail( $recipient, $subject, $body );
		} catch ( Throwable $e ) {
			return false;
		}
	}

	/**
	 * Handle the Send test email button: capability, nonce, send,
	 * redirect back to the dashboard with a status flag.
	 *
	 * @return void
	 */
	public function handle_test_email() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_send_test_alert' );

		$sent = $this->send_test_email();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'            => 'ab-security-shield',
					'abss-test-alert' => $sent ? 'sent' : 'failed',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Current throttle state with defaults filled in.
	 *
	 * @return array<string,mixed>
	 */
	public function get_state() {
		$defaults = array(
			'last_sent'       => array(),
			'day'             => '',
			'sent_today'      => 0,
			'suppressed'      => array(),
			'known_admin_ips' => array(),
		);

		$stored = get_option( self::STATE_OPTION, array() );
		$state  = is_array( $stored ) ? array_merge( $defaults, $stored ) : $defaults;

		$today = gmdate( 'Y-m-d', $this->now() );
		if ( $state['day'] !== $today ) {
			$state['day']        = $today;
			$state['sent_today'] = 0;
		}

		return $state;
	}

	/**
	 * Apply throttling and send when allowed.
	 *
	 * @param string              $event_type Event type key.
	 * @param array<string,mixed> $event      Event data.
	 * @param array<string,mixed> $state      Throttle state (by reference via save).
	 * @return bool Whether an email was sent.
	 */
	private function maybe_send( $event_type, array $event, array $state ) {
		$recipient = $this->recipient();

		if ( '' === $recipient ) {
			return false;
		}

		$cooldown = max( 5, (int) Settings::get( 'alerts_throttle_minutes', 60 ) ) * 60;
		$last     = isset( $state['last_sent'][ $event_type ] ) ? (int) $state['last_sent'][ $event_type ] : 0;

		if ( ( $last > 0 && $this->now() - $last < $cooldown ) || $state['sent_today'] >= self::DAILY_CAP ) {
			$state['suppressed'][ $event_type ] = isset( $state['suppressed'][ $event_type ] )
				? (int) $state['suppressed'][ $event_type ] + 1
				: 1;
			$this->save_state( $state );
			return false;
		}

		$suppressed_summary = $this->suppressed_summary( $state['suppressed'] );

		$sent = false;
		try {
			$sent = (bool) wp_mail(
				$recipient,
				$this->subject( $event_type ),
				$this->body( $event_type, $event, $suppressed_summary )
			);
		} catch ( Throwable $e ) {
			$sent = false;
		}

		// Count the attempt either way: broken mail must not be
		// retried on every subsequent event.
		$state['last_sent'][ $event_type ] = $this->now();
		++$state['sent_today'];

		if ( $sent ) {
			$state['suppressed'] = array();
		}

		$this->save_state( $state );

		if ( ! $sent ) {
			$this->log_failure( $event_type );
		}

		return $sent;
	}

	/**
	 * Whether this admin login comes from an unseen IP.
	 * The first IP seen for a user is a silent baseline.
	 *
	 * @param array<string,mixed> $event Event data.
	 * @param array<string,mixed> $state Throttle state, updated by reference.
	 * @return bool
	 */
	private function is_new_admin_ip( array $event, array &$state ) {
		$user = isset( $event['user_login'] ) ? (string) $event['user_login'] : '';
		$ip   = isset( $event['ip_address'] ) ? (string) $event['ip_address'] : '';

		if ( '' === $user || '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}

		$known = isset( $state['known_admin_ips'][ $user ] ) && is_array( $state['known_admin_ips'][ $user ] )
			? $state['known_admin_ips'][ $user ]
			: array();

		if ( in_array( $ip, $known, true ) ) {
			return false;
		}

		$is_baseline = empty( $known );

		$known[] = $ip;
		if ( count( $known ) > self::MAX_KNOWN_IPS ) {
			$known = array_slice( $known, -self::MAX_KNOWN_IPS );
		}
		$state['known_admin_ips'][ $user ] = $known;

		return ! $is_baseline;
	}

	/**
	 * Email subject for an event type.
	 *
	 * @param string $event_type Event type key.
	 * @return string
	 */
	private function subject( $event_type ) {
		$labels = array(
			'lockout_created'           => __( 'Login lockout created', 'ab-security-shield' ),
			'file_integrity_issues'     => __( 'Core file integrity issues found', 'ab-security-shield' ),
			'malware_found'             => __( 'Malware scan findings', 'ab-security-shield' ),
			'vulnerability_found'       => __( 'Known vulnerabilities found', 'ab-security-shield' ),
			'admin_login'               => __( 'Administrator login from a new IP address', 'ab-security-shield' ),
			'suspicious_activity'       => __( 'Suspicious activity detected', 'ab-security-shield' ),
			'activity_log_chain_broken' => __( 'Activity log tampering suspected', 'ab-security-shield' ),
			'integrity_watchdog_change' => __( 'Critical file changed (integrity watchdog)', 'ab-security-shield' ),
			'suspicious_cron'           => __( 'Suspicious scheduled task found', 'ab-security-shield' ),
		);

		$label = isset( $labels[ $event_type ] ) ? $labels[ $event_type ] : $event_type;

		return sprintf(
			/* translators: 1: site name, 2: alert label. */
			__( '[%1$s] Security alert: %2$s', 'ab-security-shield' ),
			$this->site_name(),
			$label
		);
	}

	/**
	 * Plain-text email body.
	 *
	 * @param string              $event_type         Event type key.
	 * @param array<string,mixed> $event              Event data.
	 * @param string              $suppressed_summary Suppressed-alert summary or empty.
	 * @return string
	 */
	private function body( $event_type, array $event, $suppressed_summary ) {
		$lines = array();

		$lines[] = sprintf(
			/* translators: 1: site name, 2: site URL. */
			__( 'Security alert from %1$s (%2$s).', 'ab-security-shield' ),
			$this->site_name(),
			home_url( '/' )
		);
		$lines[] = '';

		if ( ! empty( $event['description'] ) ) {
			$lines[] = (string) $event['description'];
			$lines[] = '';
		}

		$lines[] = sprintf(
			/* translators: %s: date and time in the site timezone. */
			__( 'When: %s (site timezone)', 'ab-security-shield' ),
			wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $this->now() )
		);

		if ( ! empty( $event['user_login'] ) ) {
			/* translators: %s: username. */
			$lines[] = sprintf( __( 'User: %s', 'ab-security-shield' ), (string) $event['user_login'] );
		}

		if ( ! empty( $event['ip_address'] ) ) {
			/* translators: %s: IP address. */
			$lines[] = sprintf( __( 'IP address: %s', 'ab-security-shield' ), (string) $event['ip_address'] );
		}

		$lines[] = '';
		$lines[] = sprintf(
			/* translators: %s: admin page URL. */
			__( 'Review it here: %s', 'ab-security-shield' ),
			$this->review_url( $event_type )
		);
		$lines[] = __( 'If you do not recognise this activity, change administrator passwords, review users and plugins, and check the activity log.', 'ab-security-shield' );

		if ( '' !== $suppressed_summary ) {
			$lines[] = '';
			$lines[] = $suppressed_summary;
		}

		$lines[] = '';
		$lines[] = __( '— AB Security Shield. Alerts are throttled; repeated events are counted, not emailed one by one.', 'ab-security-shield' );

		return implode( "\n", $lines );
	}

	/**
	 * Admin page where this event can be reviewed.
	 *
	 * @param string $event_type Event type key.
	 * @return string
	 */
	private function review_url( $event_type ) {
		$pages = array(
			'lockout_created'           => 'ab-security-shield-lockouts',
			'file_integrity_issues'     => 'ab-security-shield-file-integrity',
			'malware_found'             => 'ab-security-shield-malware-scan',
			'vulnerability_found'       => 'ab-security-shield-vulnerabilities',
			'admin_login'               => 'ab-security-shield-activity-log',
			'suspicious_activity'       => 'ab-security-shield-activity-log',
			'activity_log_chain_broken' => 'ab-security-shield-activity-log',
			'integrity_watchdog_change' => 'ab-security-shield-file-integrity',
			'suspicious_cron'           => 'ab-security-shield-malware-scan',
		);

		$page = isset( $pages[ $event_type ] ) ? $pages[ $event_type ] : 'ab-security-shield';

		return add_query_arg( array( 'page' => $page ), admin_url( 'admin.php' ) );
	}

	/**
	 * Human summary of suppressed alerts, or empty string.
	 *
	 * @param array<string,int> $suppressed Counts by event type.
	 * @return string
	 */
	private function suppressed_summary( array $suppressed ) {
		$parts = array();

		foreach ( $suppressed as $type => $count ) {
			if ( (int) $count > 0 ) {
				$parts[] = $type . ' x' . (int) $count;
			}
		}

		if ( empty( $parts ) ) {
			return '';
		}

		return sprintf(
			/* translators: %s: suppressed event counts, e.g. lockout_created x4. */
			__( 'Since the last alert, these repeat events were counted instead of emailed: %s.', 'ab-security-shield' ),
			implode( ', ', $parts )
		);
	}

	/**
	 * Record a mail failure in the activity log. The alert_failed
	 * event type is not alertable, so this cannot recurse.
	 *
	 * @param string $event_type Original event type.
	 * @return void
	 */
	private function log_failure( $event_type ) {
		try {
			( new ActivityLog( $this->clock ) )->log(
				'alert_failed',
				sprintf(
					/* translators: %s: event type that could not be emailed. */
					__( 'Security alert email for %s could not be sent. Check site mail delivery.', 'ab-security-shield' ),
					$event_type
				)
			);
		} catch ( Throwable $e ) {
			return;
		}
	}

	/**
	 * Site name for subjects and bodies.
	 *
	 * @return string
	 */
	private function site_name() {
		$name = trim( (string) get_bloginfo( 'name' ) );

		return '' !== $name ? $name : __( 'WordPress site', 'ab-security-shield' );
	}

	/**
	 * Persist throttle state.
	 *
	 * @param array<string,mixed> $state Throttle state.
	 * @return void
	 */
	private function save_state( array $state ) {
		update_option( self::STATE_OPTION, $state, false );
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
