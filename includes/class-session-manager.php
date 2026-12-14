<?php
/**
 * Session management and trusted devices.
 *
 * Sessions are WordPress core session tokens
 * (WP_Session_Tokens, stored hashed in the session_tokens
 * user meta). This class lists them and destroys them; it
 * never creates sessions and never sees a raw session token
 * except the current request's own token via
 * wp_get_session_token(), used only to keep the current
 * session alive during a "log out everywhere else".
 *
 * Trusted devices: an explicit, opt-in cookie that
 * suppresses ONLY the suspicious-login alert for that
 * browser. It is not an authentication factor: it never
 * skips the password, never skips two-factor, and grants
 * no access on its own. The cookie holds a random token;
 * only an HMAC of it is stored in user meta, with a
 * 30-day expiry, so a database leak does not hand out
 * usable cookies. Revoking trusted devices (or their
 * expiry) simply re-enables suspicious-login alerts.
 *
 * Session invalidation: password change/reset, two-factor
 * enable/disable/recovery-code reset and role changes
 * destroy the affected user's other sessions (all of them
 * when an administrator acts on somebody else), so a
 * stolen session does not survive the credential change
 * that was meant to lock the thief out.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

use Throwable;
use WP_Session_Tokens;

defined( 'ABSPATH' ) || exit;

/**
 * Lists/destroys core sessions and manages trusted devices.
 */
class SessionManager {

	/**
	 * User meta key holding trusted-device hashes.
	 */
	const META_TRUSTED_DEVICES = 'abss_trusted_devices';

	/**
	 * User meta key holding known admin login IP+UA hashes.
	 * Written by LoginProtection; listed here so uninstall
	 * and revocation cover every session-related meta key.
	 */
	const META_KNOWN_LOGINS = 'abss_known_login_combos';

	/**
	 * Trusted-device cookie name.
	 */
	const COOKIE_NAME = 'abss_trusted_device';

	/**
	 * Trusted-device lifetime: 30 days.
	 */
	const TRUSTED_TTL = 30 * DAY_IN_SECONDS;

	/**
	 * Maximum trusted devices kept per user. Oldest go first.
	 */
	const MAX_TRUSTED_DEVICES = 10;

	/**
	 * Whether register() already ran in this request.
	 *
	 * @var bool
	 */
	private static $registered = false;

	/**
	 * Clock callback. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $clock;

	/**
	 * Session-token provider: callable(int $user_id) returning
	 * an object with get_all(), destroy($verifier),
	 * destroy_others($token) and destroy_all(), like
	 * WP_Session_Tokens. Injectable for tests.
	 *
	 * @var callable|null
	 */
	private $session_provider;

	/**
	 * Constructor.
	 *
	 * @param callable|null $clock            Optional clock for tests.
	 * @param callable|null $session_provider Optional session store for tests.
	 */
	public function __construct( $clock = null, $session_provider = null ) {
		$this->clock            = $clock;
		$this->session_provider = $session_provider;
	}

	/**
	 * Register session-invalidation and admin-post handlers.
	 * Idempotent within a request: LoginProtection::register()
	 * calls this so the hooks are live even before the main
	 * plugin bootstrap lists this module explicitly.
	 *
	 * @return void
	 */
	public function register() {
		if ( self::$registered ) {
			return;
		}
		self::$registered = true;

		// Password reset (lost-password flow) and profile
		// password change. The new password itself is never
		// read, logged or stored by these handlers.
		add_action( 'after_password_reset', array( $this, 'on_password_reset' ) );
		add_action( 'profile_update', array( $this, 'on_profile_update' ), 10, 2 );

		// Role changes: a demoted (or promoted) user's other
		// sessions must not keep the old privilege level.
		add_action( 'set_user_role', array( $this, 'on_role_change' ) );
		add_action( 'add_user_role', array( $this, 'on_role_change' ) );
		add_action( 'remove_user_role', array( $this, 'on_role_change' ) );

		add_action( 'admin_post_abss_force_logout_user', array( $this, 'handle_force_logout_user' ) );
		add_action( 'admin_post_abss_force_logout_all', array( $this, 'handle_force_logout_all' ) );
		add_action( 'admin_post_abss_force_logout_own', array( $this, 'handle_force_logout_own' ) );
		add_action( 'admin_post_abss_trust_device', array( $this, 'handle_trust_device' ) );
		add_action( 'admin_post_abss_revoke_trusted_devices', array( $this, 'handle_revoke_trusted_devices' ) );
	}

	// ------------------------------------------------------------------
	// Session listing and destruction.
	// ------------------------------------------------------------------

	/**
	 * List one user's sessions, newest login first.
	 *
	 * The session verifier (a hash of the token) is truncated
	 * to a short fingerprint for display: enough to tell
	 * sessions apart in a UI, never a usable credential.
	 *
	 * @param int $user_id User ID.
	 * @return array<int,array{fingerprint:string,login:int,expiration:int,ip:string,user_agent:string}>
	 */
	public function list_sessions( $user_id ) {
		$sessions = array();
		$tokens   = $this->tokens_for( $user_id );

		if ( null === $tokens ) {
			return $sessions;
		}

		foreach ( (array) $tokens->get_all() as $verifier => $session ) {
			$session    = is_array( $session ) ? $session : array();
			$sessions[] = array(
				'fingerprint' => substr( (string) $verifier, 0, 8 ),
				'login'       => isset( $session['login'] ) ? (int) $session['login'] : 0,
				'expiration'  => isset( $session['expiration'] ) ? (int) $session['expiration'] : 0,
				'ip'          => isset( $session['ip'] ) ? (string) $session['ip'] : '',
				'user_agent'  => isset( $session['ua'] ) ? (string) $session['ua'] : '',
			);
		}

		usort(
			$sessions,
			static function ( $a, $b ) {
				return $b['login'] - $a['login'];
			}
		);

		return $sessions;
	}

	/**
	 * Sessions visible to the current user: their own, or
	 * every user's when they can manage options. Bounded:
	 * at most $limit users are enumerated for the admin view.
	 *
	 * @param int $limit Maximum users to enumerate (admin view).
	 * @return array<int,array<int,array<string,mixed>>> Sessions keyed by user ID.
	 */
	public function list_visible_sessions( $limit = 100 ) {
		$current = (int) get_current_user_id();

		if ( ! current_user_can( 'manage_options' ) ) {
			return $current > 0 ? array( $current => $this->list_sessions( $current ) ) : array();
		}

		$visible = array();
		foreach ( $this->all_user_ids( $limit ) as $user_id ) {
			$sessions = $this->list_sessions( $user_id );
			if ( ! empty( $sessions ) ) {
				$visible[ $user_id ] = $sessions;
			}
		}

		return $visible;
	}

	/**
	 * Force-logout one user.
	 *
	 * @param int  $user_id      User whose sessions are destroyed.
	 * @param bool $keep_current Keep the current request's session
	 *                           when it belongs to this user. When
	 *                           no current token is available the
	 *                           user is logged out everywhere,
	 *                           including here: failing closed is
	 *                           the point of a forced logout.
	 * @return int Number of sessions destroyed.
	 */
	public function force_logout_user( $user_id, $keep_current = false ) {
		$user_id = (int) $user_id;
		$tokens  = $this->tokens_for( $user_id );

		if ( null === $tokens || $user_id <= 0 ) {
			return 0;
		}

		$before = count( (array) $tokens->get_all() );
		$token  = $keep_current && (int) get_current_user_id() === $user_id
			? $this->current_session_token()
			: '';

		if ( '' !== $token ) {
			$tokens->destroy_others( $token );
		} else {
			$tokens->destroy_all();
		}

		$destroyed = max( 0, $before - count( (array) $tokens->get_all() ) );

		if ( $destroyed > 0 ) {
			$this->log_revocation( $user_id, $destroyed );
		}

		return $destroyed;
	}

	/**
	 * Force-logout every user (incident response). The
	 * current administrator session is kept by default so
	 * the person running the response is not locked out
	 * mid-incident. Enumerates users in bounded pages.
	 *
	 * @param bool $keep_current Keep the current session.
	 * @return int Number of sessions destroyed.
	 */
	public function force_logout_all_users( $keep_current = true ) {
		$destroyed = 0;
		$current   = (int) get_current_user_id();

		foreach ( $this->all_user_ids( 0 ) as $user_id ) {
			$destroyed += $this->force_logout_user( $user_id, $keep_current && $user_id === $current );
		}

		return $destroyed;
	}

	/**
	 * Destroy a user's other sessions after a credential or
	 * privilege change. Keeps the current session when the
	 * change is the user's own; destroys all of them when
	 * somebody else (an administrator) made the change.
	 *
	 * @param int $user_id Affected user ID.
	 * @return int Number of sessions destroyed.
	 */
	public function destroy_other_sessions( $user_id ) {
		return $this->force_logout_user( $user_id, (int) get_current_user_id() === (int) $user_id );
	}

	// ------------------------------------------------------------------
	// Invalidation hook handlers.
	// ------------------------------------------------------------------

	/**
	 * Password reset completed: other sessions die.
	 *
	 * @param object $user WP_User whose password was reset.
	 * @return void
	 */
	public function on_password_reset( $user ) {
		if ( is_object( $user ) && isset( $user->ID ) ) {
			$this->destroy_other_sessions( (int) $user->ID );
		}
	}

	/**
	 * Profile update: destroy other sessions only when the
	 * password hash actually changed.
	 *
	 * @param int    $user_id       Updated user ID.
	 * @param object $old_user_data User object before the update.
	 * @return void
	 */
	public function on_profile_update( $user_id, $old_user_data ) {
		if ( ! is_object( $old_user_data ) || ! isset( $old_user_data->user_pass ) ) {
			return;
		}

		$user = get_userdata( $user_id );

		if ( $user && isset( $user->user_pass )
			&& ! hash_equals( (string) $old_user_data->user_pass, (string) $user->user_pass ) ) {
			$this->destroy_other_sessions( (int) $user_id );
		}
	}

	/**
	 * Role added/removed/set: other sessions die.
	 *
	 * @param int $user_id Affected user ID.
	 * @return void
	 */
	public function on_role_change( $user_id ) {
		$this->destroy_other_sessions( (int) $user_id );
	}

	// ------------------------------------------------------------------
	// Trusted devices (alert suppression only).
	// ------------------------------------------------------------------

	/**
	 * Issue a trusted-device cookie for a user. Explicit
	 * opt-in only (profile action): auto-trusting every
	 * login would let a successful attacker suppress the
	 * next alert too.
	 *
	 * @param int $user_id User ID.
	 * @return string Raw token placed in the cookie, or empty
	 *                on failure. Callers must never log it.
	 */
	public function issue_trusted_device( $user_id ) {
		$user_id = (int) $user_id;

		if ( $user_id <= 0 ) {
			return '';
		}

		try {
			$token = bin2hex( random_bytes( 32 ) );
		} catch ( Throwable $e ) {
			return '';
		}

		$devices   = $this->trusted_devices( $user_id );
		$devices[] = array(
			'hash'    => $this->token_hash( $token ),
			'created' => $this->now(),
			'expires' => $this->now() + self::TRUSTED_TTL,
		);

		// Cap the list, oldest first out.
		if ( count( $devices ) > self::MAX_TRUSTED_DEVICES ) {
			$devices = array_slice( $devices, -self::MAX_TRUSTED_DEVICES );
		}

		$this->write_trusted_devices( $user_id, $devices );
		$this->send_cookie( $token, $this->now() + self::TRUSTED_TTL );

		return $token;
	}

	/**
	 * Whether the presented cookie is a live trusted device
	 * for this user. Suppresses the suspicious-login alert
	 * only; it is never consulted by password or two-factor
	 * verification.
	 *
	 * @param int         $user_id User ID.
	 * @param string|null $cookie  Cookie value; defaults to the request cookie.
	 * @return bool
	 */
	public function is_trusted_device( $user_id, $cookie = null ) {
		if ( null === $cookie ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Reading our own alert-suppression cookie; it grants no access.
			$cookie = isset( $_COOKIE[ self::COOKIE_NAME ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE_NAME ] ) ) : '';
		}

		$cookie = (string) $cookie;

		if ( '' === $cookie || (int) $user_id <= 0 ) {
			return false;
		}

		$hash = $this->token_hash( $cookie );

		foreach ( $this->trusted_devices( (int) $user_id ) as $device ) {
			if ( isset( $device['hash'] ) && hash_equals( (string) $device['hash'], $hash ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Revoke every trusted device for a user. Suspicious-
	 * login alerts resume immediately.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public function revoke_trusted_devices( $user_id ) {
		delete_user_meta( (int) $user_id, self::META_TRUSTED_DEVICES );

		if ( (int) get_current_user_id() === (int) $user_id ) {
			$this->send_cookie( '', $this->now() - HOUR_IN_SECONDS );
		}
	}

	/**
	 * Live (unexpired) trusted devices for a user, with
	 * duplicate/corrupt rows deduplicated by hash. Only
	 * hashes and timestamps exist here, never raw tokens.
	 *
	 * @param int $user_id User ID.
	 * @return array<int,array{hash:string,created:int,expires:int}>
	 */
	public function trusted_devices( $user_id ) {
		$stored = get_user_meta( (int) $user_id, self::META_TRUSTED_DEVICES, false );

		// get_user_meta(..., false) returns one entry per meta
		// row; duplicate rows (direct DB writes, crashed
		// migrations) must not resurrect revoked devices, so
		// only the first row is authoritative.
		if ( is_array( $stored ) && isset( $stored[0] ) && is_array( $stored[0] )
			&& ! isset( $stored[0]['hash'] ) ) {
			$stored = $stored[0];
		}

		if ( ! is_array( $stored ) ) {
			return array();
		}

		$devices = array();
		$seen    = array();

		foreach ( $stored as $device ) {
			if ( ! is_array( $device ) || empty( $device['hash'] ) || ! is_string( $device['hash'] ) ) {
				continue;
			}
			$expires = isset( $device['expires'] ) ? (int) $device['expires'] : 0;
			if ( $expires <= $this->now() || isset( $seen[ $device['hash'] ] ) ) {
				continue;
			}
			$seen[ $device['hash'] ] = true;
			$devices[]               = array(
				'hash'    => $device['hash'],
				'created' => isset( $device['created'] ) ? (int) $device['created'] : 0,
				'expires' => $expires,
			);
		}

		return $devices;
	}

	// ------------------------------------------------------------------
	// Admin-post handlers (capability first, then nonce).
	// ------------------------------------------------------------------

	/**
	 * Admin: force-logout one user (all devices).
	 *
	 * @return void
	 */
	public function handle_force_logout_user() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_force_logout_user' );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified immediately above.
		$user_id = isset( $_POST['abss_user_id'] ) ? absint( wp_unslash( $_POST['abss_user_id'] ) ) : 0;

		if ( $user_id > 0 ) {
			$this->force_logout_user( $user_id, false );
		}

		$this->redirect_back( 'abss-sessions-revoked' );
	}

	/**
	 * Admin: force-logout every user except this session.
	 *
	 * @return void
	 */
	public function handle_force_logout_all() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_force_logout_all' );
		$this->force_logout_all_users( true );
		$this->redirect_back( 'abss-sessions-revoked' );
	}

	/**
	 * Own account: log out my other devices, keep this one.
	 *
	 * @return void
	 */
	public function handle_force_logout_own() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_force_logout_own' );
		$this->force_logout_user( (int) get_current_user_id(), true );
		$this->redirect_back( 'abss-sessions-revoked' );
	}

	/**
	 * Own account: trust this browser (alert suppression only).
	 *
	 * @return void
	 */
	public function handle_trust_device() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_trust_device' );
		$this->issue_trusted_device( (int) get_current_user_id() );
		$this->redirect_back( 'abss-device-trusted' );
	}

	/**
	 * Revoke trusted devices: own account, or any user for
	 * administrators.
	 *
	 * @return void
	 */
	public function handle_revoke_trusted_devices() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		check_admin_referer( 'abss_revoke_trusted_devices' );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified immediately above.
		$user_id = isset( $_POST['abss_user_id'] ) ? absint( wp_unslash( $_POST['abss_user_id'] ) ) : (int) get_current_user_id();

		if ( (int) get_current_user_id() !== $user_id && ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}

		$this->revoke_trusted_devices( $user_id );
		$this->redirect_back( 'abss-trusted-devices-revoked' );
	}

	// ------------------------------------------------------------------
	// Internals.
	// ------------------------------------------------------------------

	/**
	 * Session-token store for a user, or null when core's
	 * class is unavailable (never fatal a login for this).
	 *
	 * @param int $user_id User ID.
	 * @return object|null
	 */
	private function tokens_for( $user_id ) {
		if ( null !== $this->session_provider ) {
			$tokens = call_user_func( $this->session_provider, (int) $user_id );
			return is_object( $tokens ) ? $tokens : null;
		}

		if ( ! class_exists( 'WP_Session_Tokens' ) ) {
			return null;
		}

		return WP_Session_Tokens::get_instance( (int) $user_id );
	}

	/**
	 * Current request's raw session token, or empty.
	 *
	 * @return string
	 */
	private function current_session_token() {
		return function_exists( 'wp_get_session_token' ) ? (string) wp_get_session_token() : '';
	}

	/**
	 * User IDs in bounded pages (500 per page). A positive
	 * $limit caps the total (admin listing); 0 means all
	 * users (force-logout-all incident response).
	 *
	 * @param int $limit Maximum IDs, or 0 for all.
	 * @return int[]
	 */
	private function all_user_ids( $limit ) {
		$ids    = array();
		$offset = 0;
		$batch  = 500;

		while ( 500 === $batch ) {
			$users = get_users(
				array(
					'fields' => 'ID',
					'number' => 500,
					'offset' => $offset,
				)
			);

			if ( ! is_array( $users ) || empty( $users ) ) {
				break;
			}

			foreach ( $users as $user ) {
				$ids[] = is_object( $user ) ? (int) $user->ID : (int) $user;
				if ( $limit > 0 && count( $ids ) >= $limit ) {
					return $ids;
				}
			}

			$batch   = count( $users );
			$offset += $batch;
		}

		return $ids;
	}

	/**
	 * Store trusted devices, cleaning duplicate meta rows:
	 * delete-then-write leaves exactly one row.
	 *
	 * @param int   $user_id User ID.
	 * @param array $devices Device list.
	 * @return void
	 */
	private function write_trusted_devices( $user_id, array $devices ) {
		delete_user_meta( $user_id, self::META_TRUSTED_DEVICES );
		update_user_meta( $user_id, self::META_TRUSTED_DEVICES, array_values( $devices ) );
	}

	/**
	 * HMAC of a trusted-device token for storage/comparison.
	 *
	 * @param string $token Raw token.
	 * @return string
	 */
	private function token_hash( $token ) {
		return hash_hmac( 'sha256', (string) $token, wp_salt( 'auth' ) . '|abss-trusted-device' );
	}

	/**
	 * Send (or clear) the trusted-device cookie. HttpOnly,
	 * SameSite=Lax, Secure on HTTPS. Headers may already be
	 * sent in odd contexts; failure only means alerts are
	 * not suppressed, never an access change.
	 *
	 * @param string $value   Cookie value (empty clears).
	 * @param int    $expires Expiry timestamp.
	 * @return void
	 */
	private function send_cookie( $value, $expires ) {
		if ( headers_sent() ) {
			return;
		}

		setcookie(
			self::COOKIE_NAME,
			$value,
			array(
				'expires'  => (int) $expires,
				'path'     => defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/',
				'secure'   => function_exists( 'is_ssl' ) && is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * Record a session revocation in the activity log.
	 * Counts and user only; never tokens or verifiers.
	 *
	 * @param int $user_id   Affected user ID.
	 * @param int $destroyed Sessions destroyed.
	 * @return void
	 */
	private function log_revocation( $user_id, $destroyed ) {
		try {
			$user  = get_userdata( $user_id );
			$login = $user ? $user->user_login : (string) $user_id;

			( new ActivityLog( $this->clock ) )->log(
				'sessions_revoked',
				sprintf(
					/* translators: 1: session count, 2: username. */
					__( '%1$d session(s) revoked for user %2$s.', 'ab-security-shield' ),
					(int) $destroyed,
					$login
				),
				array(
					'user_id'    => (int) $user_id,
					'user_login' => (string) $login,
				)
			);
		} catch ( Throwable $e ) {
			return;
		}
	}

	/**
	 * Redirect back to the profile screen with a status flag.
	 *
	 * @param string $flag Status query flag.
	 * @return void
	 */
	private function redirect_back( $flag ) {
		$referer = function_exists( 'wp_get_referer' ) ? wp_get_referer() : false;
		$target  = $referer ? $referer : admin_url( 'profile.php' );
		wp_safe_redirect( add_query_arg( array( $flag => '1' ), $target ) );
		exit;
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
