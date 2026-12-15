<?php
/**
 * Time-boxed undo snapshots for settings changes.
 *
 * Every settings-form save (and the reset-to-defaults
 * action) records the exact pre-change values of the keys
 * it changed, server-side, so the admin who made the
 * change can revert it with one click from the settings
 * screen. Snapshots expire, are HMAC-signed with the site
 * salt so a tampered option cannot inject settings, and
 * never contain secret values: secret keys are excluded,
 * so undoing never resurrects or reveals a secret (a
 * secret changed in the same save stays changed, and the
 * undo notice says so when that applies).
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/**
 * Settings undo snapshots.
 */
class SettingsUndo {

	/**
	 * Option storing the latest undo snapshot.
	 */
	const OPTION_NAME = 'abss_settings_undo';

	/**
	 * How long an undo snapshot stays usable (seconds).
	 */
	const TTL = 3600;

	/**
	 * Setting keys whose values are secrets and therefore
	 * never enter a snapshot.
	 *
	 * @return string[]
	 */
	public static function secret_keys() {
		return array(
			'bot_captcha_secret_key',
			'vulnerability_api_key',
			'waf_rule_feed_secret',
			'threat_signature_feed_secret',
			'threat_hash_feed_secret',
			'threat_ip_feed_secret',
			'threat_report_secret',
		);
	}

	/**
	 * Whether a key may enter a snapshot: a known setting
	 * key that is not a secret.
	 *
	 * @param string $key Setting key.
	 * @return bool
	 */
	public static function is_snapshotable( $key ) {
		return array_key_exists( $key, Settings::defaults() )
			&& ! in_array( $key, self::secret_keys(), true );
	}

	/**
	 * Sign a snapshot payload.
	 *
	 * @param array<string,mixed> $payload Snapshot without the signature.
	 * @return string
	 */
	private static function sign( array $payload ) {
		$salt = function_exists( 'wp_salt' ) ? wp_salt() : 'abss';
		return hash_hmac( 'sha256', (string) wp_json_encode( $payload ), $salt );
	}

	/**
	 * Record the pre-change values of the keys a change is
	 * about to touch. Only keys whose value actually
	 * differs between $before and $after are stored; when
	 * nothing (snapshotable) changed, no snapshot is kept
	 * and any older snapshot is left alone.
	 *
	 * @param string              $label  Human label for the change.
	 * @param array<string,mixed> $before Settings before the change.
	 * @param array<string,mixed> $after  Settings after the change.
	 * @return bool Whether a snapshot was stored.
	 */
	public static function capture( $label, array $before, array $after ) {
		$values          = array();
		$secrets_changed = false;
		foreach ( $after as $key => $value ) {
			if ( ! array_key_exists( $key, $before ) || $before[ $key ] === $value ) {
				continue;
			}
			if ( in_array( $key, self::secret_keys(), true ) ) {
				$secrets_changed = true;
				continue;
			}
			if ( self::is_snapshotable( $key ) ) {
				$values[ $key ] = $before[ $key ];
			}
		}
		if ( empty( $values ) && ! $secrets_changed ) {
			return false;
		}

		$payload              = array(
			'label'           => (string) $label,
			'values'          => $values,
			'secrets_changed' => $secrets_changed,
			'user_id'         => function_exists( 'get_current_user_id' ) ? get_current_user_id() : 0,
			'created_at'      => time(),
			'expires_at'      => time() + self::TTL,
		);
		$payload['signature'] = self::sign( $payload );
		update_option( self::OPTION_NAME, $payload, false );
		return true;
	}

	/**
	 * The current usable snapshot, or null when there is
	 * none, it expired, or its signature does not verify
	 * (tampered option). Expired/tampered snapshots are
	 * deleted so they cannot be replayed later.
	 *
	 * @return array<string,mixed>|null
	 */
	public static function current() {
		$stored = get_option( self::OPTION_NAME, null );
		if ( ! is_array( $stored ) || ! isset( $stored['signature'], $stored['values'], $stored['expires_at'] )
			|| ! is_array( $stored['values'] ) ) {
			return null;
		}
		$signature = (string) $stored['signature'];
		unset( $stored['signature'] );
		if ( ! hash_equals( self::sign( $stored ), $signature ) ) {
			delete_option( self::OPTION_NAME );
			return null;
		}
		if ( time() > (int) $stored['expires_at'] ) {
			delete_option( self::OPTION_NAME );
			return null;
		}
		// Defence in depth: even a validly signed snapshot
		// may only restore known, non-secret keys.
		$stored['values'] = array_filter(
			$stored['values'],
			static function ( $value, $key ) {
				return self::is_snapshotable( $key );
			},
			ARRAY_FILTER_USE_BOTH
		);
		return $stored;
	}

	/**
	 * Revert the snapshot: restore its exact pre-change
	 * values through the validated save path, then delete
	 * the snapshot (single use). Caller must verify
	 * capability + nonce first.
	 *
	 * @return array{ok:bool,label:string,restored:int,secrets_changed:bool}
	 */
	public static function revert() {
		$snapshot = self::current();
		if ( null === $snapshot ) {
			return array(
				'ok'              => false,
				'label'           => '',
				'restored'        => 0,
				'secrets_changed' => false,
			);
		}
		if ( ! empty( $snapshot['values'] ) ) {
			Settings::update( $snapshot['values'] );
		}
		delete_option( self::OPTION_NAME );
		( new ActivityLog() )->log(
			'settings_undone',
			sprintf(
				/* translators: 1: change label, 2: number of settings restored. */
				__( 'Settings change undone: %1$s (%2$d setting(s) restored to their previous values).', 'ab-security-shield' ),
				(string) $snapshot['label'],
				count( $snapshot['values'] )
			)
		);
		return array(
			'ok'              => true,
			'label'           => (string) $snapshot['label'],
			'restored'        => count( $snapshot['values'] ),
			'secrets_changed' => ! empty( $snapshot['secrets_changed'] ),
		);
	}

	/**
	 * Discard the snapshot without reverting.
	 *
	 * @return void
	 */
	public static function dismiss() {
		delete_option( self::OPTION_NAME );
	}
}
