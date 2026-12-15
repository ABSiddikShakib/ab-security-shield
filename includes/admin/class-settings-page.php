<?php
/**
 * Settings page (v2.4.0: eight tabs), built on the
 * WordPress Settings API. Each tab form posts only its own
 * fields plus a server-known scope ID (SettingsForm);
 * sanitize_settings() merges them over the stored settings,
 * so saving one tab preserves the rest exactly and a large
 * list elsewhere can never push the submission past
 * max_input_vars. Handlers, settings and nonces are
 * unchanged from the single-scroll page.
 *
 * Saving goes through options.php, which verifies the nonce and
 * capability, then calls sanitize_settings() below. That wrapper
 * handles form-specific behaviour (unchecked checkboxes, masked
 * API key) before Settings::sanitize() validates every value.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\ClientIp;
use ABSecurityShield\IpBlocking;
use ABSecurityShield\Settings;
use ABSecurityShield\WeeklyReport;
use ABSecurityShield\Waf;
use ABSecurityShield\WafRuleFeed;
use ABSecurityShield\ThreatIntelFeed;
use ABSecurityShield\IntegrityWatchdog;
use ABSecurityShield\Hardening;
use ABSecurityShield\BotProtection;
use ABSecurityShield\License;
use ABSecurityShield\SettingsUndo;

defined( 'ABSPATH' ) || exit;

/**
 * Registers and renders the settings screen.
 */
class SettingsPage {

	/**
	 * Settings API group name.
	 */
	const GROUP = 'abss_settings_group';

	/**
	 * Register the setting, sections and fields.
	 *
	 * @return void
	 */
	public function register_settings() {
		register_setting(
			self::GROUP,
			Settings::OPTION_NAME,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'sanitize_settings' ),
				'default'           => Settings::defaults(),
				'show_in_rest'      => false,
			)
		);

		foreach ( $this->sections() as $section_key => $section ) {
			add_settings_section(
				'abss_' . $section_key,
				$section['title'],
				function () use ( $section_key, $section ) {
					echo '<div id="abss-section-' . esc_attr( $section_key ) . '" class="abss-section-anchor"></div>';
					echo '<p>' . esc_html( $section['intro'] ) . '</p>';
				},
				AdminMenu::SETTINGS_SLUG
			);
		}

		foreach ( $this->fields() as $field ) {
			add_settings_field(
				'abss_field_' . $field['key'],
				$field['label'],
				array( $this, 'render_field' ),
				AdminMenu::SETTINGS_SLUG,
				'abss_' . $field['section'],
				array(
					'field'     => $field,
					'label_for' => 'abss-field-' . $field['key'],
				)
			);
		}
	}

	/**
	 * Setting keys a form scope may change, from the
	 * server-side map: settings tabs derive from the field
	 * definitions, partial forms from
	 * SettingsForm::partial_scopes(). A posted key list is
	 * never trusted. Keys in no scope (WAF exclusions,
	 * central-management role, derived legacy keys such as
	 * hardening_disable_xmlrpc) can never be changed by a
	 * settings form save.
	 *
	 * @param string $scope Scope ID posted by the form.
	 * @return string[]|null Keys, or null for an unknown scope.
	 */
	private function form_scope_keys( $scope ) {
		$partial = SettingsForm::partial_scopes();
		if ( isset( $partial[ $scope ] ) ) {
			return $partial[ $scope ];
		}
		if ( 0 === strpos( $scope, 'tab-' ) ) {
			$tab = substr( $scope, 4 );
			if ( isset( self::tabs()[ $tab ] ) ) {
				return array_column( $this->tab_fields( $tab ), 'key' );
			}
		}
		return null;
	}

	/**
	 * Sanitise submitted settings.
	 *
	 * Form submissions carry a marker, a server-known scope
	 * ID (tab / partial form) and a sentinel as the last
	 * field. Only the scope's keys are taken from the
	 * submission, merged over the currently stored settings:
	 * every other setting is preserved exactly, whatever was
	 * posted for it, so a huge list on another tab can
	 * neither be wiped nor push this save past the server
	 * max_input_vars limit. Within the scope, an absent
	 * checkbox means OFF and a blank secret field means
	 * "keep the saved secret" unless its clear checkbox is
	 * ticked. A missing sentinel means PHP truncated the
	 * submission (max_input_vars) or the form predates
	 * scoped saves: the save is refused with a warning and
	 * nothing changes, rather than applying a partial form.
	 * Non-form writes (reset, upgrades) go straight to
	 * Settings::sanitize(), so resetting really does clear
	 * the API key.
	 *
	 * @param mixed $input Submitted settings.
	 * @return array<string,mixed> Sanitised settings.
	 */
	public function sanitize_settings( $input ) {
		if ( ! is_array( $input ) ) {
			return Settings::all();
		}

		$is_form  = ! empty( $input[ SettingsForm::FORM_FIELD ] );
		$scope    = isset( $input[ SettingsForm::SCOPE_FIELD ] ) && is_string( $input[ SettingsForm::SCOPE_FIELD ] )
			? sanitize_key( $input[ SettingsForm::SCOPE_FIELD ] ) : '';
		$sentinel = ! empty( $input[ SettingsForm::SENTINEL_FIELD ] );
		unset( $input[ SettingsForm::FORM_FIELD ], $input[ SettingsForm::SCOPE_FIELD ], $input[ SettingsForm::SENTINEL_FIELD ] );

		if ( ! $is_form ) {
			return Settings::sanitize( $input );
		}

		$scope_keys = $this->form_scope_keys( $scope );
		if ( null === $scope_keys || ! $sentinel ) {
			if ( function_exists( 'add_settings_error' ) ) {
				add_settings_error(
					Settings::OPTION_NAME,
					'abss_incomplete_form',
					__( 'Settings were not saved: the form submission was incomplete. This can happen when the server truncates a very large form (max_input_vars), or when saving from a page opened before an update. No settings were changed. Reload the page and try again; if it keeps happening, reduce very large custom-rule lists or ask your host to raise max_input_vars.', 'ab-security-shield' ),
					'error'
				);
			}
			return Settings::all();
		}

		// Partial-save merge: start from the stored settings
		// and apply only this scope's submitted fields.
		// Submitted keys outside the scope (stale hidden
		// carries from an old page, derived legacy keys,
		// tampered fields) are ignored, so they can neither
		// wipe values nor overwrite a parallel save.
		$boolean_keys = $this->boolean_keys();
		$merged       = Settings::all();
		foreach ( $scope_keys as $key ) {
			if ( in_array( $key, $boolean_keys, true ) ) {
				// Checkbox: absent within the scope means OFF.
				$merged[ $key ] = ! empty( $input[ $key ] );
			} elseif ( array_key_exists( $key, $input ) ) {
				$merged[ $key ] = $input[ $key ];
			}
			// An absent non-checkbox field keeps its stored
			// value: visible text/select/textarea controls
			// always submit (even when cleared to blank), so
			// absence can only mean it was not rendered.
		}
		// Clear-secret checkboxes are honoured only when the
		// secret they clear is in this scope.
		foreach ( array( 'clear_vulnerability_api_key', 'clear_bot_captcha_secret_key' ) as $clear_field ) {
			if ( ! empty( $input[ $clear_field ] ) ) {
				$merged[ $clear_field ] = '1';
			}
		}
		foreach ( array( 'waf_rule_feed', 'threat_signature_feed', 'threat_hash_feed', 'threat_ip_feed', 'threat_report' ) as $feed_prefix ) {
			if ( ! empty( $input[ 'clear_' . $feed_prefix . '_secret' ] ) ) {
				$merged[ 'clear_' . $feed_prefix . '_secret' ] = '1';
			}
		}
		$input = $merged;

		// Surface invalid custom rules instead of silently
		// dropping them in the sanitiser. Only when this
		// scope actually submitted them.
		if ( in_array( 'waf_custom_rules', $scope_keys, true )
			&& isset( $input['waf_custom_rules'] ) && is_array( $input['waf_custom_rules'] ) ) {
			$kept = array();
			foreach ( $input['waf_custom_rules'] as $rule ) {
				if ( ! is_array( $rule ) || ! isset( $rule['pattern'] ) || '' === trim( (string) $rule['pattern'] ) ) {
					continue;
				}
				$valid = Waf::validate_custom_rule( $rule );
				if ( true !== $valid && function_exists( 'add_settings_error' ) ) {
					add_settings_error( Settings::OPTION_NAME, 'abss_custom_rule', (string) $valid, 'error' );
				}
				$kept[] = $rule;
			}
			$input['waf_custom_rules'] = $kept;
		}

		$clear_key = in_array( 'vulnerability_api_key', $scope_keys, true )
			&& ! empty( $input['clear_vulnerability_api_key'] );
		unset( $input['clear_vulnerability_api_key'] );

		$submitted_key = isset( $input['vulnerability_api_key'] ) && is_string( $input['vulnerability_api_key'] )
			? trim( $input['vulnerability_api_key'] )
			: '';

		if ( $clear_key ) {
			$input['vulnerability_api_key'] = '';
		} elseif ( '' === $submitted_key ) {
			$input['vulnerability_api_key'] = (string) Settings::get( 'vulnerability_api_key', '' );
		}

		// CAPTCHA secret key: blank means keep, clear checkbox
		// removes, an invalid format warns and keeps the saved
		// secret instead of silently discarding it.
		$clear_captcha_secret = in_array( 'bot_captcha_secret_key', $scope_keys, true )
			&& ! empty( $input['clear_bot_captcha_secret_key'] );
		unset( $input['clear_bot_captcha_secret_key'] );
		$submitted_captcha_secret = isset( $input['bot_captcha_secret_key'] ) && is_string( $input['bot_captcha_secret_key'] )
			? trim( $input['bot_captcha_secret_key'] )
			: '';
		if ( $clear_captcha_secret ) {
			$input['bot_captcha_secret_key'] = '';
		} elseif ( '' === $submitted_captcha_secret ) {
			$input['bot_captcha_secret_key'] = (string) Settings::get( 'bot_captcha_secret_key', '' );
		} elseif ( 1 !== preg_match( '/^[A-Za-z0-9_\-]{8,256}$/', $submitted_captcha_secret ) ) {
			if ( function_exists( 'add_settings_error' ) ) {
				add_settings_error(
					Settings::OPTION_NAME,
					'abss_bot_captcha_secret_key',
					__( 'The CAPTCHA secret key was not saved: it contains characters providers do not issue. The previously saved secret was kept.', 'ab-security-shield' ),
					'error'
				);
			}
			$input['bot_captcha_secret_key'] = (string) Settings::get( 'bot_captcha_secret_key', '' );
		}

		// Signed feeds (WAF rule feed + threat-intel feeds +
		// privacy report endpoint): warn instead of silently
		// discarding an invalid URL/secret, and keep the
		// previously saved value in that case. A blank secret
		// field means "keep the saved secret" unless its clear
		// checkbox is ticked (same as the API key).
		foreach ( array( 'waf_rule_feed', 'threat_signature_feed', 'threat_hash_feed', 'threat_ip_feed', 'threat_report' ) as $feed_prefix ) {
			if ( isset( $input[ $feed_prefix . '_url' ] ) && is_string( $input[ $feed_prefix . '_url' ] ) ) {
				$submitted_url = trim( $input[ $feed_prefix . '_url' ] );
				if ( '' !== $submitted_url && null !== WafRuleFeed::validate_url_syntax( $submitted_url ) ) {
					if ( function_exists( 'add_settings_error' ) ) {
						add_settings_error(
							Settings::OPTION_NAME,
							'abss_' . $feed_prefix . '_url',
							__( 'A signed-feed URL was not saved: it must be a public HTTPS URL (no credentials, port 443 only, no local/internal host). The previously saved URL was kept.', 'ab-security-shield' ),
							'error'
						);
					}
					$input[ $feed_prefix . '_url' ] = (string) Settings::get( $feed_prefix . '_url', '' );
				}
			}
			$clear_feed_secret = in_array( $feed_prefix . '_secret', $scope_keys, true )
				&& ! empty( $input[ 'clear_' . $feed_prefix . '_secret' ] );
			unset( $input[ 'clear_' . $feed_prefix . '_secret' ] );
			$submitted_secret = isset( $input[ $feed_prefix . '_secret' ] ) && is_string( $input[ $feed_prefix . '_secret' ] )
				? trim( $input[ $feed_prefix . '_secret' ] )
				: '';
			if ( $clear_feed_secret ) {
				$input[ $feed_prefix . '_secret' ] = '';
			} elseif ( '' === $submitted_secret ) {
				$input[ $feed_prefix . '_secret' ] = (string) Settings::get( $feed_prefix . '_secret', '' );
			} elseif ( 1 !== preg_match( '/^[A-Za-z0-9+\/=_.\-]{16,256}$/', $submitted_secret ) ) {
				if ( function_exists( 'add_settings_error' ) ) {
					add_settings_error(
						Settings::OPTION_NAME,
						'abss_' . $feed_prefix . '_secret',
						__( 'A signed-feed secret was not saved: use 16-256 characters (letters, digits and + / = _ . - only). The previously saved secret was kept.', 'ab-security-shield' ),
						'error'
					);
				}
				$input[ $feed_prefix . '_secret' ] = (string) Settings::get( $feed_prefix . '_secret', '' );
			}
		}

		$sanitized = Settings::sanitize( $input );
		// Record a time-boxed undo snapshot of the exact
		// pre-save values, so this save can be reverted
		// from the settings screen (secrets excluded).
		SettingsUndo::capture(
			sprintf(
				/* translators: %s: settings form scope (tab name). */
				__( 'Settings save (%s)', 'ab-security-shield' ),
				$scope
			),
			Settings::all(),
			$sanitized
		);
		return $sanitized;
	}

	/**
	 * Handle the settings Undo / Dismiss buttons.
	 * Capability + nonce verified; the snapshot itself is
	 * HMAC-signed and expires (see SettingsUndo).
	 *
	 * @return void
	 */
	public function handle_settings_undo() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		check_admin_referer( 'abss_settings_undo' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above.
		$undo_action = isset( $_POST['undo_action'] ) ? sanitize_key( wp_unslash( $_POST['undo_action'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above; tab only selects the redirect target from an allowlist.
		$tab = self::resolve_tab( isset( $_POST['undo_tab'] ) ? sanitize_key( wp_unslash( $_POST['undo_tab'] ) ) : '' );
		if ( 'dismiss' === $undo_action ) {
			SettingsUndo::dismiss();
			$status = 'undo-dismissed';
		} else {
			$result = SettingsUndo::revert();
			$status = $result['ok'] ? 'settings-undone' : 'undo-unavailable';
		}
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'        => AdminMenu::SETTINGS_SLUG,
					'tab'         => $tab,
					'abss-status' => $status,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Undo notice for the latest settings change, shown
	 * while its snapshot is usable.
	 *
	 * @param string $tab Current settings tab (redirect target).
	 * @return void
	 */
	private function render_undo_notice( $tab ) {
		$snapshot = SettingsUndo::current();
		if ( null === $snapshot ) {
			return;
		}
		$minutes = max( 1, (int) ceil( ( (int) $snapshot['expires_at'] - time() ) / 60 ) );
		?>
		<div class="notice notice-info">
			<p>
				<?php
				echo esc_html(
					sprintf(
						/* translators: 1: change label, 2: number of settings, 3: minutes left to undo. */
						__( 'Last change: %1$s (%2$d setting(s)). Undo restores the exact previous values. Available for about %3$d more minute(s).', 'ab-security-shield' ),
						(string) $snapshot['label'],
						count( $snapshot['values'] ),
						$minutes
					)
				);
				if ( ! empty( $snapshot['secrets_changed'] ) ) {
					echo ' ' . esc_html__( 'A secret key was also changed in that save; undo does not restore secrets.', 'ab-security-shield' );
				}
				?>
			</p>
			<p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
					<input type="hidden" name="action" value="abss_settings_undo" />
					<input type="hidden" name="undo_action" value="revert" />
					<input type="hidden" name="undo_tab" value="<?php echo esc_attr( $tab ); ?>" />
					<?php wp_nonce_field( 'abss_settings_undo' ); ?>
					<button type="submit" class="button abss-confirm" data-confirm="<?php echo esc_attr__( 'Undo the last settings change and restore the previous values?', 'ab-security-shield' ); ?>">
						<?php echo esc_html__( 'Undo last change', 'ab-security-shield' ); ?>
					</button>
				</form>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
					<input type="hidden" name="action" value="abss_settings_undo" />
					<input type="hidden" name="undo_action" value="dismiss" />
					<input type="hidden" name="undo_tab" value="<?php echo esc_attr( $tab ); ?>" />
					<?php wp_nonce_field( 'abss_settings_undo' ); ?>
					<button type="submit" class="button"><?php echo esc_html__( 'Keep changes (dismiss undo)', 'ab-security-shield' ); ?></button>
				</form>
			</p>
		</div>
		<?php
	}

	/**
	 * Settings tabs (v2.4.0): tab key => label. Eight tabs
	 * replace the single scroll; each tab is its own scoped
	 * form (SettingsForm) merged server-side over the stored
	 * settings, so saving one tab cannot lose another tab's
	 * settings.
	 *
	 * @return array<string,string>
	 */
	public static function tabs() {
		return array(
			'waf'        => __( 'WAF & Rate Limiting', 'ab-security-shield' ),
			'login-ip'   => __( 'Login & IP/Country', 'ab-security-shield' ),
			'bot'        => __( 'Bot & CAPTCHA', 'ab-security-shield' ),
			'hardening'  => __( 'Hardening & Headers', 'ab-security-shield' ),
			'scans'      => __( 'Scans & Auto-Update', 'ab-security-shield' ),
			'two-factor' => __( 'Two-Factor & Sessions', 'ab-security-shield' ),
			'alerts'     => __( 'Alerts / Feeds / Logs', 'ab-security-shield' ),
			'license'    => __( 'License', 'ab-security-shield' ),
		);
	}

	/**
	 * Pre-2.4.0 section key => settings tab, so old
	 * #abss-section-* links land on the tab that now holds
	 * that section (anchor kept on the section heading).
	 *
	 * @return array<string,string>
	 */
	public static function section_tab_map() {
		return array(
			'waf'         => 'waf',
			'login'       => 'login-ip',
			'ip_blocking' => 'login-ip',
			'bot'         => 'bot',
			'hardening'   => 'hardening',
			'scans'       => 'scans',
			'backup'      => 'scans',
			'two_factor'  => 'two-factor',
			'alerts'      => 'alerts',
			'log'         => 'alerts',
			'license'     => 'license',
		);
	}

	/**
	 * Resolve a requested tab; unknown falls back to WAF.
	 *
	 * @param string $requested Requested tab key.
	 * @return string Valid tab key.
	 */
	public static function resolve_tab( $requested ) {
		$tabs = self::tabs();
		return isset( $tabs[ $requested ] ) ? (string) $requested : 'waf';
	}

	/**
	 * URL of a settings tab.
	 *
	 * @param string $tab Tab key.
	 * @return string Admin URL.
	 */
	public static function tab_url( $tab ) {
		return add_query_arg(
			array(
				'page' => AdminMenu::SETTINGS_SLUG,
				'tab'  => self::resolve_tab( $tab ),
			),
			admin_url( 'admin.php' )
		);
	}

	/**
	 * URL of a pre-2.4.0 settings section: its new tab plus
	 * the original anchor.
	 *
	 * @param string $section Section key.
	 * @return string Admin URL.
	 */
	public static function url_for_section( $section ) {
		$map = self::section_tab_map();
		$tab = isset( $map[ $section ] ) ? $map[ $section ] : 'waf';
		return self::tab_url( $tab ) . '#abss-section-' . $section;
	}

	/**
	 * Tab a field belongs to. Signed-feed fields live on the
	 * Alerts / Feeds / Logs tab even though they were
	 * registered under the WAF/Scans sections.
	 *
	 * @param array<string,mixed> $field Field definition.
	 * @return string Tab key.
	 */
	private function field_tab( $field ) {
		$key = (string) $field['key'];
		if ( 0 === strpos( $key, 'waf_rule_feed_' ) || 0 === strpos( $key, 'threat_' ) ) {
			return 'alerts';
		}
		$map = self::section_tab_map();
		return isset( $map[ $field['section'] ] ) ? $map[ $field['section'] ] : 'waf';
	}

	/**
	 * Fields shown on one tab, in definition order.
	 *
	 * @param string $tab Tab key.
	 * @return array<int,array<string,mixed>>
	 */
	private function tab_fields( $tab ) {
		$fields = array();
		foreach ( $this->fields() as $field ) {
			if ( $tab === $this->field_tab( $field ) ) {
				$fields[] = $field;
			}
		}
		return $fields;
	}

	/**
	 * Hardening field keys that can break integrations or
	 * lock the owner out; shown in the separated risky group
	 * with their confirm warnings. Any other hardening field
	 * carrying a warning is risky too.
	 *
	 * @return string[]
	 */
	private function risky_hardening_keys() {
		return array(
			'hardening_coop',
			'xmlrpc_mode',
			'hsts_enabled',
			'hsts_include_subdomains',
			'hsts_preload',
			'hardening_disable_file_editor',
			'hardening_disable_app_passwords',
			'hardening_csp_mode',
			'hardening_csp_policy',
			'hardening_csp_enforce_admin',
		);
	}

	/**
	 * Visible notice for an abss-status redirect flag, so a
	 * handler redirect never lands silently. Unknown flags
	 * render nothing (the value is never output).
	 *
	 * @param string $status Status flag value.
	 * @return array{type:string,message:string}|null
	 */
	private function status_notice( $status ) {
		$notices = array(
			'exclusion-added'         => array( 'success', __( 'WAF exclusion added. It applies only when every non-empty field matches.', 'ab-security-shield' ) ),
			'exclusion-removed'       => array( 'success', __( 'WAF exclusion removed.', 'ab-security-shield' ) ),
			'exclusion-failed'        => array( 'error', __( 'The WAF exclusion could not be saved. Check the path, parameter and rule, then try again.', 'ab-security-shield' ) ),
			'learning-cleared'        => array( 'success', __( 'WAF learning entries cleared.', 'ab-security-shield' ) ),
			'cf-refreshed'            => array( 'success', __( 'Cloudflare ranges refreshed and validated.', 'ab-security-shield' ) ),
			'cf-refresh-failed'       => array( 'error', __( 'Cloudflare ranges could not be refreshed; the previous/bundled ranges stay in force.', 'ab-security-shield' ) ),
			'bot-test-ok'             => array( 'success', __( 'CAPTCHA provider test finished — see the result in the bot protection status panel below.', 'ab-security-shield' ) ),
			'bot-test-error'          => array( 'error', __( 'CAPTCHA provider test reported a problem — see the result in the bot protection status panel below.', 'ab-security-shield' ) ),
			'rule-feed-updated'       => array( 'success', __( 'Signed WAF rule feed updated and verified.', 'ab-security-shield' ) ),
			'rule-feed-rolled-back'   => array( 'success', __( 'Signed WAF rule feed rolled back to the previous rule set.', 'ab-security-shield' ) ),
			'rule-feed-failed'        => array( 'error', __( 'Signed WAF rule feed update failed; the previous rules stay in force. See the feed panel below for the last check detail.', 'ab-security-shield' ) ),
			'threat-feed-updated'     => array( 'success', __( 'Threat-intel feed updated and verified.', 'ab-security-shield' ) ),
			'threat-feed-rolled-back' => array( 'success', __( 'Threat-intel feed rolled back to the previous data.', 'ab-security-shield' ) ),
			'threat-feed-failed'      => array( 'error', __( 'Threat-intel feed update failed; the previous data stays in force. See the feed panel below for the last check detail.', 'ab-security-shield' ) ),
			'threat-report-sent'      => array( 'success', __( 'Anonymised threat report sent.', 'ab-security-shield' ) ),
			'threat-report-failed'    => array( 'error', __( 'The anonymised threat report could not be sent. See the feed panel below for the last status.', 'ab-security-shield' ) ),
			'license-activated'       => array( 'success', __( 'License activated. The status panel below shows your tier and limits.', 'ab-security-shield' ) ),
			'license-failed'          => array( 'error', __( 'That license key could not be verified. Check for typing errors, or contact support using the email in the license panel below.', 'ab-security-shield' ) ),
			'license-deactivated'     => array( 'success', __( 'License deactivated. This site is back to Free limits; paired hub sites keep working.', 'ab-security-shield' ) ),
			'settings-undone'         => array( 'success', __( 'Undone. Settings are back to their previous values.', 'ab-security-shield' ) ),
			'undo-dismissed'          => array( 'success', __( 'Undo dismissed. Your changes stay as saved.', 'ab-security-shield' ) ),
			'undo-unavailable'        => array( 'warning', __( 'That change can no longer be undone (the undo snapshot expired or was already used). Every value below can still be changed manually.', 'ab-security-shield' ) ),
			'license-checked'         => array( 'success', __( 'Online license check completed.', 'ab-security-shield' ) ),
			'license-check-failed'    => array( 'error', __( 'Online license check failed; the offline license status stays in force.', 'ab-security-shield' ) ),
		);
		if ( ! isset( $notices[ $status ] ) ) {
			return null;
		}
		return array(
			'type'    => $notices[ $status ][0],
			'message' => $notices[ $status ][1],
		);
	}

	/**
	 * Tab a handler status belongs to, so its redirect lands
	 * where the notice and the relevant panel are visible.
	 *
	 * @param string $status Status flag value.
	 * @return string Tab key.
	 */
	private function status_tab( $status ) {
		if ( 0 === strpos( $status, 'bot-test-' ) ) {
			return 'bot';
		}
		if ( 0 === strpos( $status, 'cf-' ) ) {
			return 'login-ip';
		}
		if ( 0 === strpos( $status, 'rule-feed-' ) || 0 === strpos( $status, 'threat-' ) ) {
			return 'alerts';
		}
		if ( 0 === strpos( $status, 'license-' ) ) {
			return 'license';
		}
		return 'waf';
	}

	/**
	 * Render the settings page: eight tabs (?tab=), each its
	 * own scoped form via SettingsForm (only this tab's
	 * fields are posted; secrets blank = keep). The save
	 * merges over the stored settings, so saving one tab
	 * preserves all other tabs exactly. Plain links and forms — no
	 * JavaScript required; the sticky save bar is progressive
	 * enhancement and a normal submit button always shows.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing/status flags after nonce-verified redirects; values are only compared against allowlists, never output.
		$tab = self::resolve_tab( isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : '' );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- See above.
		$just_reset = isset( $_GET['abss-reset'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['abss-reset'] ) );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- See above.
		$status = isset( $_GET['abss-status'] ) ? sanitize_key( wp_unslash( $_GET['abss-status'] ) ) : '';
		$notice = '' !== $status ? $this->status_notice( $status ) : null;

		$tab_links = array();
		foreach ( self::tabs() as $tab_key => $tab_label ) {
			$tab_links[ $tab_key ] = array(
				'label' => $tab_label,
				'url'   => self::tab_url( $tab_key ),
			);
		}

		$fields       = $this->tab_fields( $tab );
		$visible_keys = array_column( $fields, 'key' );
		$sections     = $this->sections();

		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'Security Shield Settings', 'ab-security-shield' ); ?></h1>

			<?php settings_errors(); ?>

			<?php if ( $just_reset ) : ?>
				<div class="notice notice-success is-dismissible">
					<p><?php echo esc_html__( 'Settings reset to safe defaults. The saved API key was cleared.', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<?php if ( null !== $notice ) : ?>
				<div class="notice notice-<?php echo esc_attr( $notice['type'] ); ?> is-dismissible">
					<p><?php echo esc_html( $notice['message'] ); ?></p>
				</div>
			<?php endif; ?>

			<?php $this->render_undo_notice( $tab ); ?>

			<?php
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::tabs() escapes labels and URLs.
			echo Ui::tabs( $tab_links, $tab, __( 'Settings tabs', 'ab-security-shield' ) );
			?>

			<p class="description"><?php echo esc_html__( 'Saving this tab preserves every other tab exactly as saved. Secrets are never shown: leave a secret blank to keep it, or use its Replace toggle.', 'ab-security-shield' ); ?></p>

			<?php SettingsForm::open( $visible_keys, 'tab-' . $tab ); ?>
				<?php
				$rendered_sections = array();
				foreach ( $fields as $field ) {
					$rendered_sections[ $field['section'] ] = true;
				}
				foreach ( array_keys( $rendered_sections ) as $section_key ) :
					$section_fields = array();
					foreach ( $fields as $field ) {
						if ( $section_key === $field['section'] ) {
							$section_fields[] = $field;
						}
					}
					?>
					<div id="abss-section-<?php echo esc_attr( $section_key ); ?>" class="abss-section-anchor"></div>
					<h2><?php echo esc_html( $sections[ $section_key ]['title'] ); ?></h2>
					<p><?php echo esc_html( $sections[ $section_key ]['intro'] ); ?></p>
					<?php if ( 'hardening' === $section_key ) : ?>
						<?php $this->render_hardening_groups( $section_fields ); ?>
					<?php else : ?>
						<?php $this->render_field_rows( $section_fields ); ?>
					<?php endif; ?>
				<?php endforeach; ?>
				<?php
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::save_bar() escapes its label.
				echo Ui::save_bar();
				submit_button( __( 'Save settings', 'ab-security-shield' ) );
				?>
			<?php SettingsForm::close(); ?>

			<?php $this->render_extra_panels( $tab ); ?>

			<hr />

			<h2><?php echo esc_html__( 'Reset', 'ab-security-shield' ); ?></h2>
			<p><?php echo esc_html__( 'Restore every setting to the safe defaults. This also clears the saved vulnerability API key, the IP allowlist and the IP/country blocklists.', 'ab-security-shield' ); ?></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_reset_settings" />
				<?php wp_nonce_field( 'abss_reset_settings' ); ?>
				<?php
				submit_button(
					__( 'Reset to safe defaults', 'ab-security-shield' ),
					'secondary abss-confirm',
					'submit',
					true,
					array(
						'data-confirm' => __( 'Reset all Security Shield settings to safe defaults? The saved API key, IP allowlist and IP/country blocklists will be cleared.', 'ab-security-shield' ),
					)
				);
				?>
			</form>
		</div>
		<?php
	}

	/**
	 * Render fields as a form table (label column + control),
	 * matching the previous Settings API markup.
	 *
	 * @param array<int,array<string,mixed>> $fields Fields to render.
	 * @return void
	 */
	private function render_field_rows( $fields ) {
		?>
		<table class="form-table" role="presentation">
			<tbody>
			<?php foreach ( $fields as $field ) : ?>
				<tr>
					<th scope="row">
						<label for="abss-field-<?php echo esc_attr( $field['key'] ); ?>"><?php echo esc_html( $field['label'] ); ?></label>
					</th>
					<td><?php $this->render_field( array( 'field' => $field ) ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<?php
	}

	/**
	 * Hardening fields split into safe vs risky groups,
	 * visually separated; risky controls keep their warning
	 * text and JS confirmation (saving still works without
	 * JavaScript).
	 *
	 * @param array<int,array<string,mixed>> $fields Hardening fields.
	 * @return void
	 */
	private function render_hardening_groups( $fields ) {
		$risky_keys = $this->risky_hardening_keys();
		$safe       = array();
		$risky      = array();
		foreach ( $fields as $field ) {
			if ( in_array( $field['key'], $risky_keys, true ) || ! empty( $field['warning'] ) ) {
				$risky[] = $field;
			} else {
				$safe[] = $field;
			}
		}
		?>
		<div class="abss-hardening-safe">
			<h3><?php echo esc_html__( 'Safe toggles', 'ab-security-shield' ); ?></h3>
			<p class="description"><?php echo esc_html__( 'Safe options are on by default and reverse on the next request after you switch them off.', 'ab-security-shield' ); ?></p>
			<?php $this->render_field_rows( $safe ); ?>
		</div>
		<div class="abss-hardening-risky">
			<h3><?php echo esc_html__( 'Risky toggles — check before enabling', 'ab-security-shield' ); ?></h3>
			<p class="description"><?php echo esc_html__( 'These can break integrations, checkout popups or sign-in, and HSTS/CSP are hard to undo. Read each warning, test on staging, and keep the wp-config.php recovery constants from the warnings in mind.', 'ab-security-shield' ); ?></p>
			<?php $this->render_field_rows( $risky ); ?>
		</div>
		<?php
	}

	/**
	 * Render one settings field.
	 *
	 * @param array<string,mixed> $args Field arguments from add_settings_field().
	 * @return void
	 */
	public function render_field( $args ) {
		$field    = $args['field'];
		$settings = Settings::all();
		$value    = isset( $settings[ $field['key'] ] ) ? $settings[ $field['key'] ] : null;
		$id       = 'abss-field-' . $field['key'];
		$name     = Settings::OPTION_NAME . '[' . $field['key'] . ']';

		switch ( $field['type'] ) {
			case 'checkbox':
				?>
				<label for="<?php echo esc_attr( $id ); ?>">
					<input
						type="checkbox"
						id="<?php echo esc_attr( $id ); ?>"
						name="<?php echo esc_attr( $name ); ?>"
						value="1"
						<?php checked( (bool) $value ); ?>
						<?php if ( ! empty( $field['warning'] ) && is_string( $field['warning'] ) ) : ?>
							class="abss-risky-toggle"
							data-confirm="<?php echo esc_attr( $field['warning'] ); ?>"
						<?php endif; ?>
					/>
					<?php echo esc_html( $field['checkbox_label'] ); ?>
				</label>
				<?php
				break;

			case 'number':
				?>
				<input
					type="number"
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					value="<?php echo esc_attr( (string) $value ); ?>"
					min="<?php echo esc_attr( (string) $field['min'] ); ?>"
					max="<?php echo esc_attr( (string) $field['max'] ); ?>"
					step="1"
					class="small-text"
				/>
				<?php
				break;

			case 'select':
				?>
				<select
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					<?php if ( ! empty( $field['confirm_value'] ) && ! empty( $field['warning'] ) ) : ?>
						class="abss-risky-select"
						data-confirm-value="<?php echo esc_attr( $field['confirm_value'] ); ?>"
						data-confirm="<?php echo esc_attr( $field['warning'] ); ?>"
					<?php endif; ?>
				>
					<?php foreach ( $field['options'] as $option_value => $option_label ) : ?>
						<option value="<?php echo esc_attr( $option_value ); ?>" <?php selected( $value, $option_value ); ?>>
							<?php echo esc_html( $option_label ); ?>
						</option>
					<?php endforeach; ?>
				</select>
				<?php
				break;

			case 'textarea':
				?>
				<textarea
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					rows="<?php echo esc_attr( (string) ( isset( $field['rows'] ) ? $field['rows'] : 4 ) ); ?>"
					class="large-text code"
				><?php echo esc_textarea( implode( "\n", (array) $value ) ); ?></textarea>
				<?php
				break;

			case 'text':
				?>
				<input
					type="text"
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					value="<?php echo esc_attr( implode( ', ', (array) $value ) ); ?>"
					class="regular-text code"
					autocomplete="off"
				/>
				<?php
				break;

			case 'email':
				?>
				<input
					type="email"
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					value="<?php echo esc_attr( (string) $value ); ?>"
					class="regular-text"
					autocomplete="email"
				/>
				<?php
				break;

			case 'custom_rules':
				$rules   = is_array( $value ) ? array_values( $value ) : array();
				$rules[] = array(
					'pattern' => '',
					'action'  => 'monitor',
					'label'   => '',
				);
				foreach ( $rules as $index => $rule ) :
					?>
					<p>
						<label>
							<?php echo esc_html__( 'Pattern (regex, no delimiters)', 'ab-security-shield' ); ?>
							<input type="text" class="regular-text code" name="<?php echo esc_attr( $name . '[' . $index . '][pattern]' ); ?>" value="<?php echo esc_attr( isset( $rule['pattern'] ) ? (string) $rule['pattern'] : '' ); ?>" />
						</label>
						<label>
							<?php echo esc_html__( 'Action', 'ab-security-shield' ); ?>
							<select name="<?php echo esc_attr( $name . '[' . $index . '][action]' ); ?>">
								<option value="monitor" <?php selected( isset( $rule['action'] ) ? $rule['action'] : 'monitor', 'monitor' ); ?>><?php echo esc_html__( 'Monitor', 'ab-security-shield' ); ?></option>
								<option value="block" <?php selected( isset( $rule['action'] ) ? $rule['action'] : 'monitor', 'block' ); ?>><?php echo esc_html__( 'Block (only in block mode)', 'ab-security-shield' ); ?></option>
							</select>
						</label>
						<label>
							<?php echo esc_html__( 'Label', 'ab-security-shield' ); ?>
							<input type="text" name="<?php echo esc_attr( $name . '[' . $index . '][label]' ); ?>" value="<?php echo esc_attr( isset( $rule['label'] ) ? (string) $rule['label'] : '' ); ?>" />
						</label>
					</p>
					<?php
				endforeach;
				break;

			case 'api_key':
				$key_saved   = '' !== (string) $value;
				$clear_name  = 'vulnerability_api_key' === $field['key']
					? 'clear_vulnerability_api_key'
					: 'clear_' . $field['key'];
				$clear_id    = 'vulnerability_api_key' === $field['key']
					? 'abss-field-clear-api-key'
					: 'abss-field-clear-' . str_replace( '_', '-', $field['key'] );
				$placeholder = isset( $field['placeholder'] ) && is_string( $field['placeholder'] )
					? $field['placeholder']
					: __( 'Paste your API key', 'ab-security-shield' );
				$clear_label = isset( $field['clear_label'] ) && is_string( $field['clear_label'] )
					? $field['clear_label']
					: __( 'Remove the saved key', 'ab-security-shield' );
				if ( $key_saved ) :
					?>
					<p class="abss-secret-saved"><?php echo esc_html__( 'Saved — leave blank to keep it. The saved secret is never shown.', 'ab-security-shield' ); ?></p>
					<details class="abss-secret-replace">
						<summary><?php echo esc_html__( 'Replace saved secret', 'ab-security-shield' ); ?></summary>
					<?php
				endif;
				?>
				<input
					type="password"
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					value=""
					class="regular-text"
					autocomplete="off"
					placeholder="<?php echo esc_attr( $key_saved ? __( 'Saved — leave blank to keep it', 'ab-security-shield' ) : $placeholder ); ?>"
				/>
				<?php if ( $key_saved ) : ?>
					</details>
				<?php endif; ?>
				<?php if ( $key_saved ) : ?>
					<label for="<?php echo esc_attr( $clear_id ); ?>">
						<input
							type="checkbox"
							id="<?php echo esc_attr( $clear_id ); ?>"
							name="<?php echo esc_attr( Settings::OPTION_NAME . '[' . $clear_name . ']' ); ?>"
							value="1"
						/>
						<?php echo esc_html( $clear_label ); ?>
					</label>
				<?php endif; ?>
				<?php
				break;
		}

		if ( ! empty( $field['description'] ) ) {
			echo '<p class="description">' . esc_html( $field['description'] ) . '</p>';
		}

		if ( ! empty( $field['warning'] ) && is_string( $field['warning'] ) ) {
			echo '<p class="description abss-warning"><strong>' . esc_html__( 'Careful:', 'ab-security-shield' ) . '</strong> ' . esc_html( $field['warning'] ) . '</p>';
		}
	}

	/**
	 * Settings sections.
	 *
	 * @return array<string,array<string,string>>
	 */
	private function sections() {
		return array(
			'login'       => array(
				'title' => __( 'Login protection', 'ab-security-shield' ),
				'intro' => __( 'Active. Failed logins are counted per IP address plus username, and per IP address across all usernames (username-rotation attacks); allowlisted IPs are never locked out. Emergency bypass: define ABSS_DISABLE_LOGIN_PROTECTION as true in wp-config.php.', 'ab-security-shield' ),
			),
			'bot'         => array(
				'title' => __( 'Bot protection / CAPTCHA', 'ab-security-shield' ),
				'intro' => __( 'Layered, risk-based protection for public forms (login, registration, lost password, comments, classic WooCommerce checkout and my-account): a hidden honeypot field, a signed form-timing check, a proof-of-JavaScript signal and scanner user-agent heuristics score each submission, and a CAPTCHA is required only when the risk score reaches the threshold, after repeated login failures, or always if you opt in. The built-in arithmetic question needs no external service. If you choose Turnstile, hCaptcha or reCAPTCHA, the visitor browser loads that provider script and this server sends the response token and visitor IP to the provider for verification — only then, and only on covered forms. Administrators and allowlisted IPs are exempt. Honest limits: the WooCommerce Store API / block checkout and Elementor Pro form widgets cannot be challenged this way, and determined bots can still pass. Emergency bypass: define ABSS_DISABLE_BOT_PROTECTION as true in wp-config.php.', 'ab-security-shield' ),
			),
			'ip_blocking' => array(
				'title' => __( 'Login IP & country blocking', 'ab-security-shield' ),
				'intro' => __( 'Blocks login attempts only — visitors and WooCommerce customers can still browse and buy. Allowlisted IPs are always exempt. Country blocking is off by default: without a Cloudflare country header, the login IP address is sent to ipapi.co to detect its country (cached 24 hours); unknown countries are never blocked. Emergency bypass: ABSS_DISABLE_LOGIN_PROTECTION in wp-config.php also disables this blocking.', 'ab-security-shield' ),
			),
			'waf'         => array(
				'title' => __( 'Web application firewall (WAF)', 'ab-security-shield' ),
				'intro' => __( 'Inspects requests for known attack patterns (SQL injection, XSS, code/command execution, file inclusion, scanner user agents) in the URI, form parameters and raw JSON/XML bodies (REST, WooCommerce Store API, XML-RPC). It starts in monitor mode: matches are counted and logged, nothing is blocked. Review the activity log, then switch to block mode when you are confident there are no false positives. Honest limits: this in-plugin WAF inspects requests after WordPress loads — it is not a server-level firewall and cannot stop attacks that never reach WordPress; scanning is bounded, so a payload buried in the middle of a very large value or body can evade it. Administrators (unless you enable inspecting them below), allowlisted IPs and password/nonce fields are never inspected. Logged-in users including subscribers are inspected; Elementor editor saves by users who can edit posts, editor post-content fields, and WooCommerce checkout address/order-note fields get scoped field-level relief only. Emergency bypass: define ABSS_DISABLE_WAF as true in wp-config.php.', 'ab-security-shield' ),
			),
			'hardening'   => array(
				'title' => __( 'Hardening', 'ab-security-shield' ),
				'intro' => __( 'Active. Safe options are on by default (including the conservative Permissions-Policy preset, which cannot break payment, geolocation, fullscreen or autoplay); risky options — XML-RPC, file editor, application passwords, Cross-Origin-Opener-Policy and Content Security Policy enforcement — are off and marked with a warning. Every toggle reverses on the next request after you switch it off. CSP recovery bypass: define ABSS_DISABLE_CSP as true in wp-config.php.', 'ab-security-shield' ),
			),
			'scans'       => array(
				'title' => __( 'Scans', 'ab-security-shield' ),
				'intro' => __( 'File integrity, the malware scan and the vulnerability check are active. The malware scan is report-only: plugin files are compared with official WordPress.org checksums (slug and version only are sent; themes cannot be checksum-verified) and PHP files are signature-scanned locally. Nothing is deleted automatically. The vulnerability check uses your own WPScan API token: the free plan allows 25 requests per day for non-commercial use, so checks rotate through components. Business/client sites need a paid WPScan plan — check their terms. Auto-update of vulnerable plugins (below) is off by default and only ever installs WordPress.org packages that fix the known vulnerability.', 'ab-security-shield' ),
			),
			'backup'      => array(
				'title' => __( 'Backup', 'ab-security-shield' ),
				'intro' => __( 'Database + wp-content backups under Security Shield > Backup, stored in protected wp-content/abss-backups/ storage with hash-verified restore. Scheduled backups are off by default. Backups contain the full database (password hashes, secret keys): download copies off-site and keep them private. This is not a replacement for host-level backups, and very large sites can exceed PHP time/memory/disk limits. Schedule, retention and the pre-update safety toggle cannot be changed by a central hub or settings import.', 'ab-security-shield' ),
			),
			'alerts'      => array(
				'title' => __( 'Email alerts', 'ab-security-shield' ),
				'intro' => __( 'Active. Alerts cover login lockouts, file integrity issues, malware scan findings, known vulnerabilities, administrator logins from new IP addresses and correlated suspicious activity. Repeat alerts are throttled and capped daily; suppressed events are counted and summarised in the next alert. The weekly security report (on by default) summarises the last 7 days from data already stored on this site — it triggers no scans and contacts no external service. Send a test email or the report now from the dashboard.', 'ab-security-shield' ),
			),
			'two_factor'  => array(
				'title' => __( 'Two-factor authentication', 'ab-security-shield' ),
				'intro' => __( 'Authenticator-app (TOTP) codes entered on the login form. Users enrol from their profile screen; recovery codes are issued at enrolment. Application passwords are not challenged. Off by default.', 'ab-security-shield' ),
			),
			'license'     => array(
				'title' => __( 'License', 'ab-security-shield' ),
				'intro' => __( 'Every security feature is free at every tier — WAF, login protection, two-factor/passkeys, scans, backup and alerts are never locked. A license only raises how many client sites a central-management hub may add: Free 3, Pro 25, Agency unlimited. Sites already paired above a limit keep working, and an expired license has a 14-day grace period before returning to Free limits. Keys verify offline on this site; no server is contacted unless you enable the optional online check below.', 'ab-security-shield' ),
			),
			'log'         => array(
				'title' => __( 'Activity log', 'ab-security-shield' ),
				'intro' => __( 'Active. Passwords, tokens, cookies and API keys are never logged. Entries older than the retention period are deleted daily.', 'ab-security-shield' ),
			),
		);
	}

	/**
	 * Maintenance-hour select options: any time, or an
	 * hour of day in site time.
	 *
	 * @return array<string,string>
	 */
	private function maintenance_hour_options() {
		$options = array( '-1' => __( 'Any time', 'ab-security-shield' ) );
		for ( $hour = 0; $hour < 24; $hour++ ) {
			$options[ (string) $hour ] = sprintf( '%02d:00', $hour );
		}
		return $options;
	}

	/**
	 * All boolean setting keys shown as checkboxes on this page.
	 *
	 * @return string[]
	 */
	private function boolean_keys() {
		$keys = array();

		foreach ( $this->fields() as $field ) {
			if ( 'checkbox' === $field['type'] ) {
				$keys[] = $field['key'];
			}
		}

		return $keys;
	}

	/**
	 * Field definitions.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private function fields() {
		$current_ip       = $this->current_ip();
		$self_blocked     = '' !== $current_ip && ( new IpBlocking() )->ip_is_blocklisted( $current_ip );
		$cf_country       = IpBlocking::cloudflare_country();
		$report           = new WeeklyReport();
		$last_sent        = $report->last_sent();
		$next_report      = $report->next_scheduled();
		$hsts_warnings    = Hardening::hsts_warnings( Settings::all(), function_exists( 'is_ssl' ) && is_ssl() );
		$hsts_description = __( 'Sent on HTTPS only, independent of the security-headers toggle.', 'ab-security-shield' )
			. ( empty( $hsts_warnings ) ? '' : ' ' . implode( ' ', $hsts_warnings ) );
		$country_warn     = null !== $cf_country
			&& (bool) Settings::get( 'country_block_enabled', false )
			&& in_array( $cf_country, (array) Settings::get( 'blocked_countries', array() ), true );

		return array(
			// Login.
			array(
				'key'            => 'login_protection_enabled',
				'section'        => 'login',
				'type'           => 'checkbox',
				'label'          => __( 'Login protection', 'ab-security-shield' ),
				'checkbox_label' => __( 'Limit failed login attempts', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'         => 'login_max_attempts',
				'section'     => 'login',
				'type'        => 'number',
				'label'       => __( 'Maximum failed attempts', 'ab-security-shield' ),
				'description' => __( 'Failed logins allowed before lockout (3–20).', 'ab-security-shield' ),
				'min'         => 3,
				'max'         => 20,
			),
			array(
				'key'         => 'login_lockout_minutes',
				'section'     => 'login',
				'type'        => 'number',
				'label'       => __( 'Lockout duration (minutes)', 'ab-security-shield' ),
				'description' => __( 'How long a lockout lasts (1–1440 minutes).', 'ab-security-shield' ),
				'min'         => 1,
				'max'         => 1440,
			),
			array(
				'key'         => 'login_ip_max_failures',
				'section'     => 'login',
				'type'        => 'number',
				'label'       => __( 'Per-IP failure limit (all usernames)', 'ab-security-shield' ),
				'description' => __( 'Failures from one IP address across all usernames within one hour before the whole IP is locked for the lockout duration. Catches username-rotation guessing that per-username lockouts miss. Default 20; set 0 to disable. A successful login does not reset this counter. Behind a shared/NAT address this can lock out other people at the same address — allowlist trusted addresses.', 'ab-security-shield' ),
				'min'         => 0,
				'max'         => 200,
			),
			array(
				'key'         => 'login_allowlist',
				'section'     => 'login',
				'type'        => 'textarea',
				'label'       => __( 'IP allowlist', 'ab-security-shield' ),
				'description' => '' !== $current_ip
					? sprintf(
						/* translators: %s: the admin's current IP address. */
						__( 'One IP address per line. Allowlisted IPs are never locked out. Your current IP appears to be %s — add it before relying on lockouts.', 'ab-security-shield' ),
						$current_ip
					)
					: __( 'One IP address per line. Allowlisted IPs are never locked out.', 'ab-security-shield' ),
			),

			array(
				'key'            => 'login_progressive_delay',
				'section'        => 'login',
				'type'           => 'checkbox',
				'label'          => __( 'Progressive login delay', 'ab-security-shield' ),
				'checkbox_label' => __( 'Slow down repeated failed logins', 'ab-security-shield' ),
				'description'    => __( 'Adds a growing delay (capped) after failed logins. Trade-off: each delayed failure holds a PHP worker, so under a large flood this can contribute to worker exhaustion — lockouts and the per-IP limit still apply.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'login_captcha_after',
				'section'     => 'login',
				'type'        => 'number',
				'label'       => __( 'CAPTCHA after failures', 'ab-security-shield' ),
				'description' => __( 'Show a simple arithmetic question on the login form after this many failures from an IP (default 3, 0 disables, max 20). It adds friction for real users who mistype, and is a speed bump for bots, not proof of humanity.', 'ab-security-shield' ),
				'min'         => 0,
				'max'         => 20,
			),
			array(
				'key'            => 'login_suspicious_alerts',
				'section'        => 'login',
				'type'           => 'checkbox',
				'label'          => __( 'Suspicious-login alerts', 'ab-security-shield' ),
				'checkbox_label' => __( 'Alert on administrator logins from new IP/browser combinations', 'ab-security-shield' ),
				'description'    => __( 'Trusted devices (Sessions page) suppress this alert only; they never bypass password or two-factor checks.', 'ab-security-shield' ),
			),

			// Bot protection / CAPTCHA.
			array(
				'key'            => 'bot_protection_enabled',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Bot protection', 'ab-security-shield' ),
				'checkbox_label' => __( 'Protect public forms from automated submissions', 'ab-security-shield' ),
				'description'    => __( 'On by default. Turning it off restores the previous login-only arithmetic CAPTCHA behaviour.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'bot_mode',
				'section'     => 'bot',
				'type'        => 'select',
				'label'       => __( 'Bot protection mode', 'ab-security-shield' ),
				'description' => __( 'Monitor (fresh-install default): matches are logged and counted but every submission is allowed, so checkout can never hard-block a real customer on day one. Review the counters/activity log for a few days, then switch to Block: honeypot/scanner hard signals and failed CAPTCHAs are rejected.', 'ab-security-shield' ),
				'options'     => array(
					'monitor' => __( 'Monitor only (default; log, allow everything)', 'ab-security-shield' ),
					'block'   => __( 'Block', 'ab-security-shield' ),
				),
			),
			array(
				'key'            => 'bot_honeypot_enabled',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Honeypot field', 'ab-security-shield' ),
				'checkbox_label' => __( 'Add a hidden field only bots fill in', 'ab-security-shield' ),
				'description'    => __( 'The field name is unique to this site. A filled honeypot from an anonymous visitor is blocked in block mode; logged-in users only get a risk score (autofill extensions exist).', 'ab-security-shield' ),
			),
			array(
				'key'            => 'bot_timing_enabled',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Form timing check', 'ab-security-shield' ),
				'checkbox_label' => __( 'Flag submissions that arrive suspiciously fast', 'ab-security-shield' ),
				'description'    => __( 'A signed timestamp is embedded when the form renders. Too-fast, stale (cached page) or missing tokens are risk signals only, never a block on their own, so slow visitors and page caches cannot lock anyone out.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'bot_timing_min_seconds',
				'section'     => 'bot',
				'type'        => 'number',
				'label'       => __( 'Minimum form time (seconds)', 'ab-security-shield' ),
				'description' => __( 'Submissions faster than this count as a risk signal (default 2, 0–30).', 'ab-security-shield' ),
				'min'         => 0,
				'max'         => 30,
			),
			array(
				'key'            => 'bot_js_challenge_enabled',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'JavaScript signal', 'ab-security-shield' ),
				'checkbox_label' => __( 'Flag submissions with no JavaScript execution', 'ab-security-shield' ),
				'description'    => __( 'A small inline script fills a hidden field. Absence is only a risk signal: no-JS and assistive-technology visitors fall back to the CAPTCHA instead of being blocked. A strict Content Security Policy without inline scripts will make every visitor look no-JS.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'bot_ua_heuristics_enabled',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'User-agent heuristics', 'ab-security-shield' ),
				'checkbox_label' => __( 'Flag scanner tools, headless browsers and empty user agents', 'ab-security-shield' ),
				'description'    => __( 'Known scanner/attack-tool user agents (sqlmap, nikto, nuclei and similar), headless-browser markers and an empty user agent on a form submission are risk signals. User agents can be spoofed, so this catches lazy bots only.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'bot_block_scanner_ua',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Block scanner user agents', 'ab-security-shield' ),
				'checkbox_label' => __( 'Hard-block known scanner user agents on covered forms', 'ab-security-shield' ),
				'description'    => __( 'Off by default (risk signal only). Turn on only if no legitimate integration posts to these forms with a tool user agent.', 'ab-security-shield' ),
				'warning'        => __( 'A legitimate monitoring or integration tool posting to a covered form with a scanner-like user agent will be blocked in block mode.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'bot_risk_threshold',
				'section'     => 'bot',
				'type'        => 'number',
				'label'       => __( 'CAPTCHA risk threshold', 'ab-security-shield' ),
				'description' => __( 'Risk score at which a CAPTCHA is required (default 3, 1–10). Signals: too-fast/scanner/headless/empty user agent = 2 each; no-JS/stale or invalid timing = 1 each. Lower is stricter and challenges more real visitors.', 'ab-security-shield' ),
				'min'         => 1,
				'max'         => 10,
			),
			array(
				'key'         => 'bot_captcha_provider',
				'section'     => 'bot',
				'type'        => 'select',
				'label'       => __( 'CAPTCHA provider', 'ab-security-shield' ),
				'description' => __( 'Built-in arithmetic question (default) contacts no external service. Turnstile/hCaptcha/reCAPTCHA load the provider script in the visitor browser and send the response token plus visitor IP to the provider for server-side verification, only on covered forms when a CAPTCHA is shown. If an external provider is selected but its keys are missing, the built-in question is used instead of locking the form.', 'ab-security-shield' ),
				'options'     => array(
					'builtin'      => __( 'Built-in arithmetic question (no external service)', 'ab-security-shield' ),
					'turnstile'    => __( 'Cloudflare Turnstile', 'ab-security-shield' ),
					'hcaptcha'     => __( 'hCaptcha', 'ab-security-shield' ),
					'recaptcha_v2' => __( 'Google reCAPTCHA v2 checkbox', 'ab-security-shield' ),
					'recaptcha_v3' => __( 'Google reCAPTCHA v3 score (invisible)', 'ab-security-shield' ),
				),
			),
			array(
				'key'         => 'bot_captcha_site_key',
				'section'     => 'bot',
				'type'        => 'text',
				'label'       => __( 'CAPTCHA site key', 'ab-security-shield' ),
				'description' => __( 'Public site key from the provider (printed in the form). Only needed for an external provider. Create separate keys for this site/domain at the provider.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'bot_captcha_secret_key',
				'section'     => 'bot',
				'type'        => 'api_key',
				'label'       => __( 'CAPTCHA secret key', 'ab-security-shield' ),
				'description' => __( 'Server-side secret from the provider. Stored in the database, masked here, never logged and never included in settings exports. Leave blank to keep the saved secret.', 'ab-security-shield' ),
				'placeholder' => __( 'Paste the provider secret key', 'ab-security-shield' ),
				'clear_label' => __( 'Remove the saved secret key', 'ab-security-shield' ),
			),
			array(
				'key'         => 'bot_recaptcha_v3_threshold',
				'section'     => 'bot',
				'type'        => 'number',
				'label'       => __( 'reCAPTCHA v3 score threshold (%)', 'ab-security-shield' ),
				'description' => __( 'Minimum v3 score to pass, as a percentage (default 50 = score 0.50, Google\'s suggested starting point). Higher blocks more bots and more real visitors. Only used with reCAPTCHA v3.', 'ab-security-shield' ),
				'min'         => 0,
				'max'         => 100,
			),
			array(
				'key'            => 'bot_captcha_fail_open',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Provider outage behaviour', 'ab-security-shield' ),
				'checkbox_label' => __( 'Fail open: allow submissions when the provider cannot verify', 'ab-security-shield' ),
				'description'    => __( 'On by default: if the provider is unreachable or returns an error, the submission is allowed and the error is logged, so a third-party outage cannot lock every customer out. Turn off to fail closed (block) instead — stronger, but a provider outage then blocks covered forms.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'bot_captcha_always',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Always require CAPTCHA', 'ab-security-shield' ),
				'checkbox_label' => __( 'Show the CAPTCHA on every covered form, not only risky submissions', 'ab-security-shield' ),
				'description'    => __( 'Off by default (risk-based). Always-on adds friction for every visitor, including checkout customers.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'bot_protect_login',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Protect login form', 'ab-security-shield' ),
				'checkbox_label' => __( 'Bot-check wp-login and WooCommerce login submissions', 'ab-security-shield' ),
				'description'    => __( 'CAPTCHA also appears after the login-failure threshold above. API/application-password authentication is never challenged here.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'bot_protect_registration',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Protect registration forms', 'ab-security-shield' ),
				'checkbox_label' => __( 'Bot-check core and WooCommerce registration', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'bot_protect_lost_password',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Protect lost-password form', 'ab-security-shield' ),
				'checkbox_label' => __( 'Bot-check password-reset requests', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'bot_protect_comments',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Protect comment form', 'ab-security-shield' ),
				'checkbox_label' => __( 'Bot-check comment submissions', 'ab-security-shield' ),
				'description'    => __( 'Blocked comments are rejected with a generic message and are not stored. This complements, and does not replace, Akismet-style content spam filtering.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'bot_protect_checkout',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'Protect WooCommerce checkout', 'ab-security-shield' ),
				'checkbox_label' => __( 'Bot-check classic (shortcode) checkout submissions', 'ab-security-shield' ),
				'description'    => __( 'Classic checkout only: the block checkout / Store API has no form field to challenge and is not covered. If a risky checkout is blocked, the customer is asked to reload and complete the security check.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'bot_protect_woo_account',
				'section'        => 'bot',
				'type'           => 'checkbox',
				'label'          => __( 'WooCommerce my-account forms', 'ab-security-shield' ),
				'checkbox_label' => __( 'Show bot-protection fields on my-account login/register forms', 'ab-security-shield' ),
				'description'    => __( 'Enforcement is shared with the login/registration toggles above; this controls field rendering on the my-account forms.', 'ab-security-shield' ),
			),

			// Login IP & country blocking.
			array(
				'key'         => 'ip_blocklist',
				'section'     => 'ip_blocking',
				'type'        => 'textarea',
				'label'       => __( 'IP blocklist', 'ab-security-shield' ),
				'description' => $self_blocked
					? sprintf(
						/* translators: %s: the admin's current IP address. */
						__( 'WARNING: your current IP %s matches the blocklist. You are only still signed in because allowlisted IPs are exempt or your session already exists — add your IP to the allowlist before saving, or you may lock yourself out. One IP address or CIDR range per line (e.g. 203.0.113.10 or 203.0.113.0/24). Invalid entries are removed on save.', 'ab-security-shield' ),
						$current_ip
					)
					: __( 'One IP address or CIDR range per line (e.g. 203.0.113.10, 203.0.113.0/24, 2001:db8::/32). Login attempts from these addresses are rejected; browsing is unaffected. Invalid entries are removed on save. Allowlisted IPs are always exempt.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'country_block_enabled',
				'section'        => 'ip_blocking',
				'type'           => 'checkbox',
				'label'          => __( 'Country blocking', 'ab-security-shield' ),
				'checkbox_label' => __( 'Block logins from the countries below', 'ab-security-shield' ),
				'description'    => __( 'Country is read from the Cloudflare CF-IPCountry header only when the connection really comes from a Cloudflare address (a spoofed header sent directly to this server is ignored); otherwise the login IP is sent to ipapi.co over HTTPS and the result cached for 24 hours. If the country cannot be detected, the login is allowed. Add your own IP to the allowlist first.', 'ab-security-shield' ),
				'warning'        => __( 'Country blocking can lock out real admins who travel or use a VPN, and IP-to-country data is approximate. Make sure your current IP is on the allowlist before enabling.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'blocked_countries',
				'section'     => 'ip_blocking',
				'type'        => 'text',
				'label'       => __( 'Blocked countries', 'ab-security-shield' ),
				'description' => $country_warn
					? sprintf(
						/* translators: %s: detected country code. */
						__( 'WARNING: your detected country (%s, from the Cloudflare header) is in the blocked list. Add your IP to the allowlist or remove the country before relying on this. Two-letter country codes, comma separated (e.g. RU, CN).', 'ab-security-shield' ),
						$cf_country
					)
					: __( 'Two-letter ISO country codes, comma separated (e.g. RU, CN). Only used when country blocking is on. Invalid codes are removed on save.', 'ab-security-shield' ),
			),

			array(
				'key'         => 'trusted_proxy_mode',
				'section'     => 'ip_blocking',
				'type'        => 'select',
				'label'       => __( 'Trusted proxy / real visitor IP', 'ab-security-shield' ),
				'description' => __( 'Off (default): only the direct connection IP is trusted and forwarded headers are ignored — correct when visitors connect directly. Cloudflare: trust the CF-Connecting-IP header only when the connection really comes from a Cloudflare address. Custom proxy: trust X-Forwarded-For only via the proxy addresses listed below. This affects lockouts, IP/country blocking, the WAF allowlist, the activity log and alerts.', 'ab-security-shield' ),
				'warning'     => __( 'Only enable a mode that matches your real setup. If visitors can reach this server directly while a proxy mode is on, they may be able to spoof their IP address to evade lockouts and blocking, or frame another address. When in doubt, leave this off.', 'ab-security-shield' ),
				'options'     => array(
					'off'        => __( 'Off — direct connection IP only (recommended default)', 'ab-security-shield' ),
					'cloudflare' => __( 'Cloudflare (CF-Connecting-IP from Cloudflare addresses only)', 'ab-security-shield' ),
					'custom'     => __( 'Custom proxy (X-Forwarded-For via listed proxies only)', 'ab-security-shield' ),
				),
			),
			array(
				'key'         => 'trusted_proxy_cidrs',
				'section'     => 'ip_blocking',
				'type'        => 'textarea',
				'label'       => __( 'Trusted proxy addresses (custom mode)', 'ab-security-shield' ),
				'description' => __( 'One proxy IP address or CIDR range per line (e.g. 10.0.0.0/8, 203.0.113.5). Only used in custom proxy mode: X-Forwarded-For is walked from the right, skipping these hops, and is ignored entirely unless the direct connection is one of them. Invalid entries are removed on save. Never list addresses visitors can connect from directly.', 'ab-security-shield' ),
			),

			// Web application firewall.
			array(
				'key'            => 'waf_enabled',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'WAF', 'ab-security-shield' ),
				'checkbox_label' => __( 'Inspect requests for known attack patterns', 'ab-security-shield' ),
				'description'    => __( 'On by default in monitor mode, which blocks nothing. Password, nonce and token fields are never inspected or logged.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'waf_mode',
				'section'     => 'waf',
				'type'        => 'select',
				'label'       => __( 'WAF mode', 'ab-security-shield' ),
				'description' => __( 'Monitor: count and log matches, allow every request. Learning: like monitor, plus record would-block contexts (rule/path/parameter only) below so you can add precise exclusions. Learning never creates exclusions automatically — a human decides. Block: reject matches with a generic 403.', 'ab-security-shield' ),
				'warning'     => __( 'Block mode can block real customers if a rule matches legitimate input. Run monitor mode first, review WAF entries in the activity log, and only then switch to block. If someone is wrongly blocked, add their IP to the allowlist, switch back to monitor, or define ABSS_DISABLE_WAF in wp-config.php.', 'ab-security-shield' ),
				'options'     => array(
					'monitor'  => __( 'Monitor only (recommended first)', 'ab-security-shield' ),
					'learning' => __( 'Learning (monitor + record contexts for exclusions)', 'ab-security-shield' ),
					'block'    => __( 'Block matching requests', 'ab-security-shield' ),
				),
			),
			array(
				'key'            => 'waf_inspect_admins',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'Inspect administrators', 'ab-security-shield' ),
				'checkbox_label' => __( 'Also inspect requests from administrators', 'ab-security-shield' ),
				'description'    => __( 'Off by default: administrators are never inspected or blocked, because admin workflows legitimately post code-like content. Editor post-content fields and Elementor saves keep their scoped relief either way.', 'ab-security-shield' ),
				'warning'        => __( 'Inspecting administrators can block legitimate admin work in block mode (theme/plugin settings, custom code fields, imports). Test in monitor mode first. The ABSS_DISABLE_WAF bypass constant still disables inspection entirely.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'waf_admin_sensitive_policy',
				'section'     => 'waf',
				'type'        => 'select',
				'label'       => __( 'Administrators on sensitive endpoints', 'ab-security-shield' ),
				'description' => __( 'Applies only to sensitive admin endpoints (options, plugin/theme install or edit, user management, uploads, sensitive admin-ajax and REST routes) and only when “Inspect administrators” above is off. Exempt (default) keeps the historical behaviour. Monitor inspects administrators there but never blocks them. Inspect applies the normal WAF mode there. Ordinary admin screens stay exempt either way.', 'ab-security-shield' ),
				'warning'     => __( 'Inspect can block legitimate sensitive admin work in block mode. Start with Monitor and review the activity log first.', 'ab-security-shield' ),
				'options'     => array(
					'exempt'  => __( 'Exempt (default)', 'ab-security-shield' ),
					'monitor' => __( 'Monitor only (inspect, never block administrators)', 'ab-security-shield' ),
					'inspect' => __( 'Inspect (normal WAF mode on sensitive endpoints)', 'ab-security-shield' ),
				),
			),
			array(
				'key'            => 'waf_rule_sqli',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'SQL injection rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect SQL injection patterns (union select, tautologies, time-based, schema probing)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'waf_rule_xss',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'XSS rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect cross-site scripting patterns (script tags, javascript: URIs, event handlers)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'waf_rule_rce',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'Code/command execution rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect code and shell command patterns (eval, base64_decode, shell metacharacters)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'waf_rule_lfi',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'File inclusion rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect path traversal and sensitive-file access (../, wp-config, /etc/passwd, stream wrappers)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'waf_rule_scanner',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'Scanner user-agent rules', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect known scanner user agents (sqlmap, nikto, nmap, WPScan, etc.)', 'ab-security-shield' ),
				'description'    => __( 'User agents are easy to spoof; this catches lazy automated scans only. If you run your own vulnerability scans, expect them in the log — or allowlist your scanning IP.', 'ab-security-shield' ),
			),

			array(
				'key'         => 'waf_max_body_kb',
				'section'     => 'waf',
				'type'        => 'number',
				'label'       => __( 'Maximum inspected body (KB)', 'ab-security-shield' ),
				'description' => __( 'Raw JSON/XML bodies are inspected up to this size (8–1024 KB, default 64). Larger bodies are reported as oversized rather than silently skipped; raising it costs CPU/memory per request.', 'ab-security-shield' ),
				'min'         => 8,
				'max'         => 1024,
			),
			array(
				'key'         => 'waf_oversized_action',
				'section'     => 'waf',
				'type'        => 'select',
				'label'       => __( 'Oversized body action', 'ab-security-shield' ),
				'description' => __( 'What happens when a body exceeds the maximum inspected size above. Block on sensitive endpoints (default) blocks it in block mode only on login, XML-RPC, strict REST and sensitive admin endpoints (media uploads excluded); elsewhere it is logged. Monitor never blocks for size alone. Block everywhere blocks any oversized body in block mode, including large legitimate editor or import payloads. Monitor/learning WAF modes never block.', 'ab-security-shield' ),
				'options'     => array(
					'monitor'         => __( 'Monitor only (log, never block for size)', 'ab-security-shield' ),
					'block_sensitive' => __( 'Block on sensitive endpoints (default)', 'ab-security-shield' ),
					'block_all'       => __( 'Block everywhere', 'ab-security-shield' ),
				),
			),
			array(
				'key'            => 'waf_rate_limit_enabled',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'WAF rate limiting', 'ab-security-shield' ),
				'checkbox_label' => __( 'Rate-limit sensitive endpoints per IP', 'ab-security-shield' ),
				'description'    => __( 'Atomic database counters (hashed IP + endpoint group, one-minute windows), safe across PHP workers/servers sharing the database. Built-in limit: 30 POST requests/minute/IP for login and XML-RPC; REST and general traffic are unlimited unless a custom limit is set below. Allowlisted IPs are exempt, and administrators are exempt unless inspected. Shared/NAT addresses share one budget.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'waf_rate_limit_per_minute',
				'section'     => 'waf',
				'type'        => 'number',
				'label'       => __( 'Custom rate limit (per minute)', 'ab-security-shield' ),
				'description' => __( '0 (default) uses the built-in limits above (login/XML-RPC only). A value above 0 applies that per-minute limit to every endpoint group, including REST and general traffic (max 10000). Too low can block legitimate REST/admin use.', 'ab-security-shield' ),
				'min'         => 0,
				'max'         => 10000,
			),
			array(
				'key'            => 'waf_param_pollution_enabled',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'Parameter pollution detection', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect duplicate parameters with differing values', 'ab-security-shield' ),
				'description'    => __( 'On by default. Flags the same scalar parameter sent twice with different values (query string, sensitive form fields, GET/POST disagreement, scalar/array confusion, duplicate JSON keys). Array parameters (name[], name[key]), identical duplicates and tracking parameters (utm_*, fbclid, gclid, …) are exempt. Follows the WAF mode: logged in monitor mode, blocked in block mode.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'waf_svg_action',
				'section'     => 'waf',
				'type'        => 'select',
				'label'       => __( 'Dangerous SVG uploads', 'ab-security-shield' ),
				'description' => __( 'Uploaded SVGs are content-checked (bounded) for scripts, event handlers, javascript:/external references, @import, entities and PHP tags, whatever the claimed file type. Block dangerous (default) rejects them in block mode and logs them in monitor mode. Sanitise rewrites the upload with those constructs removed and rejects it if it cannot be verified clean afterwards. This never enables SVG uploads in WordPress by itself.', 'ab-security-shield' ),
				'options'     => array(
					'block'    => __( 'Block dangerous SVGs (default)', 'ab-security-shield' ),
					'sanitize' => __( 'Sanitise dangerous SVGs (reject if not verifiably clean)', 'ab-security-shield' ),
				),
			),
			array(
				'key'            => 'waf_coverage_stats_enabled',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'WAF coverage counters', 'ab-security-shield' ),
				'checkbox_label' => __( 'Record daily inspected / partial / skipped / oversized counters', 'ab-security-shield' ),
				'description'    => __( 'On by default. Counts are aggregated and flushed periodically (approximate; no database write on an ordinary page view), shown on the dashboard and below. WAF inspection itself is unaffected if turned off.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'waf_rule_feed_enabled',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'Signed rule feed', 'ab-security-shield' ),
				'checkbox_label' => __( 'Apply rules from my signed rule feed', 'ab-security-shield' ),
				'description'    => __( 'Off by default, and there is no built-in feed: you supply the HTTPS feed URL and HMAC secret below. Until all three are set, no network request is made and no feed rules apply. Feed rules behave like custom rules (block-action rules block only in block mode; exclusions can target feed_<id>).', 'ab-security-shield' ),
			),
			array(
				'key'         => 'waf_rule_feed_url',
				'section'     => 'waf',
				'type'        => 'text',
				'label'       => __( 'Rule feed URL (HTTPS)', 'ab-security-shield' ),
				'description' => __( 'Public HTTPS URL serving the signed JSON feed directly (redirects are not followed). Private/reserved/local addresses are refused, including after DNS resolution. Leave blank to keep the feed inert.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'waf_rule_feed_secret',
				'section'     => 'waf',
				'type'        => 'api_key',
				'label'       => __( 'Rule feed HMAC secret', 'ab-security-shield' ),
				'description' => __( 'Shared secret used to verify the feed HMAC-SHA256 signature (16–256 characters: letters, digits and + / = _ . -). Masked here, never shown again, and never included in settings export/import.', 'ab-security-shield' ),
				'placeholder' => __( 'Paste the feed HMAC secret', 'ab-security-shield' ),
				'clear_label' => __( 'Remove the saved secret', 'ab-security-shield' ),
			),
			array(
				'key'            => 'waf_rule_feed_cron_enabled',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'Rule feed auto-update', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check the signed rule feed daily', 'ab-security-shield' ),
				'description'    => __( 'Off by default. When on (and the feed is enabled and configured), a daily cron fetches and verifies the feed; failures keep the previous rules and are logged. You can always update manually below.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'waf_custom_rules',
				'section'     => 'waf',
				'type'        => 'custom_rules',
				'label'       => __( 'Custom WAF rules', 'ab-security-shield' ),
				'description' => __( 'Up to 20 regular expressions (no delimiters, max 200 characters, no backreferences or nested quantifiers) matched case-insensitively against normalized request text. A block-action rule blocks only when the WAF is in block mode. Invalid rules are rejected with an error on save. Clear a pattern to remove its rule.', 'ab-security-shield' ),
			),

			// Hardening — safe defaults.
			array(
				'key'            => 'hardening_hide_wp_version',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Hide WordPress version', 'ab-security-shield' ),
				'checkbox_label' => __( 'Remove version numbers where WordPress exposes them', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'hardening_block_author_enumeration',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Block author enumeration', 'ab-security-shield' ),
				'checkbox_label' => __( 'Stop visitors listing usernames via author URLs', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'hardening_restrict_rest_users',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Restrict REST user listing', 'ab-security-shield' ),
				'checkbox_label' => __( 'Hide the REST API user list from logged-out visitors', 'ab-security-shield' ),
				'description'    => __( 'Check WooCommerce and other plugins still work after enabling in Phase 3.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hardening_strong_admin_passwords',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Strong admin passwords', 'ab-security-shield' ),
				'checkbox_label' => __( 'Require strong passwords for administrator accounts', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'hardening_security_headers',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Security headers', 'ab-security-shield' ),
				'checkbox_label' => __( 'Send safe security headers (nosniff, referrer policy, frame options)', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'         => 'hardening_frame_options',
				'section'     => 'hardening',
				'type'        => 'select',
				'label'       => __( 'Frame options', 'ab-security-shield' ),
				'description' => __( 'Applies when Security headers is on. Choose Off if other sites must embed your pages in a frame.', 'ab-security-shield' ),
				'options'     => array(
					'sameorigin' => __( 'Same origin only (recommended)', 'ab-security-shield' ),
					'deny'       => __( 'Deny all framing', 'ab-security-shield' ),
					'off'        => __( 'Off', 'ab-security-shield' ),
				),
			),

			array(
				'key'         => 'hardening_permissions_policy',
				'section'     => 'hardening',
				'type'        => 'select',
				'label'       => __( 'Permissions-Policy header', 'ab-security-shield' ),
				'description' => __( 'Applies when Security headers is on. The conservative preset (default) disables only device APIs a shop/blog does not use — camera, microphone, USB, motion sensors and Topics. It deliberately does not disable payment (express checkout), geolocation (store locators), fullscreen or autoplay (video/Elementor), so it cannot break WooCommerce or Elementor. Choose Off if a feature on your site needs camera/microphone access, or Custom to send your own validated value below.', 'ab-security-shield' ),
				'options'     => array(
					'conservative' => __( 'Conservative preset (recommended)', 'ab-security-shield' ),
					'custom'       => __( 'Custom value below', 'ab-security-shield' ),
					'off'          => __( 'Off', 'ab-security-shield' ),
				),
			),
			array(
				'key'         => 'hardening_permissions_policy_custom',
				'section'     => 'hardening',
				'type'        => 'text',
				'label'       => __( 'Custom Permissions-Policy', 'ab-security-shield' ),
				'description' => __( 'Only used when Permissions-Policy is set to Custom. Format: camera=(), microphone=(self), payment=(self "https://example.com"). Invalid values are discarded on save and no header is sent, rather than sending a broken header.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'hardening_coop',
				'section'     => 'hardening',
				'type'        => 'select',
				'label'       => __( 'Cross-Origin-Opener-Policy header', 'ab-security-shield' ),
				'description' => __( 'Applies when Security headers is on. Off by default. Same-origin isolation protects against cross-window attacks but breaks payment and sign-in popups that need to talk back to your page.', 'ab-security-shield' ),
				'warning'     => __( 'same-origin can break PayPal/Stripe checkout popups and social-login (OAuth) popups. If you enable this, start with same-origin-allow-popups and test checkout and every login/payment popup before keeping it. unsafe-none explicitly disables opener isolation and is only useful to override a server-level header.', 'ab-security-shield' ),
				'options'     => array(
					'off'                      => __( 'Off (recommended default)', 'ab-security-shield' ),
					'same-origin-allow-popups' => __( 'same-origin-allow-popups (test popups first)', 'ab-security-shield' ),
					'same-origin'              => __( 'same-origin (strictest, breaks many popups)', 'ab-security-shield' ),
					'unsafe-none'              => __( 'unsafe-none (explicitly no isolation)', 'ab-security-shield' ),
				),
			),

			// Hardening — risky, off by default.
			array(
				'key'         => 'xmlrpc_mode',
				'section'     => 'hardening',
				'type'        => 'select',
				'label'       => __( 'XML-RPC', 'ab-security-shield' ),
				'description' => __( 'Default: leave XML-RPC as WordPress has it. Disable pingback only: remove pingback methods (amplification surface) while Jetpack/mobile apps keep working. Disable all: reject XML-RPC authentication and remove all methods.', 'ab-security-shield' ),
				'warning'     => __( 'Disabling XML-RPC entirely breaks Jetpack, the WordPress mobile apps and anything else that connects over XML-RPC. Only choose it if you use none of those.', 'ab-security-shield' ),
				'options'     => array(
					'default'          => __( 'Default (enabled)', 'ab-security-shield' ),
					'disable_pingback' => __( 'Disable pingback methods only', 'ab-security-shield' ),
					'disable_all'      => __( 'Disable XML-RPC entirely', 'ab-security-shield' ),
				),
			),
			array(
				'key'            => 'hardening_block_sensitive_files',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Block sensitive-file requests', 'ab-security-shield' ),
				'checkbox_label' => __( 'Return 404 for wp-config/.env/.git/.htaccess/debug.log/SQL-dump requests that reach WordPress', 'ab-security-shield' ),
				'description'    => __( 'Requests the web server serves as static files never load WordPress, so the server must also deny these files. Status is shown below the settings form.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hsts_enabled',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'HSTS (Strict-Transport-Security)', 'ab-security-shield' ),
				'checkbox_label' => __( 'Tell browsers to use HTTPS only for this site', 'ab-security-shield' ),
				'description'    => $hsts_description,
				'warning'        => __( 'HSTS is hard to undo: browsers remember it for the max-age. Only enable when HTTPS works reliably, start with a short max-age, then raise it. Preload is effectively permanent.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'hsts_max_age',
				'section'     => 'hardening',
				'type'        => 'number',
				'label'       => __( 'HSTS max-age (seconds)', 'ab-security-shield' ),
				'description' => __( '31536000 is one year (default). 0 tells browsers to forget the policy. Start short (e.g. 86400) while testing.', 'ab-security-shield' ),
				'min'         => 0,
				'max'         => 63072000,
			),
			array(
				'key'            => 'hsts_include_subdomains',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'HSTS includeSubDomains', 'ab-security-shield' ),
				'checkbox_label' => __( 'Force HTTPS on all subdomains too', 'ab-security-shield' ),
				'description'    => __( 'Any subdomain without a valid certificate becomes unreachable in browsers that saw the header.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hsts_preload',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'HSTS preload', 'ab-security-shield' ),
				'checkbox_label' => __( 'Include the preload directive', 'ab-security-shield' ),
				'description'    => __( 'Sent only with includeSubDomains and max-age of at least one year; you must still submit the domain at hstspreload.org. Removal from preload lists takes months.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hardening_disable_file_editor',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Disable file editor', 'ab-security-shield' ),
				'checkbox_label' => __( 'Remove the theme/plugin file editor from wp-admin', 'ab-security-shield' ),
				'description'    => '',
				'warning'        => __( 'You will no longer be able to edit theme or plugin files from wp-admin (FTP/hosting file manager still works). If DISALLOW_FILE_EDIT is already defined as false in wp-config.php, that constant wins and the editor stays available — remove or change it there.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hardening_disable_app_passwords',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Disable application passwords', 'ab-security-shield' ),
				'checkbox_label' => __( 'Disable WordPress application passwords', 'ab-security-shield' ),
				'description'    => '',
				'warning'        => __( 'This breaks apps and integrations that sign in with an application password. Existing application passwords stop working.', 'ab-security-shield' ),
			),
			array(
				'key'           => 'hardening_csp_mode',
				'section'       => 'hardening',
				'type'          => 'select',
				'label'         => __( 'Content Security Policy (CSP)', 'ab-security-shield' ),
				'description'   => __( 'Off by default. Report-only sends the policy below in a way that blocks nothing: violations appear in the browser console so you can learn what enforcing would break. Enforce blocks anything the policy does not allow, on the front end only (wp-admin and login stay report-only unless you opt in below). Always run report-only first, browse the shop/checkout/Elementor pages with the console open, fix violations in the policy, and only then enforce. A wrong enforcing policy can break checkout, payment iframes, fonts, analytics and embedded videos.', 'ab-security-shield' ),
				'warning'       => __( 'Enforcing a Content Security Policy can break your front end (checkout, payment iframes, Elementor, fonts, analytics) if the policy does not allow everything your site loads. Only enforce after testing in report-only mode and checking the browser console on key pages. Recovery: wp-admin stays reachable (enforcement is front-end only by default); if you also enforce in wp-admin and lock yourself out, define ABSS_DISABLE_CSP as true in wp-config.php to stop the header, then fix the policy.', 'ab-security-shield' ),
				'confirm_value' => 'enforce',
				'options'       => array(
					'off'         => __( 'Off', 'ab-security-shield' ),
					'report-only' => __( 'Report only (blocks nothing — test with this first)', 'ab-security-shield' ),
					'enforce'     => __( 'Enforce on the front end (can break pages — test first)', 'ab-security-shield' ),
				),
			),
			array(
				'key'         => 'hardening_csp_policy',
				'section'     => 'hardening',
				'type'        => 'textarea',
				'rows'        => 6,
				'label'       => __( 'CSP policy', 'ab-security-shield' ),
				'description' => __( 'The policy sent in report-only and enforce modes. The starter policy allows inline scripts/styles because WordPress, WooCommerce and Elementor need them; tighten it using report-only console violations (add the exact hosts your payment, font, analytics and embed providers need). Line breaks are collapsed, invalid or over-length policies reset to the starter policy on save, and header injection is impossible. Clearing this field also resets it to the starter policy.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'hardening_csp_enforce_admin',
				'section'        => 'hardening',
				'type'           => 'checkbox',
				'label'          => __( 'Enforce CSP in wp-admin and login', 'ab-security-shield' ),
				'checkbox_label' => __( 'Also enforce the CSP in wp-admin and on the login page', 'ab-security-shield' ),
				'description'    => __( 'Off by default: in enforce mode wp-admin and login receive the policy as report-only, so a bad policy cannot lock you out of the settings needed to fix it. Only enable after the front end enforces cleanly and the admin console shows no violations.', 'ab-security-shield' ),
				'warning'        => __( 'Enforcing CSP in wp-admin can break the admin (including Elementor editor) and the login page, and can lock you out of these settings. Recovery: define ABSS_DISABLE_CSP as true in wp-config.php via FTP/hosting file manager to stop the header, then fix the policy and remove the constant.', 'ab-security-shield' ),
			),
			// Scans.
			array(
				'key'            => 'file_integrity_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'File integrity check', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check core files against official WordPress.org checksums', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'         => 'file_integrity_schedule',
				'section'     => 'scans',
				'type'        => 'select',
				'label'       => __( 'Scan schedule', 'ab-security-shield' ),
				'description' => '',
				'options'     => array(
					'twicedaily' => __( 'Twice daily', 'ab-security-shield' ),
					'daily'      => __( 'Daily (recommended)', 'ab-security-shield' ),
					'weekly'     => __( 'Weekly', 'ab-security-shield' ),
				),
			),
			array(
				'key'         => 'malware_scan_schedule',
				'section'     => 'scans',
				'type'        => 'select',
				'label'       => __( 'Malware scan schedule', 'ab-security-shield' ),
				'description' => __( 'Report-only scan of plugin checksums and PHP signature patterns. Weekly by default; you can also run it now from Security Shield > Malware Scan.', 'ab-security-shield' ),
				'options'     => array(
					'off'    => __( 'Off (manual only)', 'ab-security-shield' ),
					'daily'  => __( 'Daily', 'ab-security-shield' ),
					'weekly' => __( 'Weekly (recommended)', 'ab-security-shield' ),
				),
			),
			array(
				'key'            => 'malware_checksums_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Plugin checksum verification', 'ab-security-shield' ),
				'checkbox_label' => __( 'Compare plugin files with official WordPress.org checksums', 'ab-security-shield' ),
				'description'    => __( 'Only each plugin slug and installed version are sent to downloads.wordpress.org. Themes and premium/custom plugins cannot be verified this way and are reported as could-not-verify, never as clean.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'malware_signatures_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Signature scanning', 'ab-security-shield' ),
				'checkbox_label' => __( 'Scan PHP files for webshell and decode-and-execute patterns', 'ab-security-shield' ),
				'description'    => __( 'Runs locally on PHP files in plugins, themes, mu-plugins and uploads. PHP files in uploads are always flagged critical. A clean result is not a guarantee.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'integrity_custom_paths',
				'section'     => 'scans',
				'type'        => 'textarea',
				'label'       => __( 'Custom monitored paths', 'ab-security-shield' ),
				'description' => __( 'One path per line (max 50), relative to the WordPress root or absolute inside it, added to the integrity baseline. Paths outside the install, wp-config.php and quarantine storage are rejected and reported on the File Integrity page.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'malware_max_file_mb',
				'section'     => 'scans',
				'type'        => 'number',
				'label'       => __( 'Malware scan full-read limit (MB)', 'ab-security-shield' ),
				'description' => __( 'Files up to this size are read fully (1–10 MB, default 1); larger or NUL-containing files are partially scanned and reported as partial.', 'ab-security-shield' ),
				'min'         => 1,
				'max'         => 10,
			),
			array(
				'key'            => 'malware_db_scan_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Database content scan', 'ab-security-shield' ),
				'checkbox_label' => __( 'Scan database content for injected scripts/redirects', 'ab-security-shield' ),
				'description'    => __( 'Bounded batches; findings show table and row ID only, never the content itself.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'malware_cron_check_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Suspicious cron check', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check scheduled tasks (WP-Cron) during the malware scan', 'ab-security-shield' ),
				'description'    => __( 'On by default. Unknown, orphaned or recently added cron hooks and hooks with suspicious arguments (eval-like code, external URLs) are reported as findings. Argument values are never stored or shown. Nothing is unscheduled automatically.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'integrity_watchdog_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Integrity watchdog (5-minute)', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check critical files every 5 minutes and alert on change', 'ab-security-shield' ),
				'description'    => __( 'Off by default. A bounded check (core critical files, wp-config.php by mtime/size/permissions only - its hash is never stored - .htaccess, uploads PHP and baseline files) stats files first and hashes only changed ones. The first run seeds silently. WordPress cron runs when the site gets visits, so on low-traffic sites checks can be later than 5 minutes. It never repairs or deletes anything.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'threat_signature_feed_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Signed signature feed', 'ab-security-shield' ),
				'checkbox_label' => __( 'Apply my signed feed', 'ab-security-shield' ),
				'description'    => __( 'Extra malware signature patterns from your own signed feed, applied in the malware scan (never blocking requests). Off by default, no built-in feed: supply the HTTPS URL and HMAC secret below. Patterns are safety-validated like custom WAF rules; one invalid pattern rejects the whole feed.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'threat_signature_feed_url',
				'section'     => 'scans',
				'type'        => 'text',
				'label'       => __( 'Signed signature feed URL (HTTPS)', 'ab-security-shield' ),
				'description' => __( 'Public HTTPS URL serving the signed JSON feed directly (redirects are not followed). Private/reserved/local addresses are refused, including after DNS resolution. Leave blank to keep the feed inert.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'threat_signature_feed_secret',
				'section'     => 'scans',
				'type'        => 'api_key',
				'label'       => __( 'Signed signature feed HMAC secret', 'ab-security-shield' ),
				'description' => __( 'Shared secret used to verify the HMAC-SHA256 signature (16-256 characters: letters, digits and + / = _ . -). Masked here, never shown again, and never included in settings export/import.', 'ab-security-shield' ),
				'placeholder' => __( 'Paste the feed HMAC secret', 'ab-security-shield' ),
				'clear_label' => __( 'Remove the saved secret', 'ab-security-shield' ),
			),
			array(
				'key'            => 'threat_signature_feed_cron_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Signed signature feed auto-update', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check this signed feed daily', 'ab-security-shield' ),
				'description'    => __( 'Off by default. When on (and the feed is enabled and configured), a daily cron fetches and verifies it; failures keep the previous data and are logged. You can always update manually below.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'threat_hash_feed_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Signed known-bad hash feed', 'ab-security-shield' ),
				'checkbox_label' => __( 'Apply my signed feed', 'ab-security-shield' ),
				'description'    => __( 'SHA-256 hashes of known-malicious files from your own signed feed; an exact match in a scan is a critical finding. Off by default, no built-in feed.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'threat_hash_feed_url',
				'section'     => 'scans',
				'type'        => 'text',
				'label'       => __( 'Signed known-bad hash feed URL (HTTPS)', 'ab-security-shield' ),
				'description' => __( 'Public HTTPS URL serving the signed JSON feed directly (redirects are not followed). Private/reserved/local addresses are refused, including after DNS resolution. Leave blank to keep the feed inert.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'threat_hash_feed_secret',
				'section'     => 'scans',
				'type'        => 'api_key',
				'label'       => __( 'Signed known-bad hash feed HMAC secret', 'ab-security-shield' ),
				'description' => __( 'Shared secret used to verify the HMAC-SHA256 signature (16-256 characters: letters, digits and + / = _ . -). Masked here, never shown again, and never included in settings export/import.', 'ab-security-shield' ),
				'placeholder' => __( 'Paste the feed HMAC secret', 'ab-security-shield' ),
				'clear_label' => __( 'Remove the saved secret', 'ab-security-shield' ),
			),
			array(
				'key'            => 'threat_hash_feed_cron_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Signed known-bad hash feed auto-update', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check this signed feed daily', 'ab-security-shield' ),
				'description'    => __( 'Off by default. When on (and the feed is enabled and configured), a daily cron fetches and verifies it; failures keep the previous data and are logged. You can always update manually below.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'threat_ip_feed_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Signed malicious-IP feed', 'ab-security-shield' ),
				'checkbox_label' => __( 'Apply my signed feed', 'ab-security-shield' ),
				'description'    => __( 'IP/CIDR list from your own signed feed, applied to LOGIN blocking only (browsing/checkout unaffected, allowlisted IPs exempt, overly broad ranges rejected, entries stop at the feed expiry). Off by default, no built-in feed.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'threat_ip_feed_url',
				'section'     => 'scans',
				'type'        => 'text',
				'label'       => __( 'Signed malicious-IP feed URL (HTTPS)', 'ab-security-shield' ),
				'description' => __( 'Public HTTPS URL serving the signed JSON feed directly (redirects are not followed). Private/reserved/local addresses are refused, including after DNS resolution. Leave blank to keep the feed inert.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'threat_ip_feed_secret',
				'section'     => 'scans',
				'type'        => 'api_key',
				'label'       => __( 'Signed malicious-IP feed HMAC secret', 'ab-security-shield' ),
				'description' => __( 'Shared secret used to verify the HMAC-SHA256 signature (16-256 characters: letters, digits and + / = _ . -). Masked here, never shown again, and never included in settings export/import.', 'ab-security-shield' ),
				'placeholder' => __( 'Paste the feed HMAC secret', 'ab-security-shield' ),
				'clear_label' => __( 'Remove the saved secret', 'ab-security-shield' ),
			),
			array(
				'key'            => 'threat_ip_feed_cron_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Signed malicious-IP feed auto-update', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check this signed feed daily', 'ab-security-shield' ),
				'description'    => __( 'Off by default. When on (and the feed is enabled and configured), a daily cron fetches and verifies it; failures keep the previous data and are logged. You can always update manually below.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'threat_report_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Anonymised threat reporting', 'ab-security-shield' ),
				'checkbox_label' => __( 'Send anonymised scan counts to my endpoint after each completed malware scan', 'ab-security-shield' ),
				'description'    => __( 'Off by default, admin endpoint only, no built-in endpoint. The payload is exactly: schema version, send timestamp, finding counts by category, files checked and database rows scanned - no site URL/name, no file paths, no hashes, no usernames, no IP addresses in the payload. The receiving server still sees the connecting IP and TLS metadata, as with any HTTPS request. The report is HMAC-signed with the secret below.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'threat_report_url',
				'section'     => 'scans',
				'type'        => 'text',
				'label'       => __( 'Threat report endpoint (HTTPS)', 'ab-security-shield' ),
				'description' => __( 'Public HTTPS URL that receives the signed counts report (redirects are not followed; private/local addresses refused).', 'ab-security-shield' ),
			),
			array(
				'key'         => 'threat_report_secret',
				'section'     => 'scans',
				'type'        => 'api_key',
				'label'       => __( 'Threat report HMAC secret', 'ab-security-shield' ),
				'description' => __( 'Shared secret used to verify the HMAC-SHA256 signature (16-256 characters: letters, digits and + / = _ . -). Masked here, never shown again, and never included in settings export/import.', 'ab-security-shield' ),
				'placeholder' => __( 'Paste the feed HMAC secret', 'ab-security-shield' ),
				'clear_label' => __( 'Remove the saved secret', 'ab-security-shield' ),
			),
			array(
				'key'            => 'vulnerability_check_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Vulnerability check', 'ab-security-shield' ),
				'checkbox_label' => __( 'Check plugins and themes against a vulnerability database', 'ab-security-shield' ),
				'description'    => __( 'Stays inactive until you save your own API key below. Installed plugin/theme names and versions are sent to the provider you choose.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'vulnerability_api_key',
				'section'     => 'scans',
				'type'        => 'api_key',
				'label'       => __( 'Vulnerability API key', 'ab-security-shield' ),
				'description' => __( 'Your own WPScan API token from wpscan.com. It is stored in the WordPress database, sent only to wpscan.com over HTTPS, never shown back, never logged, and cleared when you reset settings.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'vuln_auto_update_enabled',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Auto-update vulnerable plugins', 'ab-security-shield' ),
				'checkbox_label' => __( 'Automatically update plugins with known vulnerabilities', 'ab-security-shield' ),
				'description'    => __( 'Off by default, and needs the vulnerability check above. When on, a daily check (and one after each vulnerability scan) updates vulnerable plugins through the WordPress upgrader — only WordPress.org packages that fix every known vulnerability, minor/patch jumps unless allowed below, at most 3 per run, never AB Security Shield itself, and only with direct filesystem access (FTP credentials are never requested). Premium/custom packages, major jumps and excluded plugins are notify-only. Pending items and results are listed under Security Shield > Vulnerabilities.', 'ab-security-shield' ),
				'warning'        => __( 'This installs plugin updates without asking first. WordPress has no automatic rollback: if an update breaks the site you must restore from backup. Only enable with current backups and, ideally, after testing updates on staging.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'vuln_auto_update_delay_hours',
				'section'     => 'scans',
				'type'        => 'number',
				'label'       => __( 'Auto-update delay (hours)', 'ab-security-shield' ),
				'description' => __( 'Wait this long after a vulnerability is first seen on this site before auto-updating (0–168, default 0 = as soon as a fixing update is offered). A delay protects against a bad first release but leaves the vulnerability exposed longer.', 'ab-security-shield' ),
				'min'         => 0,
				'max'         => 168,
			),
			array(
				'key'         => 'vuln_auto_update_exclude',
				'section'     => 'scans',
				'type'        => 'textarea',
				'label'       => __( 'Auto-update exclude list (slugs)', 'ab-security-shield' ),
				'description' => __( 'Plugin/theme slugs that must never be auto-updated, one per line (for example woocommerce). Excluded components are still reported as vulnerable.', 'ab-security-shield' ),
				'rows'        => 4,
			),
			array(
				'key'            => 'vuln_auto_update_allow_major',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Allow major version jumps', 'ab-security-shield' ),
				'checkbox_label' => __( 'Auto-update across major versions too (for example 1.9 to 2.0)', 'ab-security-shield' ),
				'description'    => __( 'Off by default: major jumps are notify-only because they are the most likely to break compatibility. For 0.x plugins the second version number counts as major.', 'ab-security-shield' ),
				'warning'        => __( 'Major updates can change behaviour, settings and database structure. Only allow this with current backups.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'vuln_auto_update_include_themes',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Include themes', 'ab-security-shield' ),
				'checkbox_label' => __( 'Also auto-update vulnerable themes', 'ab-security-shield' ),
				'description'    => __( 'Off by default. Theme updates can change your site appearance; child-theme customisations in the parent theme would be overwritten by WordPress itself.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'vuln_auto_update_notify',
				'section'        => 'scans',
				'type'           => 'checkbox',
				'label'          => __( 'Auto-update notifications', 'ab-security-shield' ),
				'checkbox_label' => __( 'Email me before and after auto-updates run', 'ab-security-shield' ),
				'description'    => __( 'Sent to the alert email address (Email alerts section). Every decision is also recorded in the activity log either way.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'vuln_auto_update_maintenance_hour',
				'section'     => 'scans',
				'type'        => 'select',
				'label'       => __( 'Auto-update maintenance hour', 'ab-security-shield' ),
				'description' => __( 'Only auto-update during this hour (site time). The daily run is scheduled for this hour. WordPress cron runs on site visits, so on low-traffic sites the run can be late and then waits for the next day window.', 'ab-security-shield' ),
				'options'     => $this->maintenance_hour_options(),
			),

			// Backup.
			array(
				'key'         => 'backup_schedule',
				'section'     => 'backup',
				'type'        => 'select',
				'label'       => __( 'Scheduled backups', 'ab-security-shield' ),
				'description' => __( 'Off by default. Daily/weekly backups use the default type below and email the result. WordPress cron runs on site visits, so on low-traffic sites a run can be late. Scheduled backups are not encrypted (no passphrase can be supplied unattended without storing it); encrypt manual backups from the Backup page.', 'ab-security-shield' ),
				'options'     => array(
					'off'    => __( 'Off', 'ab-security-shield' ),
					'daily'  => __( 'Daily', 'ab-security-shield' ),
					'weekly' => __( 'Weekly', 'ab-security-shield' ),
				),
			),
			array(
				'key'         => 'backup_default_type',
				'section'     => 'backup',
				'type'        => 'select',
				'label'       => __( 'Default backup type', 'ab-security-shield' ),
				'description' => __( 'Used for scheduled backups and preselected for manual ones. Full = database + wp-content files (plugins, themes, uploads, mu-plugins).', 'ab-security-shield' ),
				'options'     => array(
					'full'     => __( 'Full (database + files)', 'ab-security-shield' ),
					'database' => __( 'Database only', 'ab-security-shield' ),
					'files'    => __( 'Files only', 'ab-security-shield' ),
				),
			),
			array(
				'key'         => 'backup_retention',
				'section'     => 'backup',
				'type'        => 'number',
				'label'       => __( 'Backups to keep', 'ab-security-shield' ),
				'description' => __( 'Newest manual/scheduled/pre-update backups kept (1–50, default 5); older ones are deleted after each new backup. Pre-restore safety backups are kept separately (newest 3). Make sure disk space fits this many archives.', 'ab-security-shield' ),
				'min'         => 1,
				'max'         => 50,
			),
			array(
				'key'         => 'backup_max_file_mb',
				'section'     => 'backup',
				'type'        => 'number',
				'label'       => __( 'Per-file size cap (MB)', 'ab-security-shield' ),
				'description' => __( 'Files larger than this are skipped and listed in the backup manifest (1–2048, default 100). Raise it if uploads contain large videos you need in backups; expect longer backup times and more disk use.', 'ab-security-shield' ),
				'min'         => 1,
				'max'         => 2048,
			),
			array(
				'key'            => 'backup_include_all_tables',
				'section'        => 'backup',
				'type'           => 'checkbox',
				'label'          => __( 'All database tables', 'ab-security-shield' ),
				'checkbox_label' => __( 'Back up every table in the database, not only this site\'s prefixed tables', 'ab-security-shield' ),
				'description'    => __( 'Off by default: only this site\'s own (current-blog) tables are backed up, which is correct for shared databases and multisite. Turn on only when this site owns the whole database. Note: for safety, restore/import only accepts this site\'s own tables, so a backup containing other tables cannot be restored by this plugin — restore those with host tools. Views are always skipped.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'backup_before_auto_update',
				'section'        => 'backup',
				'type'           => 'checkbox',
				'label'          => __( 'Backup before auto-update', 'ab-security-shield' ),
				'checkbox_label' => __( 'Back up the database and component files before each vulnerable-plugin auto-update', 'ab-security-shield' ),
				'description'    => __( 'On by default. If this backup fails, the update is skipped and reported rather than running without a way back — fix the backup problem (usually disk space) or turn this off knowingly. This toggle cannot be changed by a central hub or settings import.', 'ab-security-shield' ),
				'warning'        => __( 'Turning this off means auto-updates run with no plugin-made backup. WordPress has no automatic rollback for plugin updates.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'backup_notify',
				'section'        => 'backup',
				'type'           => 'checkbox',
				'label'          => __( 'Scheduled backup email', 'ab-security-shield' ),
				'checkbox_label' => __( 'Email me after each scheduled backup (success or failure)', 'ab-security-shield' ),
				'description'    => __( 'Sent to the alert email address (Email alerts section).', 'ab-security-shield' ),
			),

			// Alerts.
			array(
				'key'            => 'alerts_enabled',
				'section'        => 'alerts',
				'type'           => 'checkbox',
				'label'          => __( 'Email alerts', 'ab-security-shield' ),
				'checkbox_label' => __( 'Email me about serious security events', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'         => 'alerts_email',
				'section'     => 'alerts',
				'type'        => 'email',
				'label'       => __( 'Alert email address', 'ab-security-shield' ),
				'description' => __( 'Leave blank to use the site admin email.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'alerts_throttle_minutes',
				'section'     => 'alerts',
				'type'        => 'number',
				'label'       => __( 'Alert throttle (minutes)', 'ab-security-shield' ),
				'description' => __( 'Minimum gap between repeat alerts of the same type (5–1440).', 'ab-security-shield' ),
				'min'         => 5,
				'max'         => 1440,
			),
			array(
				'key'            => 'weekly_report_enabled',
				'section'        => 'alerts',
				'type'           => 'checkbox',
				'label'          => __( 'Weekly security report', 'ab-security-shield' ),
				'checkbox_label' => __( 'Email me a weekly security summary', 'ab-security-shield' ),
				'description'    => sprintf(
					/* translators: 1: last sent date/time or never, 2: next scheduled date/time or not scheduled. */
					__( 'Sent to the alert email address above (site admin email if blank) at 09:00 site time on the chosen day. Built only from data already stored on this site. Last sent: %1$s. Next scheduled: %2$s. Note: WordPress cron runs when the site gets visits, so on a low-traffic site the report can arrive late.', 'ab-security-shield' ),
					$last_sent > 0
						? wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $last_sent )
						: __( 'never', 'ab-security-shield' ),
					$next_report > 0
						? wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $next_report )
						: __( 'not scheduled', 'ab-security-shield' )
				),
			),
			array(
				'key'         => 'weekly_report_day',
				'section'     => 'alerts',
				'type'        => 'select',
				'label'       => __( 'Report day', 'ab-security-shield' ),
				'description' => __( 'Day the weekly report is sent (09:00 site time).', 'ab-security-shield' ),
				'options'     => array(
					'mon' => __( 'Monday', 'ab-security-shield' ),
					'tue' => __( 'Tuesday', 'ab-security-shield' ),
					'wed' => __( 'Wednesday', 'ab-security-shield' ),
					'thu' => __( 'Thursday', 'ab-security-shield' ),
					'fri' => __( 'Friday', 'ab-security-shield' ),
					'sat' => __( 'Saturday', 'ab-security-shield' ),
					'sun' => __( 'Sunday', 'ab-security-shield' ),
				),
			),

			// Two-factor.
			array(
				'key'            => 'two_factor_enabled',
				'section'        => 'two_factor',
				'type'           => 'checkbox',
				'label'          => __( 'Two-factor authentication', 'ab-security-shield' ),
				'checkbox_label' => __( 'Allow users to enrol in authenticator-app two-factor', 'ab-security-shield' ),
				'description'    => __( 'Adds a code field to the login form. Enrolled users must enter a code; everyone else signs in as before.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'two_factor_require_admins',
				'section'        => 'two_factor',
				'type'           => 'checkbox',
				'label'          => __( 'Require for administrators', 'ab-security-shield' ),
				'checkbox_label' => __( 'Administrators must enrol before using wp-admin', 'ab-security-shield' ),
				'description'    => __( 'Unenrolled administrators are redirected to their profile to enrol (profile and logout stay reachable).', 'ab-security-shield' ),
				'warning'        => __( 'Only enable after at least one administrator has enrolled and saved recovery codes, or you may lock admins out of wp-admin.', 'ab-security-shield' ),
			),
			array(
				'key'            => 'passkeys_enabled',
				'section'        => 'two_factor',
				'type'           => 'checkbox',
				'label'          => __( 'Passkeys (WebAuthn)', 'ab-security-shield' ),
				'checkbox_label' => __( 'Allow users to register passkeys as a second factor', 'ab-security-shield' ),
				'description'    => __( 'A passkey satisfies the two-factor check after the password; it does not replace the password, so there is no passwordless sign-in. Users register passkeys from their profile (current password required). Requires HTTPS, or localhost for development. Switching this off stops passkey challenges but keeps registered passkeys stored.', 'ab-security-shield' ),
			),

			// Log.
			array(
				'key'            => 'activity_log_enabled',
				'section'        => 'log',
				'type'           => 'checkbox',
				'label'          => __( 'Activity log', 'ab-security-shield' ),
				'checkbox_label' => __( 'Record security events', 'ab-security-shield' ),
				'description'    => '',
			),
			array(
				'key'            => 'activity_log_chain_verify_enabled',
				'section'        => 'log',
				'type'           => 'checkbox',
				'label'          => __( 'Daily hash-chain verification', 'ab-security-shield' ),
				'checkbox_label' => __( 'Verify the activity-log hash chain daily and alert on a break', 'ab-security-shield' ),
				'description'    => __( 'On by default. A daily check recomputes the log hash chain; a break (edited, deleted or reordered rows) logs an alert event and emails alert recipients once per break, not every day. The last result is shown on the Activity Log screen, where you can also verify manually.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'activity_log_retention_days',
				'section'     => 'log',
				'type'        => 'number',
				'label'       => __( 'Keep log entries (days)', 'ab-security-shield' ),
				'description' => __( 'Older entries are deleted automatically (7–365 days).', 'ab-security-shield' ),
				'min'         => 7,
				'max'         => 365,
			),
			array(
				'key'         => 'activity_log_max_rows',
				'section'     => 'log',
				'type'        => 'number',
				'label'       => __( 'Maximum log rows', 'ab-security-shield' ),
				'description' => __( 'Hard cap on stored activity-log rows (100–100000, default 10000). Oldest failed-login rows are evicted first.', 'ab-security-shield' ),
				'min'         => 100,
				'max'         => 100000,
			),
			array(
				'key'            => 'activity_correlation_enabled',
				'section'        => 'log',
				'type'           => 'checkbox',
				'label'          => __( 'Suspicious-activity correlation', 'ab-security-shield' ),
				'checkbox_label' => __( 'Detect suspicious event combinations', 'ab-security-shield' ),
				'description'    => __( 'On by default. Watches recent log events for combinations that suggest an attack or takeover: failed logins + lockout + WAF hits from one IP, an admin login shortly after lockouts, a plugin install/activation together with a new/promoted administrator, and a settings change together with a new administrator. A match adds a Suspicious activity log entry and a throttled email alert (deduplicated per incident). It never blocks anything and needs the activity log switched on.', 'ab-security-shield' ),
			),

			// License.
			array(
				'key'            => 'license_online_enabled',
				'section'        => 'license',
				'type'           => 'checkbox',
				'label'          => __( 'Online license check', 'ab-security-shield' ),
				'checkbox_label' => __( 'Allow checking license status with the license server', 'ab-security-shield' ),
				'description'    => __( 'Off by default. Offline verification always applies; the online check only adds revocation. When enabled and you press "Check online now" (or activate a key), this site sends the license ID, a hash of the key, the site URL and plugin version to the server URL below. The response must be signed by the license owner or it is ignored, and any failure keeps the offline status. This cannot be changed by a central hub or settings import.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'license_online_url',
				'section'     => 'license',
				'type'        => 'text',
				'label'       => __( 'License server URL', 'ab-security-shield' ),
				'description' => __( 'Public HTTPS URL of the license server (port 443, no credentials). There is no built-in server; leave empty to stay fully offline.', 'ab-security-shield' ),
			),
		);
	}

	/**
	 * Extra panels for one settings tab: the same panels as
	 * the pre-2.4.0 single scroll, each on its relevant tab.
	 *
	 * @param string $tab Tab key.
	 * @return void
	 */
	private function render_extra_panels( $tab ) {
		if ( 'bot' === $tab ) {
			$this->render_bot_panel();
		} elseif ( 'login-ip' === $tab ) {
			$this->render_proxy_panel();
		} elseif ( 'waf' === $tab ) {
			$this->render_waf_panels();
		} elseif ( 'alerts' === $tab ) {
			$this->render_feed_panels();
		} elseif ( 'license' === $tab ) {
			$this->render_license_panel();
		} elseif ( 'hardening' === $tab ) {
			$this->render_sensitive_files_panel();
		} elseif ( 'two-factor' === $tab ) {
			?>
			<hr />
			<h2><?php echo esc_html__( 'Sessions', 'ab-security-shield' ); ?></h2>
			<p><?php echo esc_html__( 'Active sessions, trusted devices and incident-response force-logout live under Access & Auth > Sessions. Users enrol in two-factor authentication and passkeys from their profile screen.', 'ab-security-shield' ); ?></p>
			<p>
				<a class="button" href="<?php echo esc_url( AdminMenu::tab_url( 'access', 'sessions' ) ); ?>"><?php echo esc_html__( 'Open sessions', 'ab-security-shield' ); ?></a>
				<a class="button" href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>"><?php echo esc_html__( 'Your profile (enrolment)', 'ab-security-shield' ); ?></a>
			</p>
			<?php
		}
	}

	/**
	 * License status + activation panel. The full key is
	 * never rendered: only tier, expiry, limits and the
	 * last four characters.
	 *
	 * @return void
	 */
	private function render_license_panel() {
		$license      = new License();
		$status       = $license->status();
		$email        = License::contact_email();
		$tiers        = array(
			'free'   => __( 'Free', 'ab-security-shield' ),
			'pro'    => __( 'Pro', 'ab-security-shield' ),
			'agency' => __( 'Agency', 'ab-security-shield' ),
		);
		$state_labels = array(
			'free'         => __( 'Free (no license key)', 'ab-security-shield' ),
			'active'       => __( 'Active', 'ab-security-shield' ),
			'grace'        => __( 'Expired — in 14-day grace period', 'ab-security-shield' ),
			'expired'      => __( 'Expired (Free limits apply)', 'ab-security-shield' ),
			'revoked'      => __( 'Revoked by license server (Free limits apply)', 'ab-security-shield' ),
			'invalid'      => __( 'Stored license could not be verified (Free limits apply)', 'ab-security-shield' ),
			'unverifiable' => __( 'Cannot verify on this server: the PHP sodium extension is missing (Free limits apply)', 'ab-security-shield' ),
		);
		$expiry_text  = 0 === $status['expiry']
			? __( 'Lifetime', 'ab-security-shield' )
			: wp_date( get_option( 'date_format', 'Y-m-d' ), $status['expiry'] );
		if ( 'active' === $status['state'] && $status['expiry'] > 0 ) {
			$expiry_text .= ' (' . sprintf(
				/* translators: %d: days left. */
				_n( '%d day left', '%d days left', $status['days_left'], 'ab-security-shield' ),
				$status['days_left']
			) . ')';
		}
		if ( 'grace' === $status['state'] ) {
			$expiry_text .= ' (' . sprintf(
				/* translators: %d: grace days left. */
				_n( '%d grace day left', '%d grace days left', $status['grace_days_left'], 'ab-security-shield' ),
				$status['grace_days_left']
			) . ')';
		}
		?>
		<hr />
		<h2><?php echo esc_html__( 'License status', 'ab-security-shield' ); ?></h2>
		<?php if ( 'grace' === $status['state'] || 'expired' === $status['state'] || 'revoked' === $status['state'] ) : ?>
			<div class="notice notice-warning"><p>
				<?php
				echo esc_html(
					sprintf(
						/* translators: %s: support email address. */
						__( 'Your license needs attention. Security features keep working and paired hub sites stay connected; only adding hub sites beyond the Free limit is affected. To renew, contact %s.', 'ab-security-shield' ),
						$email
					)
				);
				?>
			</p></div>
		<?php endif; ?>
		<table class="widefat striped" style="max-width:760px;">
			<tbody>
				<tr><th scope="row"><?php echo esc_html__( 'Tier', 'ab-security-shield' ); ?></th><td><?php echo esc_html( $tiers[ $status['tier'] ] ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Status', 'ab-security-shield' ); ?></th><td><?php echo esc_html( $state_labels[ $status['state'] ] ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Hub sites you may add', 'ab-security-shield' ); ?></th><td><?php echo esc_html( 0 === $status['sites_limit'] ? __( 'Unlimited', 'ab-security-shield' ) : (string) $status['sites_limit'] ); ?></td></tr>
				<?php if ( '' !== $status['license_id'] ) : ?>
					<tr><th scope="row"><?php echo esc_html__( 'License ID', 'ab-security-shield' ); ?></th><td><code><?php echo esc_html( $status['license_id'] ); ?></code></td></tr>
					<tr><th scope="row"><?php echo esc_html__( 'Key ending', 'ab-security-shield' ); ?></th><td><code>…<?php echo esc_html( $status['last4'] ); ?></code></td></tr>
					<tr><th scope="row"><?php echo esc_html__( 'Expiry', 'ab-security-shield' ); ?></th><td><?php echo esc_html( $expiry_text ); ?></td></tr>
				<?php endif; ?>
				<?php if ( $status['online_checked_at'] > 0 ) : ?>
					<tr><th scope="row"><?php echo esc_html__( 'Last online check', 'ab-security-shield' ); ?></th><td><?php echo esc_html( wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $status['online_checked_at'] ) ); ?></td></tr>
				<?php endif; ?>
			</tbody>
		</table>

		<h3><?php echo esc_html__( 'Activate a license key', 'ab-security-shield' ); ?></h3>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="abss_license_activate" />
			<?php wp_nonce_field( 'abss_license_activate' ); ?>
			<p>
				<label for="abss-license-key"><?php echo esc_html__( 'License key', 'ab-security-shield' ); ?></label><br />
				<input type="text" id="abss-license-key" name="abss_license_key" class="regular-text" autocomplete="off" spellcheck="false" placeholder="ABSS-XXXX-XXXX-…" />
			</p>
			<?php submit_button( __( 'Activate license', 'ab-security-shield' ), 'primary', 'submit', false ); ?>
			<p class="description"><?php echo esc_html__( 'The key is verified offline on this site and is never stored in full, shown again, logged or exported. Activating replaces any current license.', 'ab-security-shield' ); ?></p>
		</form>

		<?php if ( '' !== $status['license_id'] || 'free' !== $status['state'] ) : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:12px;">
				<input type="hidden" name="action" value="abss_license_deactivate" />
				<?php wp_nonce_field( 'abss_license_deactivate' ); ?>
				<?php
				submit_button(
					__( 'Deactivate license', 'ab-security-shield' ),
					'secondary abss-confirm',
					'submit',
					false,
					array( 'data-confirm' => __( 'Deactivate this license? The site returns to Free limits; paired hub sites keep working and no security feature is switched off.', 'ab-security-shield' ) )
				);
				?>
			</form>
		<?php endif; ?>

		<?php if ( (bool) Settings::get( 'license_online_enabled', false ) && '' !== $status['license_id'] ) : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:12px;">
				<input type="hidden" name="action" value="abss_license_recheck" />
				<?php wp_nonce_field( 'abss_license_recheck' ); ?>
				<?php submit_button( __( 'Check online now', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>
		<?php endif; ?>

		<p style="margin-top:16px;">
			<a class="button" href="<?php echo esc_url( 'mailto:' . $email . '?subject=' . rawurlencode( __( 'AB Security Shield license', 'ab-security-shield' ) ) ); ?>"><?php echo esc_html__( 'Get a license / contact', 'ab-security-shield' ); ?></a>
			<?php echo esc_html( $email ); ?>
		</p>
		<?php
	}

	/**
	 * Trusted-proxy diagnostics + Cloudflare range refresh.
	 *
	 * @return void
	 */
	private function render_proxy_panel() {
		$diagnostics = ClientIp::diagnostics();
		?>
		<hr />
		<h2><?php echo esc_html__( 'Trusted-proxy diagnostics', 'ab-security-shield' ); ?></h2>
		<table class="widefat striped" style="max-width:760px;">
			<tbody>
				<tr><th scope="row"><?php echo esc_html__( 'Mode', 'ab-security-shield' ); ?></th><td><?php echo esc_html( (string) $diagnostics['mode'] ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Direct connection IP (REMOTE_ADDR)', 'ab-security-shield' ); ?></th><td><code><?php echo esc_html( (string) $diagnostics['remote_addr'] ); ?></code></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Detected visitor IP', 'ab-security-shield' ); ?></th><td><code><?php echo esc_html( (string) $diagnostics['detected_ip'] ); ?></code></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Trust decision', 'ab-security-shield' ); ?></th><td><code><?php echo esc_html( (string) $diagnostics['trust_decision'] ); ?></code></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Cloudflare ranges', 'ab-security-shield' ); ?></th>
					<td>
						<?php
						echo esc_html(
							'fetched' === $diagnostics['cloudflare_ranges_source']
								? sprintf(
									/* translators: %s: date/time ranges were fetched. */
									__( 'Fetched from Cloudflare, updated %s. Refreshed weekly while Cloudflare mode is on (two HTTPS requests, no site/visitor data sent).', 'ab-security-shield' ),
									wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), (int) $diagnostics['cloudflare_ranges_updated_at'] )
								)
								: __( 'Bundled ranges (weekly refresh has not stored fetched ranges yet). Ranges change rarely, but a stale list can misidentify new Cloudflare edges.', 'ab-security-shield' )
						);
						?>
					</td>
				</tr>
			</tbody>
		</table>
		<?php foreach ( (array) $diagnostics['warnings'] as $warning ) : ?>
			<div class="notice notice-warning"><p><?php echo esc_html( (string) $warning ); ?></p></div>
		<?php endforeach; ?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:12px;">
			<input type="hidden" name="action" value="abss_cf_refresh" />
			<?php wp_nonce_field( 'abss_cf_refresh' ); ?>
			<?php submit_button( __( 'Refresh Cloudflare ranges now', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			<p class="description"><?php echo esc_html__( 'Fetches the Cloudflare ips-v4 and ips-v6 lists over HTTPS and validates every range before trusting it; on any failure the previous/bundled ranges stay in force.', 'ab-security-shield' ); ?></p>
		</form>
		<?php
	}

	/**
	 * WAF coverage, learning entries and exclusions.
	 *
	 * @return void
	 */
	private function render_waf_panels() {
		$learning   = Waf::learning_entries();
		$exclusions = Waf::exclusions();
		$waf_today  = ( new Waf() )->today_counts();
		$waf_week   = ( new Waf() )->counts_last_days( 7 );
		?>
		<h2><?php echo esc_html__( 'WAF coverage', 'ab-security-shield' ); ?></h2>
		<p><?php echo esc_html__( 'How much traffic the WAF actually inspected. Partial means bounded scanning cut something off (oversized body/value, too many parameters or multipart parts); skipped means exempt (administrator, allowlist or disabled). Oversized is a subset of partial.', 'ab-security-shield' ); ?></p>
		<table class="widefat striped" style="max-width:760px;">
			<thead><tr>
				<th scope="col"><?php echo esc_html__( 'Period', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Inspected', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Partial', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Skipped', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Oversized', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Monitored', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Blocked', 'ab-security-shield' ); ?></th>
			</tr></thead>
			<tbody>
				<tr>
					<th scope="row"><?php echo esc_html__( 'Today', 'ab-security-shield' ); ?></th>
					<td><?php echo esc_html( (string) (int) $waf_today['inspected'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_today['partial'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_today['skipped'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_today['oversized'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_today['monitored'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_today['blocked'] ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php echo esc_html__( 'Last 7 days', 'ab-security-shield' ); ?></th>
					<td><?php echo esc_html( (string) (int) $waf_week['inspected'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_week['partial'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_week['skipped'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_week['oversized'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_week['monitored'] ); ?></td>
					<td><?php echo esc_html( (string) (int) $waf_week['blocked'] ); ?></td>
				</tr>
			</tbody>
		</table>

		<h2><?php echo esc_html__( 'WAF learning entries', 'ab-security-shield' ); ?></h2>
		<p><?php echo esc_html__( 'Contexts that would have blocked in learning mode (rule, path and parameter name only — never values). Learning never creates exclusions automatically; add one only for a context you recognise as legitimate.', 'ab-security-shield' ); ?></p>
		<?php if ( empty( $learning ) ) : ?>
			<p><?php echo esc_html__( 'No learning entries recorded.', 'ab-security-shield' ); ?></p>
		<?php else : ?>
			<table class="widefat striped">
				<thead><tr>
					<th scope="col"><?php echo esc_html__( 'Rule', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Path', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Parameter', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Count', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Last seen', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Action', 'ab-security-shield' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $learning as $entry ) : ?>
					<tr>
						<td><code><?php echo esc_html( $entry['rule'] ); ?></code></td>
						<td><code><?php echo esc_html( $entry['path'] ); ?></code></td>
						<td><code><?php echo esc_html( '' !== $entry['param'] ? $entry['param'] : '—' ); ?></code></td>
						<td><?php echo esc_html( (string) (int) $entry['count'] ); ?></td>
						<td><?php echo esc_html( $entry['last_seen'] ? wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), (int) $entry['last_seen'] ) : '—' ); ?></td>
						<td>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
								<input type="hidden" name="action" value="abss_waf_add_exclusion" />
								<input type="hidden" name="path" value="<?php echo esc_attr( $entry['path'] ); ?>" />
								<input type="hidden" name="param" value="<?php echo esc_attr( $entry['param'] ); ?>" />
								<input type="hidden" name="rule" value="<?php echo esc_attr( $entry['rule'] ); ?>" />
								<?php wp_nonce_field( 'abss_waf_add_exclusion' ); ?>
								<?php submit_button( __( 'Add exclusion', 'ab-security-shield' ), 'secondary small', 'submit', false ); ?>
							</form>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:12px;">
				<input type="hidden" name="action" value="abss_waf_clear_learning" />
				<?php wp_nonce_field( 'abss_waf_clear_learning' ); ?>
				<?php submit_button( __( 'Clear learning entries', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>
		<?php endif; ?>

		<h2><?php echo esc_html__( 'WAF exclusions', 'ab-security-shield' ); ?></h2>
		<p><?php echo esc_html__( 'An exclusion skips matching rules only when every non-empty field matches (path is exact, or a prefix ending in *). Keep exclusions as narrow as possible: path + parameter + rule.', 'ab-security-shield' ); ?></p>
		<?php if ( empty( $exclusions ) ) : ?>
			<p><?php echo esc_html__( 'No exclusions.', 'ab-security-shield' ); ?></p>
		<?php else : ?>
			<table class="widefat striped">
				<thead><tr>
					<th scope="col"><?php echo esc_html__( 'Path', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Parameter', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Rule', 'ab-security-shield' ); ?></th>
					<th scope="col"><?php echo esc_html__( 'Action', 'ab-security-shield' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $exclusions as $index => $exclusion ) : ?>
					<tr>
						<td><code><?php echo esc_html( '' !== $exclusion['path'] ? $exclusion['path'] : '—' ); ?></code></td>
						<td><code><?php echo esc_html( '' !== $exclusion['param'] ? $exclusion['param'] : '—' ); ?></code></td>
						<td><code><?php echo esc_html( '' !== $exclusion['rule'] ? $exclusion['rule'] : __( 'all rules', 'ab-security-shield' ) ); ?></code></td>
						<td>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
								<input type="hidden" name="action" value="abss_waf_remove_exclusion" />
								<input type="hidden" name="index" value="<?php echo esc_attr( (string) $index ); ?>" />
								<?php wp_nonce_field( 'abss_waf_remove_exclusion' ); ?>
								<?php submit_button( __( 'Remove', 'ab-security-shield' ), 'secondary small', 'submit', false ); ?>
							</form>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:12px;">
			<input type="hidden" name="action" value="abss_waf_add_exclusion" />
			<?php wp_nonce_field( 'abss_waf_add_exclusion' ); ?>
			<label><?php echo esc_html__( 'Path', 'ab-security-shield' ); ?> <input type="text" name="path" class="regular-text code" placeholder="/checkout/" /></label>
			<label><?php echo esc_html__( 'Parameter', 'ab-security-shield' ); ?> <input type="text" name="param" class="code" /></label>
			<label><?php echo esc_html__( 'Rule', 'ab-security-shield' ); ?> <input type="text" name="rule" class="code" /></label>
			<?php submit_button( __( 'Add exclusion manually', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
		</form>
		<?php
	}

	/**
	 * Signed WAF rule feed + threat-intel feed panels.
	 *
	 * @return void
	 */
	private function render_feed_panels() {
		$feed        = new WafRuleFeed();
		$feed_state  = $feed->state();
		$feed_active = $feed->is_configured();
		?>
		<h2><?php echo esc_html__( 'Signed WAF rule feed', 'ab-security-shield' ); ?></h2>
		<p><?php echo esc_html__( 'Your own HTTPS feed of extra WAF rules, verified with HMAC-SHA256 before anything is applied. There is no built-in feed URL. The feed must serve JSON directly over HTTPS (redirects are not followed; private/local addresses are refused): {"payload":{"version":7,"rules":[{"id":"feed-rule-1","pattern":"evilbot","action":"block","label":"Known bad bot"}]},"signature":"<hex HMAC-SHA256 of the canonical payload JSON>"}. Canonical JSON means object keys sorted recursively, list order preserved, no whitespace, unescaped slashes/unicode. One invalid rule, a bad signature or a lower version rejects the whole feed and keeps the previous rules.', 'ab-security-shield' ); ?></p>
		<table class="widefat striped" style="max-width:760px;">
			<tbody>
				<tr><th scope="row"><?php echo esc_html__( 'Status', 'ab-security-shield' ); ?></th><td><?php echo esc_html( $feed_active ? __( 'Enabled and configured — feed rules are in force', 'ab-security-shield' ) : __( 'Not active (enable it and set the URL + secret above; no request is made until then)', 'ab-security-shield' ) ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Current version', 'ab-security-shield' ); ?></th><td><?php echo esc_html( $feed_state['version'] > 0 ? sprintf( /* translators: 1: version, 2: rule count, 3: date/time. */ __( 'Version %1$d, %2$d rule(s), updated %3$s', 'ab-security-shield' ), $feed_state['version'], count( $feed_state['rules'] ), $feed_state['updated_at'] ? wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $feed_state['updated_at'] ) : '—' ) : __( 'No feed rules stored yet', 'ab-security-shield' ) ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Previous version (rollback)', 'ab-security-shield' ); ?></th><td><?php echo esc_html( $feed_state['previous_version'] > 0 || ! empty( $feed_state['previous_rules'] ) ? sprintf( /* translators: 1: version, 2: rule count. */ __( 'Version %1$d, %2$d rule(s)', 'ab-security-shield' ), $feed_state['previous_version'], count( $feed_state['previous_rules'] ) ) : __( 'None', 'ab-security-shield' ) ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Last check', 'ab-security-shield' ); ?></th><td><?php echo esc_html( $feed_state['last_check'] ? sprintf( /* translators: 1: date/time, 2: status code, 3: error detail. */ __( '%1$s — %2$s%3$s', 'ab-security-shield' ), wp_date( get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' ), $feed_state['last_check'] ), '' !== $feed_state['last_status'] ? $feed_state['last_status'] : '—', '' !== $feed_state['last_error'] ? ': ' . $feed_state['last_error'] : '' ) : __( 'Never checked', 'ab-security-shield' ) ); ?></td></tr>
			</tbody>
		</table>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:12px;">
			<input type="hidden" name="action" value="abss_waf_rule_feed_update" />
			<?php wp_nonce_field( 'abss_waf_rule_feed_update' ); ?>
			<?php submit_button( __( 'Update rule feed now', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
		</form>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:12px;">
			<input type="hidden" name="action" value="abss_waf_rule_feed_rollback" />
			<?php wp_nonce_field( 'abss_waf_rule_feed_rollback' ); ?>
			<?php submit_button( __( 'Roll back to previous feed rules', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			<p class="description"><?php echo esc_html__( 'Rollback swaps current and previous rule sets, so rolling back again undoes it. Save the feed settings above before updating.', 'ab-security-shield' ); ?></p>
		</form>

		<?php $this->render_threat_feed_panel(); ?>
		<?php
	}

	/**
	 * Sensitive-files and directory-browsing status.
	 *
	 * @return void
	 */
	private function render_sensitive_files_panel() {
		?>
		<h2><?php echo esc_html__( 'Sensitive files & directory browsing', 'ab-security-shield' ); ?></h2>
		<table class="widefat striped" style="max-width:900px;">
			<thead><tr>
				<th scope="col"><?php echo esc_html__( 'File', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Exists', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Blocked when routed through WordPress', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Note', 'ab-security-shield' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( Hardening::sensitive_files_status() as $file => $status ) : ?>
				<tr>
					<td><code><?php echo esc_html( (string) $file ); ?></code></td>
					<td><?php echo esc_html( $status['exists'] ? __( 'Yes', 'ab-security-shield' ) : __( 'No', 'ab-security-shield' ) ); ?></td>
					<td><?php echo esc_html( $status['blocked_by_plugin'] ? __( 'Yes', 'ab-security-shield' ) : __( 'No', 'ab-security-shield' ) ); ?></td>
					<td><?php echo esc_html( (string) $status['note'] ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<p class="description"><?php echo esc_html__( 'Static files served directly by the web server never load WordPress: deny sensitive files at the server too. Directory browsing: PHP cannot reliably detect server autoindex, so this reports the index-file mitigation only — also disable autoindex at the server (Apache: Options -Indexes).', 'ab-security-shield' ); ?></p>
		<table class="widefat striped" style="max-width:760px;">
			<thead><tr>
				<th scope="col"><?php echo esc_html__( 'Directory', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Index file', 'ab-security-shield' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( Hardening::check_directory_browsing() as $label => $dir ) : ?>
				<tr>
					<td><?php echo esc_html( (string) $label ); ?></td>
					<td><?php echo esc_html( null !== $dir['index_file'] ? $dir['index_file'] : __( 'None — add an index file or disable autoindex', 'ab-security-shield' ) ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<?php
	}

	/**
	 * Capability + nonce guard for the panel actions.
	 *
	 * @param string $nonce_action Nonce action.
	 * @return void
	 */
	private function guard_panel_action( $nonce_action ) {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'ab-security-shield' ) );
		}
		check_admin_referer( $nonce_action );
	}

	/**
	 * Redirect back to the settings tab for this status,
	 * where render() shows the matching notice.
	 *
	 * @param string $status Status flag value.
	 * @return void
	 */
	private function redirect_to_settings( $status ) {
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'        => AdminMenu::SETTINGS_SLUG,
					'tab'         => $this->status_tab( $status ),
					'abss-status' => $status,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Bot protection status panel: 7-day counters, provider
	 * configuration state and the test-keys action.
	 *
	 * @return void
	 */
	private function render_bot_panel() {
		$bot         = new BotProtection();
		$stats       = $bot->stats_last_7_days();
		$provider    = (string) Settings::get( 'bot_captcha_provider', 'builtin' );
		$labels      = array(
			'builtin'      => __( 'Built-in arithmetic question', 'ab-security-shield' ),
			'turnstile'    => __( 'Cloudflare Turnstile', 'ab-security-shield' ),
			'hcaptcha'     => __( 'hCaptcha', 'ab-security-shield' ),
			'recaptcha_v2' => __( 'Google reCAPTCHA v2', 'ab-security-shield' ),
			'recaptcha_v3' => __( 'Google reCAPTCHA v3', 'ab-security-shield' ),
		);
		$test_result = get_transient( 'abss_bot_test_result_' . get_current_user_id() );
		?>
		<hr />
		<h2><?php echo esc_html__( 'Bot protection status', 'ab-security-shield' ); ?></h2>
		<?php if ( is_array( $test_result ) && isset( $test_result['message'] ) ) : ?>
			<div class="notice <?php echo esc_attr( 'ok' === $test_result['status'] ? 'notice-success' : 'notice-error' ); ?>"><p><?php echo esc_html( (string) $test_result['message'] ); ?></p></div>
		<?php endif; ?>
		<table class="widefat striped" style="max-width:760px;">
			<tbody>
				<tr><th scope="row"><?php echo esc_html__( 'State', 'ab-security-shield' ); ?></th><td><?php echo esc_html( $bot->is_enabled() ? sprintf( /* translators: %s: block or monitor. */ __( 'Enabled (%s mode)', 'ab-security-shield' ), (string) Settings::get( 'bot_mode', 'monitor' ) ) : __( 'Disabled', 'ab-security-shield' ) ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'CAPTCHA provider', 'ab-security-shield' ); ?></th>
					<td>
						<?php
						echo esc_html( isset( $labels[ $provider ] ) ? $labels[ $provider ] : $provider );
						if ( 'builtin' !== $provider && ! $bot->provider_configured( $provider ) ) {
							echo ' — ' . esc_html__( 'keys incomplete, so the built-in question is used instead', 'ab-security-shield' );
						}
						?>
					</td>
				</tr>
				<tr><th scope="row"><?php echo esc_html__( 'Blocked (last 7 days)', 'ab-security-shield' ); ?></th><td><?php echo esc_html( (string) (int) $stats['blocked'] ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Monitored / allowed (last 7 days)', 'ab-security-shield' ); ?></th><td><?php echo esc_html( (string) (int) $stats['monitored'] ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Failed CAPTCHAs (last 7 days)', 'ab-security-shield' ); ?></th><td><?php echo esc_html( (string) (int) $stats['captcha_failed'] ); ?></td></tr>
				<tr><th scope="row"><?php echo esc_html__( 'Provider errors (last 7 days)', 'ab-security-shield' ); ?></th><td><?php echo esc_html( (string) (int) $stats['provider_errors'] ); ?></td></tr>
			</tbody>
		</table>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:12px;">
			<input type="hidden" name="action" value="abss_bot_test_keys" />
			<?php wp_nonce_field( 'abss_bot_test_keys' ); ?>
			<?php submit_button( __( 'Test CAPTCHA provider keys', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			<p class="description"><?php echo esc_html__( 'Sends a dummy token to the selected provider to check reachability and that the secret key is accepted. It cannot prove the site key is paired with this domain; submit a real form to confirm. No test request is made for the built-in question.', 'ab-security-shield' ); ?></p>
		</form>
		<?php
	}

	/**
	 * Test CAPTCHA provider keys (admin-post handler).
	 *
	 * @return void
	 */
	public function handle_bot_test_keys() {
		$this->guard_panel_action( 'abss_bot_test_keys' );
		$result = ( new BotProtection() )->test_provider_keys();
		set_transient( 'abss_bot_test_result_' . get_current_user_id(), $result, 300 );
		$this->redirect_to_settings( 'bot-test-' . $result['status'] );
	}

	/**
	 * Add a WAF exclusion (from a learning entry or manually).
	 *
	 * @return void
	 */
	public function handle_add_exclusion() {
		$this->guard_panel_action( 'abss_waf_add_exclusion' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in guard_panel_action().
		$entry = array(
			'path'  => isset( $_POST['path'] ) ? sanitize_text_field( wp_unslash( $_POST['path'] ) ) : '',
			'param' => isset( $_POST['param'] ) ? sanitize_text_field( wp_unslash( $_POST['param'] ) ) : '',
			'rule'  => isset( $_POST['rule'] ) ? sanitize_text_field( wp_unslash( $_POST['rule'] ) ) : '',
		);
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$this->redirect_to_settings( Waf::add_exclusion( $entry ) ? 'exclusion-added' : 'exclusion-failed' );
	}

	/**
	 * Remove a WAF exclusion by index.
	 *
	 * @return void
	 */
	public function handle_remove_exclusion() {
		$this->guard_panel_action( 'abss_waf_remove_exclusion' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in guard_panel_action().
		$index = isset( $_POST['index'] ) ? absint( wp_unslash( $_POST['index'] ) ) : -1;
		$this->redirect_to_settings( Waf::remove_exclusion( $index ) ? 'exclusion-removed' : 'exclusion-failed' );
	}

	/**
	 * Clear WAF learning entries.
	 *
	 * @return void
	 */
	public function handle_clear_learning() {
		$this->guard_panel_action( 'abss_waf_clear_learning' );
		Waf::clear_learning_entries();
		$this->redirect_to_settings( 'learning-cleared' );
	}

	/**
	 * Refresh Cloudflare ranges now.
	 *
	 * @return void
	 */
	public function handle_cf_refresh() {
		$this->guard_panel_action( 'abss_cf_refresh' );
		$result = ClientIp::update_cloudflare_ranges();
		$this->redirect_to_settings( ! empty( $result['updated'] ) ? 'cf-refreshed' : 'cf-refresh-failed' );
	}

	/**
	 * Fetch and apply the signed rule feed now.
	 *
	 * @return void
	 */
	public function handle_rule_feed_update() {
		$this->guard_panel_action( 'abss_waf_rule_feed_update' );
		$result = ( new WafRuleFeed() )->update_now();
		$this->redirect_to_settings( ! empty( $result['ok'] ) ? 'rule-feed-updated' : 'rule-feed-failed' );
	}

	/**
	 * Roll back to the previous signed-feed rule set.
	 *
	 * @return void
	 */
	public function handle_rule_feed_rollback() {
		$this->guard_panel_action( 'abss_waf_rule_feed_rollback' );
		$result = ( new WafRuleFeed() )->rollback();
		$this->redirect_to_settings( ! empty( $result['ok'] ) ? 'rule-feed-rolled-back' : 'rule-feed-failed' );
	}

	/**
	 * Threat-intel feed status panel: per-feed version, item
	 * count, expiry, last check, update/rollback forms, and the
	 * privacy-report status with its exact payload disclosure.
	 *
	 * @return void
	 */
	private function render_threat_feed_panel() {
		$feeds       = new ThreatIntelFeed();
		$labels      = array(
			'signatures' => __( 'Signature feed', 'ab-security-shield' ),
			'hashes'     => __( 'Known-bad hash feed', 'ab-security-shield' ),
			'ips'        => __( 'Malicious-IP feed (login blocking)', 'ab-security-shield' ),
		);
		$date_format = get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' );
		?>
		<h2><?php echo esc_html__( 'Signed threat-intel feeds', 'ab-security-shield' ); ?></h2>
		<p><?php echo esc_html__( 'Your own HTTPS feeds, verified with HMAC-SHA256 before anything is applied. There are no built-in feed URLs. Each feed must serve JSON directly over HTTPS (redirects are not followed; private/local addresses are refused): {"payload":{"version":7,...},"signature":"<hex HMAC-SHA256 of the canonical payload JSON>"}. Signature payload: {"version":7,"signatures":[{"id":"x1","pattern":"evilmarker","severity":"high","label":"..."}]} (pattern = regex body, no delimiters). Hash payload: {"version":7,"hashes":["<sha256>", ...]}. IP payload: {"version":7,"expires_at":1234567890,"cidrs":["45.33.10.0/24", ...]}. One invalid entry, a bad signature or a lower version rejects the whole feed and keeps the previous data. Canonical JSON: object keys sorted recursively, list order preserved, no whitespace, unescaped slashes/unicode.', 'ab-security-shield' ); ?></p>
		<table class="widefat striped" style="max-width:900px;">
			<thead><tr>
				<th scope="col"><?php echo esc_html__( 'Feed', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Status', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Version / items', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Expiry', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Last check', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Actions', 'ab-security-shield' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $labels as $type => $label ) : ?>
				<?php
				$state   = $feeds->state( $type );
				$active  = $feeds->is_configured( $type );
				$expired = 'ips' === $type && $state['expires_at'] > 0 && $state['expires_at'] <= time();
				?>
				<tr>
					<td><?php echo esc_html( $label ); ?></td>
					<td><?php echo esc_html( $expired ? __( 'Expired - entries no longer applied', 'ab-security-shield' ) : ( $active ? __( 'Enabled and configured', 'ab-security-shield' ) : __( 'Not active (no request is made)', 'ab-security-shield' ) ) ); ?></td>
					<td><?php echo esc_html( $state['version'] > 0 ? sprintf( /* translators: 1: version, 2: item count, 3: previous version. */ __( 'Version %1$d, %2$d item(s); previous version %3$d', 'ab-security-shield' ), $state['version'], count( $state['items'] ), $state['previous_version'] ) : __( 'Nothing stored yet', 'ab-security-shield' ) ); ?></td>
					<td><?php echo esc_html( $state['expires_at'] > 0 ? wp_date( $date_format, $state['expires_at'] ) : '—' ); ?></td>
					<td><?php echo esc_html( $state['last_check'] ? sprintf( /* translators: 1: date/time, 2: status code, 3: error detail. */ __( '%1$s — %2$s%3$s', 'ab-security-shield' ), wp_date( $date_format, $state['last_check'] ), '' !== $state['last_status'] ? $state['last_status'] : '—', '' !== $state['last_error'] ? ': ' . $state['last_error'] : '' ) : __( 'Never checked', 'ab-security-shield' ) ); ?></td>
					<td>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="abss_threat_feed_update" />
							<input type="hidden" name="feed" value="<?php echo esc_attr( $type ); ?>" />
							<?php wp_nonce_field( 'abss_threat_feed_update' ); ?>
							<?php submit_button( __( 'Update now', 'ab-security-shield' ), 'secondary small', 'submit', false ); ?>
						</form>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="abss_threat_feed_rollback" />
							<input type="hidden" name="feed" value="<?php echo esc_attr( $type ); ?>" />
							<?php wp_nonce_field( 'abss_threat_feed_rollback' ); ?>
							<?php submit_button( __( 'Roll back', 'ab-security-shield' ), 'secondary small', 'submit', false ); ?>
						</form>
					</td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<p class="description"><?php echo esc_html__( 'Save the feed settings above before updating. Rollback swaps current and previous data sets, so rolling back again undoes it.', 'ab-security-shield' ); ?></p>

		<h2><?php echo esc_html__( 'Anonymised threat reporting', 'ab-security-shield' ); ?></h2>
		<?php $report_state = $feeds->report_state(); ?>
		<p><?php echo esc_html__( 'Opt-in, off by default, sent only to the endpoint you configured above after a completed malware scan (or manually below). Exact payload: {"schema":1,"sent_at":<unix timestamp>,"counts":{"critical":N,"high":N,"medium":N,"checksum_modified":N,"checksum_missing":N,"checksum_unexpected":N,"unverifiable":N,"uploads_php":N,"known_bad_hash":N,"unknown_php":N,"cron_suspicious":N,"db_findings":N,"allowlisted":N},"checked_files":N,"db_rows_scanned":N}, HMAC-signed in the X-ABSS-Signature header. No site URL or name, file paths, hashes, usernames or IP addresses are in the payload; the receiving server still sees the connecting IP and TLS metadata, as with any HTTPS request.', 'ab-security-shield' ); ?></p>
		<p><?php echo esc_html( sprintf( /* translators: 1: status, 2: last sent date/time or never, 3: last status code. */ __( 'Status: %1$s. Last sent: %2$s (%3$s).', 'ab-security-shield' ), $feeds->report_configured() ? __( 'enabled and configured', 'ab-security-shield' ) : __( 'not active (no request is made)', 'ab-security-shield' ), $report_state['last_sent'] ? wp_date( $date_format, $report_state['last_sent'] ) : __( 'never', 'ab-security-shield' ), '' !== $report_state['last_status'] ? $report_state['last_status'] : '—' ) ); ?></p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="abss_threat_report_send" />
			<?php wp_nonce_field( 'abss_threat_report_send' ); ?>
			<?php submit_button( __( 'Send anonymised report now (last scan counts)', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
		</form>
		<?php
	}

	/**
	 * Fetch and apply one threat-intel feed now.
	 *
	 * @return void
	 */
	public function handle_threat_feed_update() {
		$this->guard_panel_action( 'abss_threat_feed_update' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in guard_panel_action().
		$feed   = isset( $_POST['feed'] ) ? sanitize_key( wp_unslash( $_POST['feed'] ) ) : '';
		$result = ( new ThreatIntelFeed() )->update_now( $feed );
		$this->redirect_to_settings( ! empty( $result['ok'] ) ? 'threat-feed-updated' : 'threat-feed-failed' );
	}

	/**
	 * Roll back one threat-intel feed.
	 *
	 * @return void
	 */
	public function handle_threat_feed_rollback() {
		$this->guard_panel_action( 'abss_threat_feed_rollback' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified in guard_panel_action().
		$feed   = isset( $_POST['feed'] ) ? sanitize_key( wp_unslash( $_POST['feed'] ) ) : '';
		$result = ( new ThreatIntelFeed() )->rollback( $feed );
		$this->redirect_to_settings( ! empty( $result['ok'] ) ? 'threat-feed-rolled-back' : 'threat-feed-failed' );
	}

	/**
	 * Send the anonymised report with the last scan counts now.
	 *
	 * @return void
	 */
	public function handle_threat_report_send() {
		$this->guard_panel_action( 'abss_threat_report_send' );
		$state  = ( new \ABSecurityShield\MalwareScan() )->get_state();
		$result = ( new ThreatIntelFeed() )->send_report( $state );
		$this->redirect_to_settings( ! empty( $result['ok'] ) ? 'threat-report-sent' : 'threat-report-failed' );
	}

	/**
	 * The admin's current IP address, for the allowlist hint.
	 *
	 * Same derivation as everywhere else (ClientIp): direct
	 * connection IP by default, trusted-proxy aware when the
	 * owner configured it.
	 *
	 * @return string Valid IP address, or empty string.
	 */
	private function current_ip() {
		return ClientIp::current_ip();
	}
}
