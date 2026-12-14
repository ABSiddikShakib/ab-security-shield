<?php
/**
 * Settings page, built on the WordPress Settings API.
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
use ABSecurityShield\Hardening;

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
	 * Sanitise submitted settings.
	 *
	 * Form submissions carry a marker field. For those, unchecked
	 * checkboxes (absent from the submission) mean OFF, and a blank
	 * API key field means "keep the saved key" unless the clear
	 * checkbox is ticked. Non-form writes (reset, upgrades) go
	 * straight to Settings::sanitize(), so resetting really does
	 * clear the API key.
	 *
	 * @param mixed $input Submitted settings.
	 * @return array<string,mixed> Sanitised settings.
	 */
	public function sanitize_settings( $input ) {
		if ( ! is_array( $input ) ) {
			return Settings::all();
		}

		$is_form = ! empty( $input['_abss_form'] );
		unset( $input['_abss_form'] );

		if ( ! $is_form ) {
			return Settings::sanitize( $input );
		}

		foreach ( $this->boolean_keys() as $key ) {
			$input[ $key ] = ! empty( $input[ $key ] );
		}

		// Exclusions are managed by their own forms below the
		// settings form; saving settings must not wipe them.
		if ( ! isset( $input['waf_exclusions'] ) ) {
			$input['waf_exclusions'] = Settings::get( 'waf_exclusions', array() );
		}
		// Surface invalid custom rules instead of silently
		// dropping them in the sanitiser.
		if ( isset( $input['waf_custom_rules'] ) && is_array( $input['waf_custom_rules'] ) ) {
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

		$clear_key = ! empty( $input['clear_vulnerability_api_key'] );
		unset( $input['clear_vulnerability_api_key'] );

		$submitted_key = isset( $input['vulnerability_api_key'] ) && is_string( $input['vulnerability_api_key'] )
			? trim( $input['vulnerability_api_key'] )
			: '';

		if ( $clear_key ) {
			$input['vulnerability_api_key'] = '';
		} elseif ( '' === $submitted_key ) {
			$input['vulnerability_api_key'] = (string) Settings::get( 'vulnerability_api_key', '' );
		}

		return Settings::sanitize( $input );
	}

	/**
	 * Render the settings page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after a nonce-verified reset redirect; value is only compared, never output.
		$just_reset = isset( $_GET['abss-reset'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['abss-reset'] ) );

		?>
		<div class="wrap abss-wrap">
			<h1><?php echo esc_html__( 'Security Shield Settings', 'ab-security-shield' ); ?></h1>

			<?php settings_errors(); ?>

			<?php if ( $just_reset ) : ?>
				<div class="notice notice-success is-dismissible">
					<p><?php echo esc_html__( 'Settings reset to safe defaults. The saved API key was cleared.', 'ab-security-shield' ); ?></p>
				</div>
			<?php endif; ?>

			<nav class="abss-section-nav" aria-label="<?php echo esc_attr__( 'Settings sections', 'ab-security-shield' ); ?>">
				<?php foreach ( $this->sections() as $section_key => $section ) : ?>
					<a href="#abss-section-<?php echo esc_attr( $section_key ); ?>"><?php echo esc_html( $section['title'] ); ?></a>
				<?php endforeach; ?>
			</nav>

			<form method="post" action="options.php">
				<?php
				settings_fields( self::GROUP );
				?>
				<input type="hidden" name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[_abss_form]" value="1" />
				<?php
				do_settings_sections( AdminMenu::SETTINGS_SLUG );
				submit_button( __( 'Save settings', 'ab-security-shield' ) );
				?>
			</form>

			<?php $this->render_extra_panels(); ?>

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
				$key_saved = '' !== (string) $value;
				?>
				<input
					type="password"
					id="<?php echo esc_attr( $id ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					value=""
					class="regular-text"
					autocomplete="off"
					placeholder="<?php echo esc_attr( $key_saved ? __( 'Saved — leave blank to keep it', 'ab-security-shield' ) : __( 'Paste your API key', 'ab-security-shield' ) ); ?>"
				/>
				<?php if ( $key_saved ) : ?>
					<label for="abss-field-clear-api-key">
						<input
							type="checkbox"
							id="abss-field-clear-api-key"
							name="<?php echo esc_attr( Settings::OPTION_NAME ); ?>[clear_vulnerability_api_key]"
							value="1"
						/>
						<?php echo esc_html__( 'Remove the saved key', 'ab-security-shield' ); ?>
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
				'intro' => __( 'File integrity, the malware scan and the vulnerability check are active. The malware scan is report-only: plugin files are compared with official WordPress.org checksums (slug and version only are sent; themes cannot be checksum-verified) and PHP files are signature-scanned locally. Nothing is deleted automatically. The vulnerability check uses your own WPScan API token: the free plan allows 25 requests per day for non-commercial use, so checks rotate through components. Business/client sites need a paid WPScan plan — check their terms.', 'ab-security-shield' ),
			),
			'alerts'      => array(
				'title' => __( 'Email alerts', 'ab-security-shield' ),
				'intro' => __( 'Active. Alerts cover login lockouts, file integrity issues, malware scan findings, known vulnerabilities, administrator logins from new IP addresses and correlated suspicious activity. Repeat alerts are throttled and capped daily; suppressed events are counted and summarised in the next alert. The weekly security report (on by default) summarises the last 7 days from data already stored on this site — it triggers no scans and contacts no external service. Send a test email or the report now from the dashboard.', 'ab-security-shield' ),
			),
			'two_factor'  => array(
				'title' => __( 'Two-factor authentication', 'ab-security-shield' ),
				'intro' => __( 'Authenticator-app (TOTP) codes entered on the login form. Users enrol from their profile screen; recovery codes are issued at enrolment. Application passwords are not challenged. Off by default.', 'ab-security-shield' ),
			),
			'log'         => array(
				'title' => __( 'Activity log', 'ab-security-shield' ),
				'intro' => __( 'Active. Passwords, tokens, cookies and API keys are never logged. Entries older than the retention period are deleted daily.', 'ab-security-shield' ),
			),
		);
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
				'key'            => 'waf_rate_limit_enabled',
				'section'        => 'waf',
				'type'           => 'checkbox',
				'label'          => __( 'WAF rate limiting', 'ab-security-shield' ),
				'checkbox_label' => __( 'Rate-limit sensitive endpoints per IP', 'ab-security-shield' ),
				'description'    => __( 'Built-in per-minute limits for login/XML-RPC/REST/admin endpoint groups. Allowlisted IPs are exempt. Shared/NAT addresses share one budget.', 'ab-security-shield' ),
			),
			array(
				'key'         => 'waf_rate_limit_per_minute',
				'section'     => 'waf',
				'type'        => 'number',
				'label'       => __( 'Custom rate limit (per minute)', 'ab-security-shield' ),
				'description' => __( '0 (default) uses the built-in per-endpoint limits. A value above 0 applies that limit to every endpoint group (max 10000). Too low can block legitimate REST/admin use.', 'ab-security-shield' ),
				'min'         => 0,
				'max'         => 10000,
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
		);
	}

	/**
	 * Extra panels below the settings form: proxy diagnostics,
	 * WAF learning entries and exclusions, sensitive-file and
	 * directory-browsing status. Every action is a separate
	 * capability+nonce form.
	 *
	 * @return void
	 */
	private function render_extra_panels() {
		$diagnostics = ClientIp::diagnostics();
		$learning    = Waf::learning_entries();
		$exclusions  = Waf::exclusions();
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
	 * Redirect back to settings with a status flag.
	 *
	 * @param string $status Status flag value.
	 * @return void
	 */
	private function redirect_to_settings( $status ) {
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'        => AdminMenu::SETTINGS_SLUG,
					'abss-status' => $status,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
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
