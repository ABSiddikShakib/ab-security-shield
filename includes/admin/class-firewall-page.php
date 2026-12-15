<?php
/**
 * Firewall & Bots tabs: WAF status/coverage, learning and
 * exclusions, custom rules and rate limits, bot pipeline.
 *
 * Presentation only. Mode, custom-rule, rate-limit and
 * CAPTCHA-provider controls post through the existing
 * Settings API save path (options.php, same field names and
 * nonce) via SettingsForm, which carries every other current
 * value so a partial form cannot switch unrelated settings
 * off. Learning/exclusion and provider-test actions reuse
 * their existing admin-post handlers and nonces unchanged.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

use ABSecurityShield\BotProtection;
use ABSecurityShield\Settings;
use ABSecurityShield\Waf;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the Firewall & Bots tab screens.
 */
class FirewallPage {

	/**
	 * WAF tab.
	 *
	 * @return void
	 */
	public function render_waf() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}
		$settings = Settings::all();
		$mode     = isset( $settings['waf_mode'] ) ? (string) $settings['waf_mode'] : 'monitor';
		$enabled  = ! empty( $settings['waf_enabled'] );
		$waf      = new Waf();
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Status & mode', 'ab-security-shield' ) ); ?>
		<p>
			<?php if ( Waf::is_bypassed() ) : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( __( 'Bypassed', 'ab-security-shield' ), 'danger' ); ?>
				<?php echo esc_html__( 'ABSS_DISABLE_WAF is defined in wp-config.php, so requests are not inspected whatever the mode below says. Remove that constant to switch the firewall back on.', 'ab-security-shield' ); ?>
			<?php elseif ( ! $enabled ) : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( __( 'Off', 'ab-security-shield' ), 'neutral' ); ?>
				<?php echo esc_html__( 'The firewall is switched off. Turn it on below; it starts in monitor mode (matches logged, nothing blocked).', 'ab-security-shield' ); ?>
			<?php else : ?>
				<?php
				$pill_label = 'block' === $mode ? __( 'Block mode', 'ab-security-shield' ) : ( 'learning' === $mode ? __( 'Learning mode', 'ab-security-shield' ) : __( 'Monitor mode', 'ab-security-shield' ) );
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
				echo Ui::pill( $pill_label, 'block' === $mode ? 'ok' : 'warn' );
				echo esc_html__( 'Monitor and learning modes block nothing; block mode rejects matches with a generic 403. See the activity log for rule details.', 'ab-security-shield' );
				?>
			<?php endif; ?>
		</p>
		<?php SettingsForm::open( array( 'waf_enabled', 'waf_mode' ) ); ?>
		<p>
			<label>
				<input type="checkbox" name="<?php echo esc_attr( SettingsForm::field_name( 'waf_enabled' ) ); ?>" value="1" <?php checked( $enabled ); ?> />
				<?php echo esc_html__( 'Enable the web application firewall', 'ab-security-shield' ); ?>
			</label>
		</p>
		<p>
			<?php
			$segmented = Ui::segmented(
				SettingsForm::field_name( 'waf_mode' ),
				array(
					'monitor'  => __( 'Monitor', 'ab-security-shield' ),
					'learning' => __( 'Learning', 'ab-security-shield' ),
					'block'    => __( 'Block', 'ab-security-shield' ),
				),
				$mode,
				__( 'WAF mode', 'ab-security-shield' ),
				'block',
				__( 'Switch the WAF to block mode? Matching requests will be rejected with a 403, which can block real customers if a rule matches legitimate input. Run monitor or learning first and review the activity log.', 'ab-security-shield' )
			);
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::segmented() escapes names, values and labels.
			echo $segmented;
			?>
		</p>
		<p class="description"><?php echo esc_html__( 'Learning records would-block contexts (rule, path and parameter name only) in the table below so you can add precise exclusions. It never creates exclusions automatically.', 'ab-security-shield' ); ?></p>
		<?php submit_button( __( 'Save firewall mode', 'ab-security-shield' ), 'primary', 'submit', false ); ?>
		<?php SettingsForm::close(); ?>
		<p>
			<?php
			foreach ( array(
				'waf_rule_sqli'    => __( 'SQL injection', 'ab-security-shield' ),
				'waf_rule_xss'     => __( 'XSS', 'ab-security-shield' ),
				'waf_rule_rce'     => __( 'Code/command execution', 'ab-security-shield' ),
				'waf_rule_lfi'     => __( 'File inclusion', 'ab-security-shield' ),
				'waf_rule_scanner' => __( 'Scanner user agents', 'ab-security-shield' ),
			) as $key => $label ) {
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
				echo Ui::pill( $label, ! empty( $settings[ $key ] ) ? 'ok' : 'neutral', ! empty( $settings[ $key ] ) ? 'yes-alt' : 'minus' );
			}
			?>
			<a href="<?php echo esc_url( $this->settings_url( 'waf' ) ); ?>"><?php echo esc_html__( 'Rule categories, body limits and signed feeds in Settings', 'ab-security-shield' ); ?></a>
		</p>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>

		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Coverage', 'ab-security-shield' ) ); ?>
		<?php if ( empty( $settings['waf_coverage_stats_enabled'] ) ) : ?>
			<p><?php echo esc_html__( 'Coverage statistics are switched off in Settings, so inspected/partial counts are not being recorded. Blocked and monitored matches below still come from the activity counters.', 'ab-security-shield' ); ?></p>
		<?php else : ?>
			<p class="description"><?php echo esc_html__( 'How much traffic the WAF actually inspected (aggregated, approximate counts: hits are batched in the object cache and flushed periodically, so a cache eviction before a flush can lose a few, and without a persistent object cache only periodic flush-window requests are counted). Partial means bounded scanning cut something off; oversized bodies are a subset of partial. Skipped means exempt (administrator, allowlist or disabled).', 'ab-security-shield' ); ?></p>
		<?php endif; ?>
		<?php foreach ( array( 7, 30 ) as $days ) : ?>
			<?php $counts = $waf->counts_last_days( $days ); ?>
			<h3>
				<?php
				/* translators: %d: number of days. */
				echo esc_html( sprintf( __( 'Last %d days', 'ab-security-shield' ), $days ) );
				?>
			</h3>
			<?php
			$coverage_bar = Ui::coverage_bar(
				array(
					array(
						'label' => __( 'Inspected', 'ab-security-shield' ),
						'count' => (int) $counts['inspected'],
						'tone'  => 'ok',
					),
					array(
						'label' => __( 'Partial', 'ab-security-shield' ),
						'count' => (int) $counts['partial'],
						'tone'  => 'warn',
					),
					array(
						'label' => __( 'Skipped (exempt)', 'ab-security-shield' ),
						'count' => (int) $counts['skipped'],
						'tone'  => 'neutral',
					),
				),
				sprintf(
					/* translators: %d: number of days. */
					__( 'WAF coverage, last %d days', 'ab-security-shield' ),
					$days
				)
			);
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::coverage_bar() escapes labels and counts.
			echo $coverage_bar;
			?>
			<p>
				<?php
				echo esc_html(
					sprintf(
						/* translators: 1: oversized count, 2: monitored count, 3: blocked count. */
						__( 'Oversized bodies (subset of partial): %1$d. Matched and monitored: %2$d. Blocked: %3$d.', 'ab-security-shield' ),
						(int) $counts['oversized'],
						(int) $counts['monitored'],
						(int) $counts['blocked']
					)
				);
				?>
			</p>
		<?php endforeach; ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>

		<?php $this->render_learning_and_exclusions(); ?>
		<?php $this->render_custom_rules( $settings ); ?>
		<?php
	}

	/**
	 * Learning entries table, add-exclusion drawer and the
	 * current exclusions list. All forms reuse the existing
	 * admin-post handlers; nothing is added automatically.
	 *
	 * @return void
	 */
	private function render_learning_and_exclusions() {
		$learning   = Waf::learning_entries();
		$exclusions = Waf::exclusions();
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Learning & exclusions', 'ab-security-shield' ) ); ?>
		<p><?php echo esc_html__( 'Contexts that would have blocked in learning mode (rule, path and parameter name only — never values). Add an exclusion only for a context you recognise as legitimate, and keep it as narrow as possible: path + parameter + rule.', 'ab-security-shield' ); ?></p>
		<?php if ( empty( $learning ) ) : ?>
			<p><?php echo esc_html__( 'No learning entries recorded. Switch to learning mode and use the site normally; would-block contexts will appear here.', 'ab-security-shield' ); ?></p>
		<?php else : ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_open(); ?>
			<thead><tr>
				<th scope="col"><?php echo esc_html__( 'Rule', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Path', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Param', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Hits', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Last seen', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Action', 'ab-security-shield' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $learning as $index => $entry ) : ?>
				<tr>
					<td><code><?php echo esc_html( $entry['rule'] ); ?></code></td>
					<td><code><?php echo esc_html( $entry['path'] ); ?></code></td>
					<td><code><?php echo esc_html( '' !== $entry['param'] ? $entry['param'] : '—' ); ?></code></td>
					<td><?php echo esc_html( (string) (int) $entry['count'] ); ?></td>
					<td><?php echo esc_html( $entry['last_seen'] ? $this->format_time( (int) $entry['last_seen'] ) : '—' ); ?></td>
					<td>
						<button type="button" class="button button-small" data-abss-drawer-open="abss-exclusion-<?php echo esc_attr( (string) $index ); ?>"><?php echo esc_html__( 'Add exclusion…', 'ab-security-shield' ); ?></button>
						<noscript><?php $this->render_exclusion_form( $entry['path'], $entry['param'], $entry['rule'] ); ?></noscript>
					</td>
				</tr>
			<?php endforeach; ?>
			</tbody>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_close(); ?>
			<?php foreach ( $learning as $index => $entry ) : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui drawer shell escapes its title. ?>
				<?php echo Ui::drawer_open( 'abss-exclusion-' . $index, __( 'Add WAF exclusion', 'ab-security-shield' ) ); ?>
				<p><?php echo esc_html__( 'Prefilled from the learning entry. Check every field before saving: an exclusion skips matching rules only when every non-empty field matches (path is exact, or a prefix ending in *). Nothing is excluded until you submit this form.', 'ab-security-shield' ); ?></p>
				<?php $this->render_exclusion_form( $entry['path'], $entry['param'], $entry['rule'] ); ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
				<?php echo Ui::drawer_close(); ?>
			<?php endforeach; ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="abss_waf_clear_learning" />
				<?php wp_nonce_field( 'abss_waf_clear_learning' ); ?>
				<?php submit_button( __( 'Clear learning entries', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			</form>
		<?php endif; ?>

		<h3><?php echo esc_html__( 'Current exclusions', 'ab-security-shield' ); ?></h3>
		<?php if ( empty( $exclusions ) ) : ?>
			<p><?php echo esc_html__( 'No exclusions. Every enabled rule applies everywhere it is inspected.', 'ab-security-shield' ); ?></p>
		<?php else : ?>
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_open(); ?>
			<thead><tr>
				<th scope="col"><?php echo esc_html__( 'Rule', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Path', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Param', 'ab-security-shield' ); ?></th>
				<th scope="col"><?php echo esc_html__( 'Action', 'ab-security-shield' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $exclusions as $index => $exclusion ) : ?>
				<tr>
					<td><code><?php echo esc_html( '' !== $exclusion['rule'] ? $exclusion['rule'] : __( 'all rules', 'ab-security-shield' ) ); ?></code></td>
					<td><code><?php echo esc_html( '' !== $exclusion['path'] ? $exclusion['path'] : '—' ); ?></code></td>
					<td><code><?php echo esc_html( '' !== $exclusion['param'] ? $exclusion['param'] : '—' ); ?></code></td>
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
			<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui table wrapper is static markup. ?>
			<?php echo Ui::table_close(); ?>
		<?php endif; ?>
		<p>
			<button type="button" class="button" data-abss-drawer-open="abss-exclusion-manual"><?php echo esc_html__( 'Add exclusion manually…', 'ab-security-shield' ); ?></button>
		</p>
		<noscript><?php $this->render_exclusion_form( '', '', '' ); ?></noscript>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui drawer shell escapes its title. ?>
		<?php echo Ui::drawer_open( 'abss-exclusion-manual', __( 'Add WAF exclusion', 'ab-security-shield' ) ); ?>
		<p><?php echo esc_html__( 'An exclusion skips matching rules only when every non-empty field matches (path is exact, or a prefix ending in *). Keep exclusions as narrow as possible: path + parameter + rule.', 'ab-security-shield' ); ?></p>
		<?php $this->render_exclusion_form( '', '', '' ); ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::drawer_close(); ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php
	}

	/**
	 * Add-exclusion form (existing handler and nonce), with
	 * editable prefilled fields.
	 *
	 * @param string $path  Prefilled path.
	 * @param string $param Prefilled parameter name.
	 * @param string $rule  Prefilled rule ID.
	 * @return void
	 */
	private function render_exclusion_form( $path, $param, $rule ) {
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="abss-stacked-form">
			<input type="hidden" name="action" value="abss_waf_add_exclusion" />
			<?php wp_nonce_field( 'abss_waf_add_exclusion' ); ?>
			<p>
				<label><?php echo esc_html__( 'Path', 'ab-security-shield' ); ?>
					<input type="text" name="path" class="regular-text code" placeholder="/checkout/" value="<?php echo esc_attr( $path ); ?>" />
				</label>
			</p>
			<p>
				<label><?php echo esc_html__( 'Parameter', 'ab-security-shield' ); ?>
					<input type="text" name="param" class="code" value="<?php echo esc_attr( $param ); ?>" />
				</label>
			</p>
			<p>
				<label><?php echo esc_html__( 'Rule', 'ab-security-shield' ); ?>
					<input type="text" name="rule" class="code" value="<?php echo esc_attr( $rule ); ?>" />
				</label>
			</p>
			<?php submit_button( __( 'Add exclusion', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
		</form>
		<?php
	}

	/**
	 * Custom rules editor and rate-limit controls, posting
	 * through the existing Settings API save path with the
	 * same field names as the Settings page.
	 *
	 * @param array<string,mixed> $settings Current settings.
	 * @return void
	 */
	private function render_custom_rules( array $settings ) {
		$rules   = isset( $settings['waf_custom_rules'] ) && is_array( $settings['waf_custom_rules'] )
			? array_values( $settings['waf_custom_rules'] ) : array();
		$rules[] = array(
			'pattern' => '',
			'action'  => 'monitor',
			'label'   => '',
		);
		$name    = SettingsForm::field_name( 'waf_custom_rules' );
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Custom rules & rate limits', 'ab-security-shield' ) ); ?>
		<?php SettingsForm::open( array( 'waf_custom_rules', 'waf_rate_limit_enabled', 'waf_rate_limit_per_minute' ) ); ?>
		<p class="description"><?php echo esc_html__( 'Your own regex patterns (no delimiters), matched like the built-in rules. Block-action rules block only in block mode. Clear a pattern to delete that rule. Invalid patterns are reported on save and never applied.', 'ab-security-shield' ); ?></p>
		<?php foreach ( $rules as $index => $rule ) : ?>
			<p class="abss-rule-row">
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
		<?php endforeach; ?>
		<p>
			<label>
				<input type="checkbox" name="<?php echo esc_attr( SettingsForm::field_name( 'waf_rate_limit_enabled' ) ); ?>" value="1" <?php checked( ! empty( $settings['waf_rate_limit_enabled'] ) ); ?> />
				<?php echo esc_html__( 'Rate-limit sensitive endpoints per IP address', 'ab-security-shield' ); ?>
			</label>
		</p>
		<p>
			<label>
				<?php echo esc_html__( 'Requests per minute per IP address', 'ab-security-shield' ); ?>
				<input type="number" min="0" max="10000" step="1" class="small-text" name="<?php echo esc_attr( SettingsForm::field_name( 'waf_rate_limit_per_minute' ) ); ?>" value="<?php echo esc_attr( (string) (int) ( $settings['waf_rate_limit_per_minute'] ?? 0 ) ); ?>" />
			</label>
		</p>
		<?php submit_button( __( 'Save custom rules & rate limits', 'ab-security-shield' ), 'primary', 'submit', false ); ?>
		<?php SettingsForm::close(); ?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php
	}

	/**
	 * Bot protection / CAPTCHA tab.
	 *
	 * @return void
	 */
	public function render_bots() {
		if ( ! current_user_can( AdminMenu::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'ab-security-shield' ) );
		}
		$settings = Settings::all();
		$bot      = new BotProtection();
		$stats    = $bot->stats_last_7_days();
		$mode     = isset( $settings['bot_mode'] ) ? (string) $settings['bot_mode'] : 'monitor';
		$provider = isset( $settings['bot_captcha_provider'] ) ? (string) $settings['bot_captcha_provider'] : 'builtin';
		$labels   = array(
			'builtin'      => __( 'Built-in arithmetic question', 'ab-security-shield' ),
			'turnstile'    => __( 'Cloudflare Turnstile', 'ab-security-shield' ),
			'hcaptcha'     => __( 'hCaptcha', 'ab-security-shield' ),
			'recaptcha_v2' => __( 'Google reCAPTCHA v2', 'ab-security-shield' ),
			'recaptcha_v3' => __( 'Google reCAPTCHA v3', 'ab-security-shield' ),
		);
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'Status', 'ab-security-shield' ) ); ?>
		<p>
			<?php if ( BotProtection::is_bypassed() ) : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( __( 'Bypassed', 'ab-security-shield' ), 'danger' ); ?>
				<?php echo esc_html__( 'ABSS_DISABLE_BOT_PROTECTION is defined in wp-config.php, so forms are not checked. Remove that constant to switch bot protection back on.', 'ab-security-shield' ); ?>
			<?php elseif ( empty( $settings['bot_protection_enabled'] ) ) : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( __( 'Off', 'ab-security-shield' ), 'neutral' ); ?>
				<?php echo esc_html__( 'Bot protection is switched off, so covered forms get no honeypot, timing or CAPTCHA checks. Enable it in Settings.', 'ab-security-shield' ); ?>
			<?php else : ?>
				<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
				<?php echo Ui::pill( 'block' === $mode ? __( 'Block mode', 'ab-security-shield' ) : __( 'Monitor mode', 'ab-security-shield' ), 'block' === $mode ? 'ok' : 'warn' ); ?>
				<?php echo esc_html__( 'Monitor mode logs and counts but blocks nothing; block mode rejects hard bot signals and failed CAPTCHAs.', 'ab-security-shield' ); ?>
			<?php endif; ?>
			<a href="<?php echo esc_url( $this->settings_url( 'bot' ) ); ?>"><?php echo esc_html__( 'Mode, thresholds and covered forms in Settings', 'ab-security-shield' ); ?></a>
		</p>
		<div class="abss-kpi-grid">
			<?php
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::stat_card() escapes every value.
			echo Ui::stat_card( __( 'Blocked (7 days)', 'ab-security-shield' ), (string) (int) $stats['blocked'] );
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::stat_card() escapes every value.
			echo Ui::stat_card( __( 'Monitored (7 days)', 'ab-security-shield' ), (string) (int) $stats['monitored'] );
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::stat_card() escapes every value.
			echo Ui::stat_card( __( 'Failed CAPTCHAs (7 days)', 'ab-security-shield' ), (string) (int) $stats['captcha_failed'] );
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::stat_card() escapes every value.
			echo Ui::stat_card( __( 'Provider errors (7 days)', 'ab-security-shield' ), (string) (int) $stats['provider_errors'] );
			?>
		</div>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>

		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'How a submission is checked', 'ab-security-shield' ) ); ?>
		<ol class="abss-pipeline">
			<?php
			$layers = array(
				array(
					'label'  => __( '1. Honeypot', 'ab-security-shield' ),
					'on'     => ! empty( $settings['bot_honeypot_enabled'] ),
					'detail' => __( 'A hidden field only bots fill in.', 'ab-security-shield' ),
				),
				array(
					'label'  => __( '2. Timing & JavaScript proof', 'ab-security-shield' ),
					'on'     => ! empty( $settings['bot_timing_enabled'] ) || ! empty( $settings['bot_js_challenge_enabled'] ),
					'detail' => __( 'Signed form timing and a proof-of-JavaScript signal.', 'ab-security-shield' ),
				),
				array(
					'label'  => __( '3. User-agent heuristics & risk score', 'ab-security-shield' ),
					'on'     => ! empty( $settings['bot_ua_heuristics_enabled'] ),
					'detail' => sprintf(
						/* translators: %d: risk threshold. */
						__( 'Scanner user agents and signals score each submission; a CAPTCHA is required at risk %d, after repeated login failures, or always if you opt in.', 'ab-security-shield' ),
						(int) ( $settings['bot_risk_threshold'] ?? 0 )
					),
				),
				array(
					'label'  => __( '4. CAPTCHA challenge', 'ab-security-shield' ),
					'on'     => true,
					'detail' => isset( $labels[ $provider ] ) ? $labels[ $provider ] : $provider,
				),
			);
			foreach ( $layers as $layer ) :
				?>
				<li class="abss-pipeline-layer">
					<strong><?php echo esc_html( $layer['label'] ); ?></strong>
					<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label. ?>
					<?php echo Ui::pill( $layer['on'] ? __( 'On', 'ab-security-shield' ) : __( 'Off', 'ab-security-shield' ), $layer['on'] ? 'ok' : 'neutral' ); ?>
					<span class="abss-detail"><?php echo esc_html( $layer['detail'] ); ?></span>
				</li>
			<?php endforeach; ?>
		</ol>
		<p>
			<?php
			foreach ( array(
				'bot_protect_login'         => __( 'Login', 'ab-security-shield' ),
				'bot_protect_registration'  => __( 'Registration', 'ab-security-shield' ),
				'bot_protect_lost_password' => __( 'Lost password', 'ab-security-shield' ),
				'bot_protect_comments'      => __( 'Comments', 'ab-security-shield' ),
				'bot_protect_checkout'      => __( 'WooCommerce checkout', 'ab-security-shield' ),
				'bot_protect_woo_account'   => __( 'WooCommerce account', 'ab-security-shield' ),
			) as $key => $label ) {
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui::pill() escapes its label.
				echo Ui::pill( $label, ! empty( $settings[ $key ] ) ? 'ok' : 'neutral', ! empty( $settings[ $key ] ) ? 'yes-alt' : 'minus' );
			}
			?>
		</p>
		<p class="description"><?php echo esc_html__( 'Honest limits: the WooCommerce Store API / block checkout and Elementor Pro form widgets cannot be challenged this way, and determined bots can still pass. Administrators and allowlisted IPs are exempt.', 'ab-security-shield' ); ?></p>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>

		<?php $this->render_provider_card( $settings, $bot, $provider, $labels ); ?>
		<?php
	}

	/**
	 * CAPTCHA provider card: provider choice, site key,
	 * masked secret Replace field and the test-keys action
	 * with its inline result. Saves through the existing
	 * Settings API path; the saved secret is never echoed.
	 *
	 * @param array<string,mixed>  $settings Current settings.
	 * @param BotProtection        $bot      Bot protection service.
	 * @param string               $provider Current provider key.
	 * @param array<string,string> $labels  Provider labels.
	 * @return void
	 */
	private function render_provider_card( array $settings, BotProtection $bot, $provider, array $labels ) {
		$secret_saved = '' !== trim( (string) ( $settings['bot_captcha_secret_key'] ?? '' ) );
		$test_result  = get_transient( 'abss_bot_test_result_' . get_current_user_id() );
		?>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Ui helpers return fully escaped markup. ?>
		<?php echo Ui::card_open( __( 'CAPTCHA provider', 'ab-security-shield' ) ); ?>
		<?php if ( is_array( $test_result ) && isset( $test_result['message'] ) ) : ?>
			<div class="notice <?php echo esc_attr( 'ok' === ( $test_result['status'] ?? '' ) ? 'notice-success' : 'notice-error' ); ?> inline" role="status">
				<p><strong><?php echo esc_html__( 'Provider test result:', 'ab-security-shield' ); ?></strong> <?php echo esc_html( (string) $test_result['message'] ); ?></p>
			</div>
		<?php endif; ?>
		<p>
			<?php
			echo esc_html( isset( $labels[ $provider ] ) ? $labels[ $provider ] : $provider );
			if ( 'builtin' !== $provider && ! $bot->provider_configured( $provider ) ) {
				echo ' — ' . esc_html__( 'keys incomplete, so the built-in question is used instead', 'ab-security-shield' );
			}
			?>
		</p>
		<?php SettingsForm::open( array( 'bot_captcha_provider', 'bot_captcha_site_key', 'bot_captcha_secret_key' ) ); ?>
		<p>
			<label>
				<?php echo esc_html__( 'Provider', 'ab-security-shield' ); ?>
				<select name="<?php echo esc_attr( SettingsForm::field_name( 'bot_captcha_provider' ) ); ?>">
					<?php foreach ( $labels as $value => $label ) : ?>
						<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $provider, $value ); ?>><?php echo esc_html( $label ); ?></option>
					<?php endforeach; ?>
				</select>
			</label>
		</p>
		<p>
			<label>
				<?php echo esc_html__( 'Site key (public)', 'ab-security-shield' ); ?>
				<input type="text" class="regular-text code" autocomplete="off" name="<?php echo esc_attr( SettingsForm::field_name( 'bot_captcha_site_key' ) ); ?>" value="<?php echo esc_attr( (string) ( $settings['bot_captcha_site_key'] ?? '' ) ); ?>" />
			</label>
		</p>
		<p>
			<label>
				<?php echo esc_html__( 'Secret key', 'ab-security-shield' ); ?>
				<input type="password" class="regular-text" autocomplete="off" name="<?php echo esc_attr( SettingsForm::field_name( 'bot_captcha_secret_key' ) ); ?>" value="" placeholder="<?php echo esc_attr( $secret_saved ? __( 'Saved — leave blank to keep it, or type to replace', 'ab-security-shield' ) : __( 'Paste the secret key', 'ab-security-shield' ) ); ?>" />
			</label>
			<?php if ( $secret_saved ) : ?>
				<label>
					<input type="checkbox" name="<?php echo esc_attr( SettingsForm::field_name( 'clear_bot_captcha_secret_key' ) ); ?>" value="1" />
					<?php echo esc_html__( 'Remove the saved secret key', 'ab-security-shield' ); ?>
				</label>
			<?php endif; ?>
		</p>
		<p class="description"><?php echo esc_html__( 'The saved secret is never shown. External providers load their script in the visitor browser and receive the response token plus visitor IP for verification, only on covered forms when a CAPTCHA is shown.', 'ab-security-shield' ); ?></p>
		<?php submit_button( __( 'Save provider settings', 'ab-security-shield' ), 'primary', 'submit', false ); ?>
		<?php SettingsForm::close(); ?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="abss_bot_test_keys" />
			<?php wp_nonce_field( 'abss_bot_test_keys' ); ?>
			<?php submit_button( __( 'Test provider keys', 'ab-security-shield' ), 'secondary', 'submit', false ); ?>
			<p class="description"><?php echo esc_html__( 'Sends a dummy token to the selected provider to check reachability and that the secret key is accepted. It cannot prove the site key is paired with this domain; submit a real form to confirm. No test request is made for the built-in question. Save provider changes first.', 'ab-security-shield' ); ?></p>
		</form>
		<?php // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static markup. ?>
		<?php echo Ui::card_close(); ?>
		<?php
	}

	/**
	 * URL of a settings section.
	 *
	 * @param string $section Section key.
	 * @return string Admin URL with section anchor.
	 */
	private function settings_url( $section ) {
		return SettingsPage::url_for_section( $section );
	}

	/**
	 * Format a Unix timestamp in the site timezone.
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return string
	 */
	private function format_time( $timestamp ) {
		$format = get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' );
		return wp_date( $format, $timestamp );
	}
}
