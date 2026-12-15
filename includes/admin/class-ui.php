<?php
/**
 * Shared admin UI components (v2.4.0 design system).
 *
 * Presentation only: every helper returns escaped markup and
 * carries no state, capability or nonce logic. Callers keep
 * owning authorisation, forms and handlers. Components are
 * progressive enhancement — tabs and links are plain anchors,
 * the drawer and save bar only appear with JavaScript, and
 * nothing here is required for a flow to work without JS.
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Stateless renderers for the shared design-system components.
 */
class Ui {

	/**
	 * Status pill. Never colour-only: an icon and a text label
	 * always render together.
	 *
	 * @param string $label Pill text (already translated).
	 * @param string $tone  ok|warn|danger|info|neutral.
	 * @param string $icon  Dashicon name without the dashicons-
	 *                      prefix; empty uses the tone default.
	 * @return string Escaped HTML.
	 */
	public static function pill( $label, $tone = 'neutral', $icon = '' ) {
		$tones = array(
			'ok'      => 'yes-alt',
			'warn'    => 'warning',
			'danger'  => 'dismiss',
			'info'    => 'info',
			'neutral' => 'minus',
		);
		if ( ! isset( $tones[ $tone ] ) ) {
			$tone = 'neutral';
		}
		if ( '' === $icon ) {
			$icon = $tones[ $tone ];
		}

		return sprintf(
			'<span class="abss-pill abss-pill-%1$s"><span class="dashicons dashicons-%2$s" aria-hidden="true"></span>%3$s</span>',
			esc_attr( $tone ),
			esc_attr( sanitize_key( $icon ) ),
			esc_html( $label )
		);
	}

	/**
	 * Open a card, optionally with a heading.
	 *
	 * @param string $title       Card heading (already translated),
	 *                          or empty for no heading.
	 * @param string $extra_class Extra CSS class(es).
	 * @param int    $heading     Heading level 2 or 3.
	 * @return string Escaped HTML.
	 */
	public static function card_open( $title = '', $extra_class = '', $heading = 2 ) {
		$level = 3 === (int) $heading ? 3 : 2;
		$html  = '<div class="abss-card' . ( '' !== $extra_class ? ' ' . esc_attr( $extra_class ) : '' ) . '">';
		if ( '' !== $title ) {
			$html .= sprintf( '<h%1$d>%2$s</h%1$d>', $level, esc_html( $title ) );
		}
		return $html;
	}

	/**
	 * Close a card opened with card_open().
	 *
	 * @return string HTML.
	 */
	public static function card_close() {
		return '</div>';
	}

	/**
	 * In-page tab navigation. Plain links (?tab= routing), so
	 * tabs work without JavaScript and are bookmarkable.
	 *
	 * @param array<string,array{label:string,url:string}> $tabs    Tab key => label + URL.
	 * @param string                                       $current Current tab key.
	 * @param string                                       $label   Accessible nav label.
	 * @return string Escaped HTML.
	 */
	public static function tabs( array $tabs, $current, $label = '' ) {
		if ( '' === $label ) {
			$label = __( 'Sections', 'ab-security-shield' );
		}
		$html = '<nav class="nav-tab-wrapper abss-tabs" aria-label="' . esc_attr( $label ) . '">';
		foreach ( $tabs as $key => $tab ) {
			$active = (string) $key === (string) $current;
			$html  .= sprintf(
				'<a class="nav-tab abss-tab%1$s" href="%2$s"%3$s>%4$s</a>',
				$active ? ' nav-tab-active' : '',
				esc_url( $tab['url'] ),
				$active ? ' aria-current="page"' : '',
				esc_html( $tab['label'] )
			);
		}
		return $html . '</nav>';
	}

	/**
	 * Open a slide-over drawer shell. Hidden until JavaScript
	 * opens it (data-abss-drawer-open="<id>" on a button), so
	 * content that must be reachable without JS belongs on the
	 * page itself, not only in a drawer.
	 *
	 * @param string $id    Element ID, also the open-target key.
	 * @param string $title Drawer heading (already translated).
	 * @return string Escaped HTML.
	 */
	public static function drawer_open( $id, $title ) {
		$id = sanitize_key( $id );
		return sprintf(
			'<div class="abss-drawer-backdrop" data-abss-drawer-backdrop="%1$s" hidden></div>'
			. '<aside class="abss-drawer" id="%1$s" role="dialog" aria-modal="true" aria-labelledby="%1$s-title" hidden>'
			. '<div class="abss-drawer-head"><h2 id="%1$s-title">%2$s</h2>'
			. '<button type="button" class="button-link abss-drawer-close" data-abss-drawer-close aria-label="%3$s">'
			. '<span class="dashicons dashicons-no-alt" aria-hidden="true"></span></button></div>'
			. '<div class="abss-drawer-body">',
			esc_attr( $id ),
			esc_html( $title ),
			esc_attr__( 'Close', 'ab-security-shield' )
		);
	}

	/**
	 * Close a drawer opened with drawer_open().
	 *
	 * @return string HTML.
	 */
	public static function drawer_close() {
		return '</div></aside>';
	}

	/**
	 * Sticky save bar for settings forms. Rendered hidden; the
	 * admin script reveals it once the enclosing form is dirty.
	 * Without JS it never shows and the form's own submit
	 * button remains the way to save.
	 *
	 * @param string $label Submit button label.
	 * @return string Escaped HTML.
	 */
	public static function save_bar( $label = '' ) {
		if ( '' === $label ) {
			$label = __( 'Save settings', 'ab-security-shield' );
		}
		return sprintf(
			'<div class="abss-save-bar" data-abss-save-bar hidden>'
			. '<span class="abss-save-bar-note">%1$s</span>'
			. '<button type="submit" class="button button-primary">%2$s</button></div>',
			esc_html__( 'You have unsaved changes.', 'ab-security-shield' ),
			esc_html( $label )
		);
	}

	/**
	 * Open a horizontally scrollable table wrapper + table.
	 * Caller renders thead/tbody, then table_close().
	 *
	 * @param string $extra_class Extra table class(es).
	 * @return string Escaped HTML.
	 */
	public static function table_open( $extra_class = '' ) {
		return '<div class="abss-table-wrap"><table class="widefat striped abss-table'
			. ( '' !== $extra_class ? ' ' . esc_attr( $extra_class ) : '' ) . '">';
	}

	/**
	 * Close a table opened with table_open().
	 *
	 * @return string HTML.
	 */
	public static function table_close() {
		return '</table></div>';
	}

	/**
	 * Segmented radio control. Real radio inputs, so it works
	 * and submits without JavaScript.
	 *
	 * @param string               $name    Input name.
	 * @param array<string,string> $options Value => label.
	 * @param string               $current Current value.
	 * @param string               $label          Accessible group label.
	 * @param string               $confirm_value  Value that needs a JS
	 *                                             confirmation before it
	 *                                             sticks ('' for none).
	 * @param string               $confirm_message Confirmation text.
	 * @return string Escaped HTML.
	 */
	public static function segmented( $name, array $options, $current, $label = '', $confirm_value = '', $confirm_message = '' ) {
		$html = '<fieldset class="abss-segmented"';
		if ( '' !== $confirm_value ) {
			$html .= ' data-abss-confirm-value="' . esc_attr( $confirm_value ) . '"'
				. ' data-confirm="' . esc_attr( $confirm_message ) . '"';
		}
		$html .= '>';
		if ( '' !== $label ) {
			$html .= '<legend class="screen-reader-text">' . esc_html( $label ) . '</legend>';
		}
		foreach ( $options as $value => $option_label ) {
			$html .= sprintf(
				'<label class="abss-segmented-option"><input type="radio" name="%1$s" value="%2$s"%3$s />'
				. '<span>%4$s</span></label>',
				esc_attr( $name ),
				esc_attr( $value ),
				checked( (string) $value, (string) $current, false ),
				esc_html( $option_label )
			);
		}
		return $html . '</fieldset>';
	}

	/**
	 * Filter pills: plain links (GET filtering), so they work
	 * without JavaScript and are bookmarkable.
	 *
	 * @param array<string,array{label:string,url:string,count?:int}> $items   Key => label, URL, optional count.
	 * @param string                                                  $current Current key.
	 * @param string                                                  $label   Accessible nav label.
	 * @return string Escaped HTML.
	 */
	public static function filter_pills( array $items, $current, $label = '' ) {
		if ( '' === $label ) {
			$label = __( 'Filter', 'ab-security-shield' );
		}
		$html = '<nav class="abss-filter-pills" aria-label="' . esc_attr( $label ) . '">';
		foreach ( $items as $key => $item ) {
			$active = (string) $key === (string) $current;
			$html  .= sprintf(
				'<a class="abss-filter-pill%1$s" href="%2$s"%3$s>%4$s%5$s</a>',
				$active ? ' abss-filter-pill-active' : '',
				esc_url( $item['url'] ),
				$active ? ' aria-current="page"' : '',
				esc_html( $item['label'] ),
				isset( $item['count'] ) ? ' <span class="abss-filter-count">' . esc_html( (string) (int) $item['count'] ) . '</span>' : ''
			);
		}
		return $html . '</nav>';
	}

	/**
	 * Stacked coverage bar with a text legend. Segments are
	 * mutually exclusive counts; callers keep overlapping
	 * subsets (for example oversized within partial) in the
	 * legend text, never as a stacked segment.
	 *
	 * @param array<int,array{label:string,count:int,tone:string}> $segments Bar segments.
	 * @param string                                               $label    Accessible bar label.
	 * @return string Escaped HTML.
	 */
	public static function coverage_bar( array $segments, $label = '' ) {
		$total = 0;
		foreach ( $segments as $segment ) {
			$total += max( 0, (int) $segment['count'] );
		}
		$summary = array();
		foreach ( $segments as $segment ) {
			$summary[] = $segment['label'] . ': ' . (int) $segment['count'];
		}
		$html = '<div class="abss-coverage-bar" role="img" aria-label="'
			. esc_attr( ( '' !== $label ? $label . ' — ' : '' ) . implode( ', ', $summary ) ) . '">';
		foreach ( $segments as $segment ) {
			$count = max( 0, (int) $segment['count'] );
			if ( 0 === $total || 0 === $count ) {
				continue;
			}
			$html .= sprintf(
				'<span class="abss-coverage-seg abss-coverage-%1$s" style="width:%2$s%%"></span>',
				esc_attr( sanitize_key( $segment['tone'] ) ),
				esc_attr( (string) round( 100 * $count / $total, 2 ) )
			);
		}
		$html .= '</div><ul class="abss-coverage-legend">';
		foreach ( $segments as $segment ) {
			$html .= sprintf(
				'<li><span class="abss-coverage-swatch abss-coverage-%1$s" aria-hidden="true"></span>%2$s: <strong>%3$d</strong></li>',
				esc_attr( sanitize_key( $segment['tone'] ) ),
				esc_html( $segment['label'] ),
				(int) $segment['count']
			);
		}
		return $html . '</ul>';
	}

	/**
	 * Ordered progress steps (scan phases, enrolment wizard).
	 * State is icon + text, never colour-only.
	 *
	 * @param array<int,array{label:string,state:string,detail?:string}> $steps Steps; state done|current|pending|skipped.
	 * @param string                                                     $label Accessible list label.
	 * @return string Escaped HTML.
	 */
	public static function steps( array $steps, $label = '' ) {
		$icons = array(
			'done'    => 'yes-alt',
			'current' => 'update',
			'pending' => 'clock',
			'skipped' => 'minus',
		);
		$html  = '<ol class="abss-steps"' . ( '' !== $label ? ' aria-label="' . esc_attr( $label ) . '"' : '' ) . '>';
		foreach ( $steps as $step ) {
			$state = isset( $icons[ $step['state'] ] ) ? $step['state'] : 'pending';
			$html .= sprintf(
				'<li class="abss-step abss-step-%1$s"%2$s><span class="dashicons dashicons-%3$s" aria-hidden="true"></span>'
				. '<span class="abss-step-label">%4$s</span>%5$s</li>',
				esc_attr( $state ),
				'current' === $state ? ' aria-current="step"' : '',
				esc_attr( $icons[ $state ] ),
				esc_html( $step['label'] ),
				isset( $step['detail'] ) && '' !== $step['detail']
					? '<span class="abss-step-detail">' . esc_html( $step['detail'] ) . '</span>' : ''
			);
		}
		return $html . '</ol>';
	}

	/**
	 * KPI/stat card (same markup as the dashboard strip).
	 *
	 * @param string $label  Stat label.
	 * @param string $value  Stat value.
	 * @param string $detail Supporting detail.
	 * @return string Escaped HTML.
	 */
	public static function stat_card( $label, $value, $detail = '' ) {
		return '<div class="abss-card abss-kpi"><p class="abss-kpi-label">' . esc_html( $label )
			. '</p><p class="abss-kpi-value">' . esc_html( $value ) . '</p>'
			. ( '' !== $detail ? '<p class="abss-kpi-detail">' . esc_html( $detail ) . '</p>' : '' )
			. '</div>';
	}

	/**
	 * Radio cards: real radio inputs with a label and a
	 * description each, so the choice works without JS.
	 *
	 * @param string                                               $name    Input name.
	 * @param array<string,array{label:string,description:string}> $options Value => label + description.
	 * @param string                                               $current Current value.
	 * @param string                                               $label   Accessible group label.
	 * @return string Escaped HTML.
	 */
	public static function radio_cards( $name, array $options, $current, $label = '' ) {
		$html = '<fieldset class="abss-radio-cards">';
		if ( '' !== $label ) {
			$html .= '<legend class="screen-reader-text">' . esc_html( $label ) . '</legend>';
		}
		foreach ( $options as $value => $option ) {
			$html .= sprintf(
				'<label class="abss-radio-card"><input type="radio" name="%1$s" value="%2$s"%3$s />'
				. '<span class="abss-radio-card-label">%4$s</span>'
				. '<span class="abss-radio-card-desc">%5$s</span></label>',
				esc_attr( $name ),
				esc_attr( $value ),
				checked( (string) $value, (string) $current, false ),
				esc_html( $option['label'] ),
				esc_html( $option['description'] )
			);
		}
		return $html . '</fieldset>';
	}
}
