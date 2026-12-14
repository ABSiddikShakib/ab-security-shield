<?php
/**
 * In-memory fake $wpdb for standalone tests.
 *
 * Implements only what the plugin uses: prepare() with %s/%d/%i,
 * insert/update/delete, get_row/get_results/get_var for the
 * plugin's own query shapes, and query() for prune/drop statements.
 * Never ship or load inside WordPress.
 */

class ABSS_Fake_WPDB {

	public $prefix = 'wp_';
	public $queries = array();
	public $tables = array();
	private $next_id = 1;

	public function get_charset_collate() {
		return 'DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_520_ci';
	}

	public function prepare( $query, ...$args ) {
		foreach ( $args as $arg ) {
			if ( false !== strpos( $query, '%i' ) && is_string( $arg ) && false !== strpos( $arg, 'abss_' ) ) {
				$query = preg_replace( '/%i/', '`' . $arg . '`', $query, 1 );
			} elseif ( false !== strpos( $query, '%d' ) && is_int( $arg ) ) {
				$query = preg_replace( '/%d/', (string) $arg, $query, 1 );
			} elseif ( false !== strpos( $query, '%s' ) ) {
				$query = preg_replace( '/%s/', "'" . str_replace( "'", "''", (string) $arg ) . "'", $query, 1 );
			}
		}
		return $query;
	}

	public function insert( $table, $data, $formats = null ) {
		$data['id'] = $this->next_id++;
		$this->tables[ $table ][] = (object) $data;
		return 1;
	}

	public function update( $table, $data, $where, $formats = null, $where_formats = null ) {
		$updated = 0;
		foreach ( $this->rows( $table ) as $row ) {
			if ( $this->matches( $row, $where ) ) {
				foreach ( $data as $key => $value ) {
					$row->$key = $value;
				}
				$updated++;
			}
		}
		return $updated;
	}

	public function delete( $table, $where, $where_formats = null ) {
		$before = count( $this->rows( $table ) );
		$this->tables[ $table ] = array_values(
			array_filter(
				$this->rows( $table ),
				function ( $row ) use ( $where ) {
					return ! $this->matches( $row, $where );
				}
			)
		);
		return $before - count( $this->tables[ $table ] );
	}

	public function get_row( $query ) {
		$this->queries[] = $query;
		$table = $this->table_from_query( $query );

		if ( preg_match( "/ip_address = '([^']*)' AND username = '([^']*)'/", $query, $m ) ) {
			foreach ( $this->rows( $table ) as $row ) {
				if ( $row->ip_address === $m[1] && $row->username === $m[2] ) {
					return $row;
				}
			}
		}
		return null;
	}

	public function get_results( $query ) {
		$this->queries[] = $query;
		$table = $this->table_from_query( $query );
		$rows  = $this->rows( $table );

		if ( preg_match( "/locked_until > '([^']*)'/", $query, $m ) ) {
			$rows = array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $m ) {
						return ! empty( $row->locked_until ) && $row->locked_until > $m[1];
					}
				)
			);
			usort(
				$rows,
				static function ( $a, $b ) {
					return strcmp( $a->locked_until, $b->locked_until );
				}
			);
		}

		if ( preg_match( "/event_type = '([^']*)'/", $query, $m ) ) {
			$rows = array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $m ) {
						return isset( $row->event_type ) && $row->event_type === $m[1];
					}
				)
			);
		}

		if ( false !== strpos( $query, 'ORDER BY created_at DESC' ) ) {
			usort(
				$rows,
				static function ( $a, $b ) {
					$by_time = strcmp( $b->created_at, $a->created_at );
					return 0 !== $by_time ? $by_time : $b->id - $a->id;
				}
			);
		}

		if ( preg_match( '/LIMIT (\d+) OFFSET (\d+)/', $query, $m ) ) {
			$rows = array_slice( $rows, (int) $m[2], (int) $m[1] );
		} elseif ( preg_match( '/LIMIT (\d+)/', $query, $m ) ) {
			$rows = array_slice( $rows, 0, (int) $m[1] );
		}

		return $rows;
	}

	public function get_var( $query ) {
		$this->queries[] = $query;
		$table = $this->table_from_query( $query );
		$rows  = $this->rows( $table );

		if ( preg_match( "/locked_until > '([^']*)'/", $query, $m ) ) {
			$rows = array_filter(
				$rows,
				static function ( $row ) use ( $m ) {
					return ! empty( $row->locked_until ) && $row->locked_until > $m[1];
				}
			);
		}

		if ( preg_match( "/event_type = '([^']*)'/", $query, $m ) ) {
			$rows = array_filter(
				$rows,
				static function ( $row ) use ( $m ) {
					return isset( $row->event_type ) && $row->event_type === $m[1];
				}
			);
		}

		return (string) count( $rows );
	}

	public function query( $query ) {
		$this->queries[] = $query;
		$table = $this->table_from_query( $query );

		if ( 0 === stripos( $query, 'DROP TABLE' ) ) {
			unset( $this->tables[ $table ] );
			return true;
		}

		if ( preg_match( "/DELETE FROM `[^`]+` WHERE (?:last_attempt_at|created_at) < '([^']*)' LIMIT (\d+)/", $query, $m ) ) {
			$kept = array();
			$deleted = 0;
			foreach ( $this->rows( $table ) as $row ) {
				$row_time = isset( $row->last_attempt_at ) ? $row->last_attempt_at : $row->created_at;
				if ( $row_time < $m[1] && $deleted < (int) $m[2] ) {
					$deleted++;
					continue;
				}
				$kept[] = $row;
			}
			$this->tables[ $table ] = $kept;
			return $deleted;
		}

		if ( preg_match( "/DELETE FROM `[^`]+` WHERE locked_until IS NULL OR locked_until < '([^']*)' ORDER BY last_attempt_at ASC LIMIT (\d+)/", $query, $m ) ) {
			$rows = $this->rows( $table );
			usort(
				$rows,
				static function ( $a, $b ) {
					return strcmp( $a->last_attempt_at, $b->last_attempt_at );
				}
			);
			$deleted = 0;
			$kept_ids = array();
			foreach ( $rows as $row ) {
				$unlocked = empty( $row->locked_until ) || $row->locked_until < $m[1];
				if ( $unlocked && $deleted < (int) $m[2] ) {
					$deleted++;
					continue;
				}
				$kept_ids[] = $row->id;
			}
			$this->tables[ $table ] = array_values(
				array_filter(
					$this->rows( $table ),
					static function ( $row ) use ( $kept_ids ) {
						return in_array( $row->id, $kept_ids, true );
					}
				)
			);
			return $deleted;
		}

		if ( preg_match( '/DELETE FROM `[^`]+` ORDER BY created_at ASC, id ASC LIMIT (\d+)/', $query, $m ) ) {
			$rows = $this->rows( $table );
			usort(
				$rows,
				static function ( $a, $b ) {
					$by_time = strcmp( $a->created_at, $b->created_at );
					return 0 !== $by_time ? $by_time : $a->id - $b->id;
				}
			);
			$remove_ids = array_map(
				static function ( $row ) {
					return $row->id;
				},
				array_slice( $rows, 0, (int) $m[1] )
			);
			$this->tables[ $table ] = array_values(
				array_filter(
					$this->rows( $table ),
					static function ( $row ) use ( $remove_ids ) {
						return ! in_array( $row->id, $remove_ids, true );
					}
				)
			);
			return count( $remove_ids );
		}

		return true;
	}

	private function rows( $table ) {
		return isset( $this->tables[ $table ] ) ? $this->tables[ $table ] : array();
	}

	private function matches( $row, $where ) {
		foreach ( $where as $key => $value ) {
			if ( ! isset( $row->$key ) || (string) $row->$key !== (string) $value ) {
				return false;
			}
		}
		return true;
	}

	private function table_from_query( $query ) {
		if ( preg_match( '/(?:FROM|TABLE IF EXISTS) `?([a-z0-9_]+)`?/i', $query, $m ) ) {
			return $m[1];
		}
		return '';
	}
}
