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
	public $usermeta = 'wp_usermeta';
	public $queries = array();
	public $tables = array();
	private $next_id = 1;

	public function get_charset_collate() {
		return 'DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_520_ci';
	}

	public $info_schema_rows = null;
	// When true, the next rate-limit INSERT simulates a
	// concurrent first request winning the bucket: a
	// competing row (hit_count 5) appears and our insert
	// is rejected on the unique bucket key.
	public $simulate_rate_insert_race = false;
	public $insert_id = 0;
	// When true, replay-table UPDATEs error (fallback path).
	public $simulate_replay_error = false;
	// When set to a step, the next replay INSERT simulates a
	// concurrent first claim winning with that step.
	public $simulate_replay_insert_race_step = null;
	public $info_schema_pk_rows = null;
	private $suppress = false;

	public function esc_like( $text ) {
		return addcslashes( $text, '_%\\' );
	}

	public function suppress_errors( $suppress = true ) {
		$previous       = $this->suppress;
		$this->suppress = (bool) $suppress;
		return $previous;
	}

	public function prepare( $query, ...$args ) {
		// Flatten a single array argument, like real wpdb.
		if ( 1 === count( $args ) && is_array( $args[0] ) ) {
			$args = $args[0];
		}
		$index = 0;
		return preg_replace_callback(
			'/%([sidf%])/',
			static function ( $m ) use ( $args, &$index ) {
				if ( '%' === $m[1] ) {
					return '%';
				}
				$arg = isset( $args[ $index ] ) ? $args[ $index ] : '';
				$index++;
				if ( 'i' === $m[1] ) {
					return '`' . str_replace( '`', '', (string) $arg ) . '`';
				}
				if ( 'd' === $m[1] ) {
					return (string) (int) $arg;
				}
				if ( 'f' === $m[1] ) {
					return (string) (float) $arg;
				}
				return "'" . str_replace( "'", "''", (string) $arg ) . "'";
			},
			$query
		);
	}

	public function insert( $table, $data, $formats = null ) {
		// Rate-limit buckets have a unique bucket_key.
		if ( false !== strpos( $table, 'abss_rate_limits' ) && isset( $data['bucket_key'] ) ) {
			if ( $this->simulate_rate_insert_race ) {
				$this->simulate_rate_insert_race = false;
				$competing              = $data;
				$competing['hit_count'] = 5;
				$competing['id']        = $this->next_id++;
				$this->tables[ $table ][] = (object) $competing;
				return false;
			}
			foreach ( $this->rows( $table ) as $row ) {
				if ( isset( $row->bucket_key ) && $row->bucket_key === $data['bucket_key'] ) {
					return false;
				}
			}
		}
		// Batch C unique keys: replay user_id, credential
		// hash, challenge token hash.
		$unique_keys = array(
			'abss_totp_replay'          => 'user_id',
			'abss_webauthn_credentials' => 'credential_id_hash',
			'abss_webauthn_challenges'  => 'token_hash',
			'abss_central_nonces'      => 'nonce_hash',
		);
		foreach ( $unique_keys as $suffix => $key ) {
			if ( false !== strpos( $table, $suffix ) && isset( $data[ $key ] ) ) {
				if ( 'abss_totp_replay' === $suffix
					&& null !== $this->simulate_replay_insert_race_step ) {
					$competing              = $data;
					$competing['last_step'] = $this->simulate_replay_insert_race_step;
					$this->simulate_replay_insert_race_step = null;
					$this->tables[ $table ][] = (object) $competing;
					return false;
				}
				foreach ( $this->rows( $table ) as $row ) {
					if ( isset( $row->$key ) && (string) $row->$key === (string) $data[ $key ] ) {
						return false;
					}
				}
			}
		}
		if ( ! isset( $data['id'] ) ) {
			$data['id'] = $this->next_id++;
		}
		$this->insert_id = (int) $data['id'];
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

		if ( preg_match( "/credential_id_hash = '([^']*)'/", $query, $m ) ) {
			foreach ( $this->rows( $table ) as $row ) {
				if ( isset( $row->credential_id_hash ) && $row->credential_id_hash === $m[1] ) {
					return $row;
				}
			}
			return null;
		}
		if ( preg_match( "/token_hash = '([^']*)' AND purpose = '([^']*)'/", $query, $m ) ) {
			foreach ( $this->rows( $table ) as $row ) {
				if ( isset( $row->token_hash, $row->purpose )
					&& $row->token_hash === $m[1] && $row->purpose === $m[2] ) {
					return $row;
				}
			}
			return null;
		}
		if ( false !== strpos( $query, 'abss_central_sites' )
			&& preg_match( '/WHERE id = (\d+)/', $query, $m ) ) {
			foreach ( $this->rows( $table ) as $row ) {
				if ( isset( $row->id ) && (int) $row->id === (int) $m[1] ) {
					return $row;
				}
			}
			return null;
		}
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

		if ( false !== strpos( $query, 'information_schema.STATISTICS' ) ) {
			return $this->info_schema_pk_rows;
		}

		if ( false !== strpos( $query, 'information_schema' ) ) {
			return $this->info_schema_rows;
		}

		// Administrators: users joined to capabilities usermeta.
		if ( preg_match( "/meta_key = '([^']*capabilities)' AND m\.meta_value LIKE '([^']*)'/", $query, $m ) ) {
			$admin_ids = array();
			foreach ( $this->rows( $this->prefix . 'usermeta' ) as $meta ) {
				if ( isset( $meta->meta_key, $meta->meta_value )
					&& $meta->meta_key === $m[1]
					&& $this->like_match( $m[2], $meta->meta_value ) ) {
					$admin_ids[] = (int) $meta->user_id;
				}
			}
			$admins = array_values(
				array_filter(
					$this->rows( $this->prefix . 'users' ),
					static function ( $user ) use ( $admin_ids ) {
						return isset( $user->ID ) && in_array( (int) $user->ID, $admin_ids, true );
					}
				)
			);
			usort(
				$admins,
				static function ( $a, $b ) {
					return strcmp( (string) $a->user_login, (string) $b->user_login );
				}
			);
			if ( preg_match( '/LIMIT (\d+)/', $query, $limit ) ) {
				$admins = array_slice( $admins, 0, (int) $limit[1] );
			}
			return $admins;
		}

		$table = $this->table_from_query( $query );
		$rows  = $this->rows( $table );

		// Passkey credentials for one user.
		if ( false !== strpos( $query, 'abss_webauthn_credentials' )
			&& preg_match( '/WHERE user_id = (\d+)/', $query, $m ) ) {
			$rows = array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $m ) {
						return isset( $row->user_id ) && (int) $row->user_id === (int) $m[1];
					}
				)
			);
			usort(
				$rows,
				static function ( $a, $b ) {
					$by_time = (int) $a->created_at - (int) $b->created_at;
					return 0 !== $by_time ? $by_time : (int) $a->id - (int) $b->id;
				}
			);
			if ( preg_match( '/LIMIT (\d+)/', $query, $limit ) ) {
				$rows = array_slice( $rows, 0, (int) $limit[1] );
			}
			return $rows;
		}

		// Legacy usermeta last-step migration read.
		if ( preg_match( "/FROM `wp_usermeta` WHERE meta_key = '([^']*)'/", $query, $m ) ) {
			$rows = array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $m ) {
						return isset( $row->meta_key ) && $row->meta_key === $m[1];
					}
				)
			);
			if ( preg_match( '/LIMIT (\d+)/', $query, $limit ) ) {
				$rows = array_slice( $rows, 0, (int) $limit[1] );
			}
			return $rows;
		}

		// Rate-limit / coverage bucket counts by key.
		if ( false !== strpos( $query, 'abss_rate_limits' )
			&& preg_match( "/bucket_key IN \(([^)]*)\)/", $query, $m ) ) {
			preg_match_all( "/'([^']*)'/", $m[1], $key_matches );
			return array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $key_matches ) {
						return isset( $row->bucket_key ) && in_array( $row->bucket_key, $key_matches[1], true );
					}
				)
			);
		}

		$activity = $this->activity_filter( $query, $table );
		if ( null !== $activity && false === strpos( $query, 'GROUP BY' ) ) {
			$rows = $activity;
			if ( false !== strpos( $query, 'ORDER BY created_at DESC' ) ) {
				usort(
					$rows,
					static function ( $a, $b ) {
						$by_time = strcmp( $b->created_at, $a->created_at );
						return 0 !== $by_time ? $by_time : $b->id - $a->id;
					}
				);
			}
			if ( preg_match( '/LIMIT (\d+) OFFSET (\d+)/', $query, $limit ) ) {
				$rows = array_slice( $rows, (int) $limit[2], (int) $limit[1] );
			} elseif ( preg_match( '/LIMIT (\d+)/', $query, $limit ) ) {
				$rows = array_slice( $rows, 0, (int) $limit[1] );
			}
			return $rows;
		}

		if ( false !== strpos( $query, 'GROUP BY event_type' )
			&& preg_match( "/event_type IN \(([^)]*)\) AND created_at >= '([^']*)'/", $query, $m ) ) {
			preg_match_all( "/'([^']*)'/", $m[1], $type_matches );
			$wanted = $type_matches[1];
			$totals = array();
			foreach ( $rows as $row ) {
				if ( isset( $row->event_type, $row->created_at )
					&& in_array( $row->event_type, $wanted, true )
					&& $row->created_at >= $m[2] ) {
					$totals[ $row->event_type ] = isset( $totals[ $row->event_type ] )
						? $totals[ $row->event_type ] + 1 : 1;
				}
			}
			$grouped = array();
			foreach ( $totals as $type => $total ) {
				$grouped[] = (object) array(
					'event_type' => $type,
					'total'      => (string) $total,
				);
			}
			return $grouped;
		}

		// Correlation fetch: event_type IN (...) within a time window.
		if ( false === strpos( $query, 'GROUP BY' )
			&& preg_match( "/event_type IN \(([^)]*)\) AND created_at >= '([^']*)' AND created_at <= '([^']*)'/", $query, $m ) ) {
			preg_match_all( "/'([^']*)'/", $m[1], $type_matches );
			$wanted = $type_matches[1];
			$rows   = array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $wanted, $m ) {
						return isset( $row->event_type, $row->created_at )
							&& in_array( $row->event_type, $wanted, true )
							&& $row->created_at >= $m[2]
							&& $row->created_at <= $m[3];
					}
				)
			);
			usort(
				$rows,
				static function ( $a, $b ) {
					$by_time = strcmp( $b->created_at, $a->created_at );
					return 0 !== $by_time ? $by_time : $b->id - $a->id;
				}
			);
			if ( preg_match( '/LIMIT (\d+)/', $query, $limit ) ) {
				$rows = array_slice( $rows, 0, (int) $limit[1] );
			}
			return $rows;
		}

		$core = $this->core_filter( $query, $table );
		if ( null !== $core ) {
			$rows = $core;
		}

		if ( false !== strpos( $query, 'LENGTH(option_value) AS size_bytes' ) ) {
			$rows = $this->core_filter( $query, $table );
			foreach ( $rows as $row ) {
				$row->size_bytes = strlen( (string) $row->option_value );
			}
			usort(
				$rows,
				static function ( $a, $b ) {
					return $b->size_bytes - $a->size_bytes;
				}
			);
			return array_slice( $rows, 0, 10 );
		}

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

		// Duplicate user emails subquery.
		if ( false !== strpos( $query, 'dup_emails' ) ) {
			$seen = array();
			$dup  = array();
			foreach ( $this->rows( $this->prefix . 'users' ) as $user ) {
				if ( ! isset( $user->user_email ) || '' === $user->user_email ) {
					continue;
				}
				$email = strtolower( (string) $user->user_email );
				if ( isset( $seen[ $email ] ) ) {
					$dup[ $email ] = true;
				}
				$seen[ $email ] = true;
			}
			return (string) count( $dup );
		}

		$table = $this->table_from_query( $query );
		$rows  = $this->rows( $table );

		// Passkey credential count for one user.
		if ( false !== strpos( $query, 'abss_webauthn_credentials' )
			&& preg_match( '/WHERE user_id = (\d+)/', $query, $m ) ) {
			$count = 0;
			foreach ( $rows as $row ) {
				if ( isset( $row->user_id ) && (int) $row->user_id === (int) $m[1] ) {
					$count++;
				}
			}
			return (string) $count;
		}

		// Rate-limit bucket count read-back.
		if ( preg_match( "/SELECT hit_count FROM `[^`]+` WHERE bucket_key = '([^']*)'/", $query, $m ) ) {
			foreach ( $rows as $row ) {
				if ( isset( $row->bucket_key ) && $row->bucket_key === $m[1] ) {
					return (string) $row->hit_count;
				}
			}
			return null;
		}

		if ( false !== strpos( $query, 'SUM(LENGTH(option_value))' ) ) {
			$total = 0;
			foreach ( $this->core_filter( $query, $table ) as $row ) {
				$total += strlen( (string) $row->option_value );
			}
			return (string) $total;
		}

		$activity = $this->activity_filter( $query, $table );
		if ( null !== $activity ) {
			return (string) count( $activity );
		}

		$core = $this->core_filter( $query, $table );
		if ( null !== $core ) {
			return (string) count( $core );
		}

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

		// Malware scan lock CAS: UPDATE options SET option_value
		// WHERE option_name AND option_value = previous. Backed by
		// the same store as the get/add/update_option stubs.
		if ( preg_match( "/UPDATE `wp_options` SET option_value = '((?:[^']|'')*)' WHERE option_name = '([^']*)' AND option_value = '((?:[^']|'')*)'/", $query, $m ) ) {
			$name = $m[2];
			if ( isset( $GLOBALS['abss_test_options'][ $name ] )
				&& serialize( $GLOBALS['abss_test_options'][ $name ] ) === str_replace( "''", "'", $m[3] ) ) {
				$GLOBALS['abss_test_options'][ $name ] = unserialize( str_replace( "''", "'", $m[1] ), array( 'allowed_classes' => false ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- Test fake only.
				return 1;
			}
			return 0;
		}

		// Malware scan lock conditional delete.
		if ( preg_match( "/DELETE FROM `wp_options` WHERE option_name = '([^']*)' AND option_value = '((?:[^']|'')*)'/", $query, $m ) ) {
			$name = $m[1];
			if ( isset( $GLOBALS['abss_test_options'][ $name ] )
				&& serialize( $GLOBALS['abss_test_options'][ $name ] ) === str_replace( "''", "'", $m[2] ) ) {
				unset( $GLOBALS['abss_test_options'][ $name ] );
				return 1;
			}
			return 0;
		}

		// Atomic rate-limit / coverage delta add.
		if ( preg_match( "/UPDATE `([a-z0-9_]+)` SET hit_count = hit_count \+ (\d+), updated_at = (\d+) WHERE bucket_key = '([^']*)'/", $query, $m ) ) {
			foreach ( $this->rows( $m[1] ) as $row ) {
				if ( isset( $row->bucket_key ) && $row->bucket_key === $m[4] ) {
					$row->hit_count  = (int) $row->hit_count + (int) $m[2];
					$row->updated_at = (int) $m[3];
					return 1;
				}
			}
			return 0;
		}

		// Bounded rate-limit cleanup delete by bucket key.
		if ( preg_match( "/DELETE FROM `([a-z0-9_]+)` WHERE bucket_key IN \(([^)]*)\)/", $query, $m ) ) {
			preg_match_all( "/'([^']*)'/", $m[2], $key_matches );
			$before = count( $this->rows( $m[1] ) );
			$this->tables[ $m[1] ] = array_values(
				array_filter(
					$this->rows( $m[1] ),
					static function ( $row ) use ( $key_matches ) {
						return ! isset( $row->bucket_key ) || ! in_array( $row->bucket_key, $key_matches[1], true );
					}
				)
			);
			return $before - count( $this->tables[ $m[1] ] );
		}

		if ( preg_match( "/DELETE FROM `([a-z0-9_]+)` WHERE `([a-z0-9_]+)` IN \(([0-9,]+)\)/i", $query, $m ) ) {
			$ids    = array_map( 'intval', explode( ',', $m[3] ) );
			$before = count( $this->rows( $m[1] ) );
			$this->tables[ $m[1] ] = array_values(
				array_filter(
					$this->rows( $m[1] ),
					static function ( $row ) use ( $m, $ids ) {
						return ! in_array( (int) $row->{$m[2]}, $ids, true );
					}
				)
			);
			return $before - count( $this->tables[ $m[1] ] );
		}

		// Atomic login-attempt increment (single UPDATE with CASE).
		// Simulates MySQL left-to-right assignment semantics:
		// locked_until is assigned FIRST from pre-update attempts,
		// then attempts, then created_at (window start). If
		// production code reverts the order, this pattern stops
		// matching and counting breaks loudly.
		if ( preg_match( "/UPDATE `([a-z0-9_]+)` SET locked_until = CASE WHEN \(CASE WHEN created_at < '([^']*)' THEN 1 ELSE attempts \+ 1 END\) >= (\d+) THEN '([^']*)' ELSE NULL END, attempts = CASE WHEN created_at < '[^']*' THEN 1 ELSE attempts \+ 1 END, created_at = CASE WHEN created_at < '[^']*' THEN '([^']*)' ELSE created_at END, last_attempt_at = '([^']*)' WHERE ip_address = '([^']*)' AND username = '([^']*)' AND \(locked_until IS NULL OR locked_until <= '([^']*)'\)/", $query, $m ) ) {
			foreach ( $this->rows( $m[1] ) as $row ) {
				if ( $row->ip_address === $m[7] && $row->username === $m[8]
					&& ( empty( $row->locked_until ) || $row->locked_until <= $m[9] ) ) {
					$expired              = $row->created_at < $m[2];
					$new_attempts         = $expired ? 1 : (int) $row->attempts + 1;
					$row->locked_until    = $new_attempts >= (int) $m[3] ? $m[4] : null;
					$row->attempts        = $new_attempts;
					if ( $expired ) {
						$row->created_at = $m[5];
					}
					$row->last_attempt_at = $m[6];
					return 1;
				}
			}
			return 0;
		}

		// Recovery-code compare-and-swap on usermeta.
		if ( preg_match( "/UPDATE `wp_usermeta` SET meta_value = '(.+?)' WHERE user_id = (\d+) AND meta_key = '([^']*)' AND meta_value = '(.+)'$/s", $query, $m ) ) {
			$user_id = (int) $m[2];
			$current = $GLOBALS['abss_test_user_meta'][ $user_id ][ $m[3] ] ?? null;
			if ( is_array( $current ) && serialize( array_values( $current ) ) === $m[4] ) {
				$GLOBALS['abss_test_user_meta'][ $user_id ][ $m[3] ] = unserialize( $m[1], array( 'allowed_classes' => false ) );
				return 1;
			}
			return 0;
		}

		// Atomic TOTP last-step claim on usermeta: UPDATE ... WHERE
		// (meta_value + 0) < step. Backed by the same store as the
		// get/update_user_meta stubs so tests see one truth.
		if ( preg_match( "/UPDATE `wp_usermeta` SET meta_value = '(\d+)' WHERE user_id = (\d+) AND meta_key = '([^']*)' AND \(meta_value \+ 0\) < (\d+)/", $query, $m ) ) {
			$user_id = (int) $m[2];
			if ( isset( $GLOBALS['abss_test_user_meta'][ $user_id ][ $m[3] ] )
				&& (int) $GLOBALS['abss_test_user_meta'][ $user_id ][ $m[3] ] < (int) $m[4] ) {
				$GLOBALS['abss_test_user_meta'][ $user_id ][ $m[3] ] = (int) $m[1];
				return 1;
			}
			return 0;
		}

		// TOTP last-step first claim: INSERT ... SELECT WHERE NOT EXISTS.
		if ( preg_match( "/INSERT INTO `wp_usermeta` \(user_id, meta_key, meta_value\) SELECT (\d+), '([^']*)', '(\d+)' WHERE NOT EXISTS/", $query, $m ) ) {
			$user_id = (int) $m[1];
			if ( ! isset( $GLOBALS['abss_test_user_meta'][ $user_id ][ $m[2] ] ) ) {
				$GLOBALS['abss_test_user_meta'][ $user_id ][ $m[2] ] = (int) $m[3];
				return 1;
			}
			return 0;
		}

		// Atomic TOTP replay claim on the dedicated table.
		if ( preg_match( "/UPDATE `([a-z0-9_]+)` SET last_step = (\d+), updated_at = (\d+) WHERE user_id = (\d+) AND last_step < (\d+)/", $query, $m ) ) {
			if ( $this->simulate_replay_error ) {
				return false;
			}
			foreach ( $this->rows( $m[1] ) as $row ) {
				if ( (int) $row->user_id === (int) $m[4]
					&& (int) $row->last_step < (int) $m[5] ) {
					$row->last_step  = (int) $m[2];
					$row->updated_at = (int) $m[3];
					return 1;
				}
			}
			return 0;
		}

		// Atomic WebAuthn challenge/token consume.
		if ( preg_match( "/UPDATE `([a-z0-9_]+)` SET consumed = 1 WHERE token_hash = '([^']*)' AND purpose = '([^']*)'(?: AND user_id = (\d+))? AND consumed = 0 AND expires_at >= (\d+)/", $query, $m ) ) {
			foreach ( $this->rows( $m[1] ) as $row ) {
				if ( $row->token_hash === $m[2] && $row->purpose === $m[3]
					&& ( '' === $m[4] || (int) $row->user_id === (int) $m[4] )
					&& 0 === (int) $row->consumed
					&& (int) $row->expires_at >= (int) $m[5] ) {
					$row->consumed = 1;
					return 1;
				}
			}
			return 0;
		}

		// Sign-count guarded update (clone detection).
		if ( preg_match( "/UPDATE `([a-z0-9_]+)` SET sign_count = (\d+), last_used_at = (\d+) WHERE id = (\d+) AND sign_count < (\d+)/", $query, $m ) ) {
			foreach ( $this->rows( $m[1] ) as $row ) {
				if ( (int) $row->id === (int) $m[4]
					&& (int) $row->sign_count < (int) $m[5] ) {
					$row->sign_count   = (int) $m[2];
					$row->last_used_at = (int) $m[3];
					return 1;
				}
			}
			return 0;
		}

		// Last-used touch for zero-counter authenticators.
		if ( preg_match( "/UPDATE `([a-z0-9_]+)` SET last_used_at = (\d+) WHERE id = (\d+)$/", $query, $m ) ) {
			foreach ( $this->rows( $m[1] ) as $row ) {
				if ( (int) $row->id === (int) $m[3] ) {
					$row->last_used_at = (int) $m[2];
					return 1;
				}
			}
			return 0;
		}

		// Bounded expired-challenge cleanup.
		if ( preg_match( "/DELETE FROM `([a-z0-9_]+)` WHERE expires_at < (\d+) LIMIT (\d+)/", $query, $m ) ) {
			$kept    = array();
			$deleted = 0;
			foreach ( $this->rows( $m[1] ) as $row ) {
				if ( isset( $row->expires_at ) && (int) $row->expires_at < (int) $m[2]
					&& $deleted < (int) $m[3] ) {
					$deleted++;
					continue;
				}
				$kept[] = $row;
			}
			$this->tables[ $m[1] ] = $kept;
			return $deleted;
		}

		// Central nonce expiry cleanup (no LIMIT: portable).
		if ( preg_match( "/DELETE FROM `([a-z0-9_]+)` WHERE expires_at < (\d+)$/", $query, $m ) ) {
			$before = count( $this->rows( $m[1] ) );
			$this->tables[ $m[1] ] = array_values(
				array_filter(
					$this->rows( $m[1] ),
					static function ( $row ) use ( $m ) {
						return ! isset( $row->expires_at ) || (int) $row->expires_at >= (int) $m[2];
					}
				)
			);
			return $before - count( $this->tables[ $m[1] ] );
		}

		// Central site removal by id.
		if ( false !== strpos( $query, 'abss_central_sites' )
			&& preg_match( "/DELETE FROM `([a-z0-9_]+)` WHERE id = (\d+)$/", $query, $m ) ) {
			$before = count( $this->rows( $m[1] ) );
			$this->tables[ $m[1] ] = array_values(
				array_filter(
					$this->rows( $m[1] ),
					static function ( $row ) use ( $m ) {
						return ! isset( $row->id ) || (int) $row->id !== (int) $m[2];
					}
				)
			);
			return $before - count( $this->tables[ $m[1] ] );
		}

		// Options LIKE delete (uninstall transient cleanup).
		if ( preg_match( "/DELETE FROM `([a-z0-9_]+)` WHERE option_name LIKE '([^']*)'/", $query, $m ) ) {
			$before = count( $this->rows( $m[1] ) );
			$this->tables[ $m[1] ] = array_values(
				array_filter(
					$this->rows( $m[1] ),
					function ( $row ) use ( $m ) {
						return ! $this->like_match( $m[2], $row->option_name );
					}
				)
			);
			return $before - count( $this->tables[ $m[1] ] );
		}

		// Cap eviction: oldest failed-login rows first.
		if ( preg_match( "/DELETE FROM `[^`]+` WHERE event_type = 'failed_login' ORDER BY created_at ASC, id ASC LIMIT (\d+)/", $query, $m ) ) {
			$rows = $this->rows( $table );
			usort(
				$rows,
				static function ( $a, $b ) {
					$by_time = strcmp( $a->created_at, $b->created_at );
					return 0 !== $by_time ? $by_time : $a->id - $b->id;
				}
			);
			$remove_ids = array();
			foreach ( $rows as $row ) {
				if ( 'failed_login' === $row->event_type && count( $remove_ids ) < (int) $m[1] ) {
					$remove_ids[] = $row->id;
				}
			}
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


	public function get_col( $query ) {
		$this->queries[] = $query;
		$table = $this->table_from_query( $query );

		// Expired rate-limit buckets, bounded.
		if ( preg_match( "/SELECT bucket_key FROM `[^`]+` WHERE expires_at < (\d+) ORDER BY expires_at ASC LIMIT (\d+)/", $query, $m ) ) {
			$rows = array_values(
				array_filter(
					$this->rows( $table ),
					static function ( $row ) use ( $m ) {
						return isset( $row->expires_at ) && (int) $row->expires_at < (int) $m[1];
					}
				)
			);
			usort(
				$rows,
				static function ( $a, $b ) {
					return (int) $a->expires_at - (int) $b->expires_at;
				}
			);
			return array_map(
				static function ( $row ) {
					return $row->bucket_key;
				},
				array_slice( $rows, 0, (int) $m[2] )
			);
		}

		$rows  = $this->core_filter( $query, $table );
		if ( null === $rows ) {
			$rows = $this->rows( $table );
		}
		if ( preg_match( '/LIMIT (\d+)/', $query, $m ) ) {
			$rows = array_slice( $rows, 0, (int) $m[1] );
		}
		$column = 'ID';
		if ( preg_match( '/SELECT (?:meta\.)?`?([a-zA-Z_]+)`? FROM/', $query, $m ) ) {
			$column = $m[1];
		}
		return array_map(
			static function ( $row ) use ( $column ) {
				return $row->$column;
			},
			$rows
		);
	}

	/**
	 * Evaluate the plugin's core-table query shapes against seeded
	 * rows. Returns filtered rows, or null if not a core shape.
	 */
	// Activity-log predicates: event_type IN/=, ip_address =,
	// user_login LIKE, created_at >=/<=. Returns filtered rows
	// or null when the query is not an activity-log query.
	private function activity_filter( $query, $table ) {
		if ( false === strpos( (string) $table, 'abss_activity_log' ) ) {
			return null;
		}
		$rows = $this->rows( $table );
		if ( preg_match( "/event_type IN \(([^)]*)\)/", $query, $m ) ) {
			preg_match_all( "/'([^']*)'/", $m[1], $type_matches );
			$wanted = $type_matches[1];
			$rows   = array_filter(
				$rows,
				static function ( $row ) use ( $wanted ) {
					return isset( $row->event_type ) && in_array( $row->event_type, $wanted, true );
				}
			);
		} elseif ( preg_match( "/event_type = '([^']*)'/", $query, $m ) ) {
			$rows = array_filter(
				$rows,
				static function ( $row ) use ( $m ) {
					return isset( $row->event_type ) && $row->event_type === $m[1];
				}
			);
		}
		if ( preg_match( "/ip_address = '([^']*)'/", $query, $m ) ) {
			$rows = array_filter(
				$rows,
				static function ( $row ) use ( $m ) {
					return isset( $row->ip_address ) && $row->ip_address === $m[1];
				}
			);
		}
		if ( preg_match( "/user_login LIKE '([^']*)'/", $query, $m ) ) {
			$pattern = $m[1];
			$rows    = array_filter(
				$rows,
				function ( $row ) use ( $pattern ) {
					return isset( $row->user_login ) && $this->like_match( $pattern, $row->user_login );
				}
			);
		}
		if ( preg_match( "/created_at >= '([^']*)'/", $query, $m ) ) {
			$rows = array_filter(
				$rows,
				static function ( $row ) use ( $m ) {
					return isset( $row->created_at ) && $row->created_at >= $m[1];
				}
			);
		}
		if ( preg_match( "/created_at <= '([^']*)'/", $query, $m ) ) {
			$rows = array_filter(
				$rows,
				static function ( $row ) use ( $m ) {
					return isset( $row->created_at ) && $row->created_at <= $m[1];
				}
			);
		}
		return array_values( $rows );
	}

	private function core_filter( $query, $table ) {
		$rows = $this->rows( $table );

		// Orphan LEFT JOIN.
		if ( preg_match( "/FROM `([a-z0-9_]+)` AS meta LEFT JOIN `([a-z0-9_]+)` AS parent ON parent\.`([a-zA-Z_]+)` = meta\.`([a-zA-Z_]+)` WHERE parent\.`[a-zA-Z_]+` IS NULL/", $query, $m ) ) {
			$parent_ids = array();
			foreach ( $this->rows( $m[2] ) as $parent ) {
				$parent_ids[] = (int) $parent->{$m[3]};
			}
			$excluded_patterns = array();
			if ( preg_match_all( "/meta\.meta_key NOT LIKE '([^']*)'/", $query, $not_like ) ) {
				$excluded_patterns = $not_like[1];
			}
			return array_values(
				array_filter(
					$rows,
					function ( $row ) use ( $m, $parent_ids, $excluded_patterns ) {
						if ( in_array( (int) $row->{$m[4]}, $parent_ids, true ) ) {
							return false;
						}
						foreach ( $excluded_patterns as $pattern ) {
							if ( isset( $row->meta_key ) && $this->like_match( $pattern, $row->meta_key ) ) {
								return false;
							}
						}
						return true;
					}
				)
			);
		}

		// Autoload IN (...).
		if ( preg_match( "/autoload IN \(([^)]+)\)/", $query, $m ) ) {
			preg_match_all( "/'([^']*)'/", $m[1], $values );
			return array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $values ) {
						return in_array( $row->autoload, $values[1], true );
					}
				)
			);
		}

		// Expired transients.
		if ( preg_match( "/option_name LIKE '([^']*)' OR option_name LIKE '([^']*)'\) AND \(option_value \+ 0\) < (\d+)/", $query, $m ) ) {
			return array_values(
				array_filter(
					$rows,
					function ( $row ) use ( $m ) {
						return ( $this->like_match( $m[1], $row->option_name ) || $this->like_match( $m[2], $row->option_name ) )
							&& (int) $row->option_value < (int) $m[3];
					}
				)
			);
		}

		// Old auto-drafts.
		if ( preg_match( "/post_status = 'auto-draft'(?: AND post_type IN \(([^)]*)\))? AND post_date_gmt < '([^']*)'/", $query, $m ) ) {
			$types = array();
			if ( ! empty( $m[1] ) ) {
				preg_match_all( "/'([^']*)'/", $m[1], $type_matches );
				$types = $type_matches[1];
			}
			return array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $m, $types ) {
						return 'auto-draft' === $row->post_status
							&& ( empty( $types ) || in_array( $row->post_type, $types, true ) )
							&& $row->post_date_gmt < $m[2];
					}
				)
			);
		}

		// Serialized-object option candidates.
		if ( preg_match( "/option_value LIKE '([^']*)' AND option_name NOT LIKE '([^']*)' AND option_name NOT LIKE '([^']*)'/", $query, $m ) ) {
			return array_values(
				array_filter(
					$rows,
					function ( $row ) use ( $m ) {
						return $this->like_match( $m[1], $row->option_value )
							&& ! $this->like_match( $m[2], $row->option_name )
							&& ! $this->like_match( $m[3], $row->option_name );
					}
				)
			);
		}

		// meta_key LIKE.
		if ( preg_match( "/meta_key LIKE '([^']*)'/", $query, $m ) ) {
			return array_values(
				array_filter(
					$rows,
					function ( $row ) use ( $m ) {
						return $this->like_match( $m[1], $row->meta_key );
					}
				)
			);
		}

		// Simple column = 'value' on core tables.
		if ( preg_match( "/WHERE `?(post_type|post_status|comment_approved)`? = '([^']*)'/", $query, $m ) ) {
			return array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $m ) {
						return isset( $row->{$m[1]} ) && $row->{$m[1]} === $m[2];
					}
				)
			);
		}

		return null;
	}

	private function like_match( $pattern, $value ) {
		$regex = '';
		$chars = str_split( $pattern );
		for ( $i = 0; $i < count( $chars ); $i++ ) {
			if ( '\\' === $chars[ $i ] && isset( $chars[ $i + 1 ] ) ) {
				$regex .= preg_quote( $chars[ $i + 1 ], '/' );
				$i++;
			} elseif ( '%' === $chars[ $i ] ) {
				$regex .= '.*';
			} elseif ( '_' === $chars[ $i ] ) {
				$regex .= '.';
			} else {
				$regex .= preg_quote( $chars[ $i ], '/' );
			}
		}
		return 1 === preg_match( '/^' . $regex . '$/s', (string) $value );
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
		if ( preg_match( '/(?:FROM|TABLE IF EXISTS|UPDATE) `?([a-z0-9_]+)`?/i', $query, $m ) ) {
			return $m[1];
		}
		return '';
	}
}
