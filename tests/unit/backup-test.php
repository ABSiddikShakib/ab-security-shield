<?php
/**
 * Standalone test: backup / restore.
 * Run: php tests/unit/backup-test.php
 */

error_reporting( E_ALL );

define( 'ABSPATH', '/tmp/' );
if ( ! defined( 'ARRAY_N' ) ) {
	define( 'ARRAY_N', 'ARRAY_N' );
}
if ( ! defined( 'ARRAY_A' ) ) {
	define( 'ARRAY_A', 'ARRAY_A' );
}
if ( ! defined( 'WEEK_IN_SECONDS' ) ) {
	define( 'WEEK_IN_SECONDS', 604800 );
}
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

$GLOBALS['abss_test_is_multisite'] = false;
if ( ! function_exists( 'is_multisite' ) ) {
	function is_multisite() {
		return ! empty( $GLOBALS['abss_test_is_multisite'] );
	}
}

require __DIR__ . '/wp-stubs.php';
require __DIR__ . '/wp-admin-stubs.php';
require __DIR__ . '/fake-wpdb.php';
$GLOBALS['wpdb'] = new ABSS_Fake_WPDB();

if ( ! function_exists( 'size_format' ) ) {
	function size_format( $bytes ) {
		return number_format( (float) $bytes ) . ' B';
	}
}
if ( ! function_exists( 'home_url' ) ) {
	function home_url( $path = '' ) {
		return 'https://example.test' . $path;
	}
}

$failures = 0;
function check( $label, $condition ) {
	global $failures;
	if ( $condition ) {
		echo "PASS  {$label}\n";
	} else {
		$failures++;
		echo "FAIL  {$label}\n";
	}
}

/**
 * In-memory $wpdb stand-in implementing just the SQL the
 * backup manager issues: SHOW FULL TABLES, SHOW CREATE
 * TABLE, SHOW TABLE STATUS, SELECT ... LIMIT/OFFSET, and
 * DROP/CREATE/INSERT/SET execution for restore.
 */
class ABSS_Backup_Fake_DB {
	public $prefix = 'wp_';
	public $base_prefix = 'wp_';
	public $last_error = '';
	public $tables = array(); // name => array{create:string, rows:array<int,array<string,mixed>>}
	public $executed = array();

	public function esc_like( $text ) {
		return addcslashes( $text, '_%\\' );
	}

	public function prepare( $query, ...$args ) {
		foreach ( $args as $arg ) {
			$query = preg_replace_callback(
				'/%[ids]/',
				static function ( $m ) use ( $arg ) {
					if ( '%i' === $m[0] ) {
						return '`' . str_replace( '`', '', (string) $arg ) . '`';
					}
					if ( '%d' === $m[0] ) {
						return (string) (int) $arg;
					}
					return "'" . str_replace( "'", "\\'", (string) $arg ) . "'";
				},
				$query,
				1
			);
		}
		return $query;
	}

	public function get_results( $query, $output = null ) {
		$this->last_error = '';
		if ( 'SHOW FULL TABLES' === $query ) {
			$rows = array();
			foreach ( array_keys( $this->tables ) as $name ) {
				$rows[] = array( $name, 'BASE TABLE' );
			}
			return $rows;
		}
		if ( 'SHOW TABLE STATUS' === $query ) {
			$rows = array();
			foreach ( $this->tables as $name => $table ) {
				$rows[] = array(
					'Name'         => $name,
					'Data_length'  => 1024 * max( 1, count( $table['rows'] ) ),
					'Index_length' => 0,
				);
			}
			return $rows;
		}
		if ( 1 === preg_match( '/^SELECT \* FROM `([A-Za-z0-9_]+)` LIMIT (\d+) OFFSET (\d+)$/', $query, $m ) ) {
			if ( ! isset( $this->tables[ $m[1] ] ) ) {
				$this->last_error = 'table missing';
				return null;
			}
			return array_slice( $this->tables[ $m[1] ]['rows'], (int) $m[3], (int) $m[2] );
		}
		$this->last_error = 'unsupported query: ' . $query;
		return null;
	}

	public function get_col( $query ) {
		return 'SHOW TABLES' === $query ? array_keys( $this->tables ) : array();
	}

	public function get_row( $query, $output = null ) {
		if ( 1 === preg_match( '/^SHOW CREATE TABLE `([A-Za-z0-9_]+)`$/', $query, $m )
			&& isset( $this->tables[ $m[1] ] ) ) {
			return array( $m[1], $this->tables[ $m[1] ]['create'] );
		}
		$this->last_error = 'no create';
		return null;
	}

	public function query( $query ) {
		$this->last_error = '';
		$this->executed[] = $query;
		$sql = trim( $query );
		if ( 1 === preg_match( '/^SET /i', $sql ) ) {
			return true;
		}
		if ( 1 === preg_match( '/^DROP TABLE IF EXISTS `([A-Za-z0-9_]+)`$/i', $sql, $m ) ) {
			unset( $this->tables[ $m[1] ] );
			return true;
		}
		if ( 1 === preg_match( '/^CREATE TABLE `([A-Za-z0-9_]+)`/i', $sql, $m ) ) {
			$this->tables[ $m[1] ] = array(
				'create' => $sql,
				'rows'   => array(),
			);
			return true;
		}
		if ( 1 === preg_match( '/^INSERT INTO `([A-Za-z0-9_]+)` \(([^)]*)\) VALUES (.*)$/is', $sql, $m ) ) {
			if ( ! isset( $this->tables[ $m[1] ] ) ) {
				$this->last_error = 'insert into missing table';
				return false;
			}
			$columns = array_map(
				static function ( $c ) {
					return trim( $c, " \t`" );
				},
				explode( ',', $m[2] )
			);
			foreach ( self::parse_tuples( $m[3] ) as $values ) {
				$row = array();
				foreach ( $columns as $i => $column ) {
					$row[ $column ] = isset( $values[ $i ] ) ? $values[ $i ] : null;
				}
				$this->tables[ $m[1] ]['rows'][] = $row;
			}
			return true;
		}
		$this->last_error = 'unsupported statement';
		return false;
	}

	/**
	 * Parse "(v,v),(v,v)" with MySQL string escapes.
	 *
	 * @param string $text Values text.
	 * @return array<int,array<int,mixed>>
	 */
	private static function parse_tuples( $text ) {
		$tuples = array();
		$i      = 0;
		$len    = strlen( $text );
		while ( $i < $len ) {
			if ( '(' !== $text[ $i ] ) {
				$i++;
				continue;
			}
			$i++;
			$values = array();
			while ( $i < $len && ')' !== $text[ $i ] ) {
				if ( ',' === $text[ $i ] || ' ' === $text[ $i ] ) {
					$i++;
					continue;
				}
				if ( "'" === $text[ $i ] ) {
					$i++;
					$value = '';
					while ( $i < $len ) {
						if ( '\\' === $text[ $i ] && $i + 1 < $len ) {
							$esc    = $text[ $i + 1 ];
							$value .= 'n' === $esc ? "\n" : ( 'r' === $esc ? "\r" : ( '0' === $esc ? "\0" : ( 'Z' === $esc ? "\x1A" : $esc ) ) );
							$i     += 2;
							continue;
						}
						if ( "'" === $text[ $i ] ) {
							$i++;
							break;
						}
						$value .= $text[ $i ];
						$i++;
					}
					$values[] = $value;
				} elseif ( 'X' === $text[ $i ] && "'" === $text[ $i + 1 ] ) {
					$end      = strpos( $text, "'", $i + 2 );
					$values[] = hex2bin( substr( $text, $i + 2, $end - $i - 2 ) );
					$i        = $end + 1;
				} elseif ( 0 === substr_compare( $text, 'NULL', $i, 4 ) ) {
					$values[] = null;
					$i       += 4;
				} else {
					$start = $i;
					while ( $i < $len && ',' !== $text[ $i ] && ')' !== $text[ $i ] ) {
						$i++;
					}
					$values[] = trim( substr( $text, $start, $i - $start ) );
				}
			}
			$i++; // Closing paren.
			$tuples[] = $values;
		}
		return $tuples;
	}
}

require dirname( __DIR__, 2 ) . '/ab-security-shield.php';
foreach ( $GLOBALS['abss_test_hooks']['plugins_loaded'] as $callback ) {
	$callback();
}

use ABSecurityShield\BackupManager;
use ABSecurityShield\Settings;
use ABSecurityShield\VulnerableAutoUpdate;

Settings::ensure_defaults();

// Defaults + sanitisation.
check( 'schedule off by default', 'off' === Settings::get( 'backup_schedule' ) );
check( 'retention default 5', 5 === Settings::get( 'backup_retention' ) );
check( 'pre-update backup on by default', true === Settings::get( 'backup_before_auto_update' ) );
$sanitised = Settings::sanitize(
	array_merge(
		Settings::defaults(),
		array(
			'backup_schedule'     => 'hourly',
			'backup_default_type' => 'everything',
			'backup_retention'    => 999,
			'backup_max_file_mb'  => 0,
		)
	)
);
check( 'schedule enum enforced', 'off' === $sanitised['backup_schedule'] );
check( 'type enum enforced', 'full' === $sanitised['backup_default_type'] );
check( 'retention clamped', 50 === $sanitised['backup_retention'] );
check( 'file cap clamped', 1 === $sanitised['backup_max_file_mb'] );

// SQL value escaping + statement splitting/validation.
check( 'sql null', 'NULL' === BackupManager::sql_value( null ) );
check( 'sql quote escaped', "'o\\'clock'" === BackupManager::sql_value( "o'clock" ) );
check( 'sql binary hex', "X'00ff'" === BackupManager::sql_value( "\x00\xff" ) );
$statements = BackupManager::split_sql_statements(
	"-- comment; with semicolon\nSET FOREIGN_KEY_CHECKS=0;\nINSERT INTO `wp_posts` (`a`) VALUES ('x;y'),('z\\'q');\nDROP TABLE IF EXISTS `wp_posts`;"
);
check( 'splitter respects strings/comments', 3 === count( $statements ) );
$allowed = array( 'wp_posts' => 0 );
check( 'insert allowed', true === BackupManager::validate_sql_statement( "INSERT INTO `wp_posts` (`a`) VALUES ('x')", $allowed ) );
check( 'undeclared table rejected', true !== BackupManager::validate_sql_statement( "INSERT INTO `wp_users` (`a`) VALUES ('x')", $allowed ) );
check( 'grant rejected', true !== BackupManager::validate_sql_statement( "GRANT ALL ON *.* TO 'x'@'%'", $allowed ) );
check( 'outfile rejected', true !== BackupManager::validate_sql_statement( "SELECT * INTO OUTFILE '/tmp/x'", $allowed ) );
check( 'create with select rejected', true !== BackupManager::validate_sql_statement( 'CREATE TABLE `wp_posts` AS SELECT * FROM wp_users', $allowed ) );
check( 'set whitelist', true === BackupManager::validate_sql_statement( 'SET FOREIGN_KEY_CHECKS=0', $allowed )
	&& true !== BackupManager::validate_sql_statement( 'SET GLOBAL general_log=1', $allowed ) );

// Entry allowlist.
check( 'entry manifest ok', BackupManager::is_allowed_entry( 'manifest.json' ) );
check( 'entry file ok', BackupManager::is_allowed_entry( 'files/plugins/akismet/akismet.php' ) );
check( 'entry traversal rejected', ! BackupManager::is_allowed_entry( 'files/plugins/../../wp-config.php' ) );
check( 'entry wp-config rejected', ! BackupManager::is_allowed_entry( 'wp-config.php' ) );
check( 'entry content-root php rejected', ! BackupManager::is_allowed_entry( 'files/evil.php' ) );
check( 'entry backup storage rejected', ! BackupManager::is_allowed_entry( 'files/uploads/abss-backups/x/backup.zip' ) );
check( 'entry absolute rejected', ! BackupManager::is_allowed_entry( '/etc/passwd' ) );

// Encryption round-trip + tamper + wrong passphrase.
$enc_dir = sys_get_temp_dir() . '/abss-backup-enc-' . getmypid() . '/';
mkdir( $enc_dir, 0777, true );
$plain = str_repeat( 'backup-bytes;', 200000 ); // > 1 chunk.
file_put_contents( $enc_dir . 'plain.bin', $plain );
check( 'encrypt ok', BackupManager::encrypt_file( $enc_dir . 'plain.bin', $enc_dir . 'enc.bin', 'correct horse battery' )['ok'] );
check( 'decrypt ok', BackupManager::decrypt_file( $enc_dir . 'enc.bin', $enc_dir . 'out.bin', 'correct horse battery' )['ok']
	&& $plain === file_get_contents( $enc_dir . 'out.bin' ) );
check( 'wrong passphrase rejected', ! BackupManager::decrypt_file( $enc_dir . 'enc.bin', $enc_dir . 'out2.bin', 'wrong passphrase here' )['ok']
	&& ! file_exists( $enc_dir . 'out2.bin' ) );
$tampered = file_get_contents( $enc_dir . 'enc.bin' );
$tampered[100] = chr( ord( $tampered[100] ) ^ 1 );
file_put_contents( $enc_dir . 'tampered.bin', $tampered );
check( 'tampered ciphertext rejected', ! BackupManager::decrypt_file( $enc_dir . 'tampered.bin', $enc_dir . 'out3.bin', 'correct horse battery' )['ok'] );

// Fake site tree + database.
$base = sys_get_temp_dir() . '/abss-backup-' . getmypid() . '/';
foreach ( array( 'wp-content/plugins/p1', 'wp-content/themes/t1', 'wp-content/uploads/2026', 'wp-content/mu-plugins', 'wp-content/cache' ) as $dir ) {
	mkdir( $base . $dir, 0777, true );
}
file_put_contents( $base . 'wp-config.php', "<?php // secrets, never backed up\n" );
file_put_contents( $base . 'wp-content/plugins/p1/p1.php', "<?php // plugin v1\n" );
file_put_contents( $base . 'wp-content/themes/t1/style.css', "/* theme */\n" );
file_put_contents( $base . 'wp-content/uploads/2026/photo.txt', "photo-bytes\n" );
file_put_contents( $base . 'wp-content/cache/cached.html', "cache\n" );
file_put_contents( $base . 'wp-content/uploads/big.bin', str_repeat( 'B', 2048 ) );
symlink( $base . 'wp-content/plugins/p1/p1.php', $base . 'wp-content/uploads/link.php' );

$db = new ABSS_Backup_Fake_DB();
$db->tables['wp_options'] = array(
	'create' => 'CREATE TABLE `wp_options` (`option_id` bigint NOT NULL, `option_name` varchar(191) NOT NULL, `option_value` longtext NOT NULL)',
	'rows'   => array(
		array( 'option_id' => '1', 'option_name' => 'siteurl', 'option_value' => 'https://example.test' ),
		array( 'option_id' => '2', 'option_name' => 'tricky', 'option_value' => "o'clock; -- \n newline" ),
		array( 'option_id' => '3', 'option_name' => 'binary', 'option_value' => "\x00\xff\x01" ),
		array( 'option_id' => '4', 'option_name' => 'nothing', 'option_value' => null ),
	),
);
$db->tables['wp_posts'] = array(
	'create' => 'CREATE TABLE `wp_posts` (`ID` bigint NOT NULL, `post_title` text NOT NULL)',
	'rows'   => array(
		array( 'ID' => '1', 'post_title' => 'Hello' ),
	),
);
$db->tables['other_app'] = array(
	'create' => 'CREATE TABLE `other_app` (`id` int NOT NULL)',
	'rows'   => array( array( 'id' => '9' ) ),
);

$now     = strtotime( '2026-12-14 12:00:00 UTC' );
$clock   = static function () use ( &$now ) {
	return $now;
};
$manager = new BackupManager( $clock, $base, $base . 'wp-content/', null, $db );
delete_option( BackupManager::LOCK_OPTION );
delete_option( BackupManager::STATE_OPTION );
Settings::update( array( 'backup_max_file_mb' => 1, 'backup_retention' => 5, 'backup_include_all_tables' => false ) );

// Full backup.
$result = $manager->create_backup( array( 'type' => 'full', 'trigger' => 'manual' ) );
check( 'full backup ok', $result['ok'] );
$id       = $result['id'];
$manifest = $result['manifest'];
check( 'manifest tables prefixed only', array( 'wp_options', 'wp_posts' ) === $manifest['tables'] );
check( 'manifest row counts', 4 === $manifest['table_rows']['wp_options'] );
check( 'files counted', 4 === $manifest['files_count'] ); // p1, style, photo, big (under 1MB cap).
check( 'cache excluded', ! isset( $manifest['files']['cache/cached.html'] ) );
check( 'symlink skipped counted', 1 === $manifest['skipped_symlinks'] );
check( 'archive hash recorded', hash_file( 'sha256', $base . 'wp-content/abss-backups/' . $id . '/backup.zip' ) === $manifest['archive_sha256'] );
foreach ( array( 'index.php', '.htaccess', 'web.config' ) as $protection ) {
	check( 'backup dir protected: ' . $protection, file_exists( $base . 'wp-content/abss-backups/' . $protection ) );
}
$zip = new ZipArchive();
$zip->open( $base . 'wp-content/abss-backups/' . $id . '/backup.zip' );
check( 'zip has manifest+dump+files', false !== $zip->getFromName( 'manifest.json' )
	&& false !== $zip->getFromName( 'database.sql' )
	&& false !== $zip->getFromName( 'files/plugins/p1/p1.php' ) );
check( 'wp-config not in zip', false === $zip->getFromName( 'wp-config.php' ) );
$dump = $zip->getFromName( 'database.sql' );
$zip->close();
check( 'dump escapes quotes', false !== strpos( $dump, "o\\'clock" ) );
check( 'dump binary hex', false !== strpos( $dump, "X'00ff01'" ) );
check( 'list shows backup', 1 === count( $manager->list_backups() ) );
check( 'download info ok', null !== $manager->download_info( $id ) );

// Mutate site, then restore.
$db->tables['wp_options']['rows'][0]['option_value'] = 'https://changed.test';
$db->tables['wp_posts']['rows'][] = array( 'ID' => '2', 'post_title' => 'New post' );
file_put_contents( $base . 'wp-content/plugins/p1/p1.php', "<?php // plugin v2 broken\n" );
file_put_contents( $base . 'wp-content/uploads/2026/new.txt', "added later\n" );

check( 'restore without RESTORE refused', ! $manager->restore_backup( $id, 'yes' )['ok'] );
check( 'site untouched after refused restore', 'https://changed.test' === $db->tables['wp_options']['rows'][0]['option_value'] );

$restored = $manager->restore_backup( $id, 'RESTORE' );
check( 'restore ok', $restored['ok'] );
check( 'option reverted', 'https://example.test' === $db->tables['wp_options']['rows'][0]['option_value'] );
check( 'tricky value round-trip', "o'clock; -- \n newline" === $db->tables['wp_options']['rows'][1]['option_value'] );
check( 'binary round-trip', "\x00\xff\x01" === $db->tables['wp_options']['rows'][2]['option_value'] );
check( 'null round-trip', null === $db->tables['wp_options']['rows'][3]['option_value'] );
check( 'new post gone after db restore', 1 === count( $db->tables['wp_posts']['rows'] ) );
check( 'other_app table untouched', isset( $db->tables['other_app'] ) );
check( 'plugin file reverted', "<?php // plugin v1\n" === file_get_contents( $base . 'wp-content/plugins/p1/p1.php' ) );
check( 'newer file not deleted', file_exists( $base . 'wp-content/uploads/2026/new.txt' ) );
check( 'safety backup created', '' !== $restored['safety_backup_id']
	&& null !== $manager->get_backup( $restored['safety_backup_id'] ) );
check( 'maintenance file removed', ! file_exists( $base . '.maintenance' ) );

// Corrupt archive refused before changes.
$corrupt = $manager->create_backup( array( 'type' => 'database', 'trigger' => 'manual' ) );
$archive = $base . 'wp-content/abss-backups/' . $corrupt['id'] . '/backup.zip';
$bytes   = file_get_contents( $archive );
$bytes[50] = chr( ord( $bytes[50] ) ^ 1 );
file_put_contents( $archive, $bytes );
check( 'corrupt archive download refused', null === $manager->download_info( $corrupt['id'] ) );
check( 'corrupt archive restore refused', ! $manager->restore_backup( $corrupt['id'], 'RESTORE' )['ok'] );

// Encrypted manual backup + restore.
$encrypted = $manager->create_backup(
	array(
		'type'       => 'database',
		'trigger'    => 'manual',
		'passphrase' => 'correct horse battery',
	)
);
check( 'encrypted backup ok', $encrypted['ok'] && ! empty( $encrypted['manifest']['encrypted'] ) );
check( 'no plaintext archive kept', ! file_exists( $base . 'wp-content/abss-backups/' . $encrypted['id'] . '/backup.zip' ) );
check( 'weak passphrase refused', ! $manager->create_backup(
	array(
		'type'       => 'database',
		'trigger'    => 'manual',
		'passphrase' => 'short',
	)
)['ok'] );
check( 'scheduled encryption refused', ! $manager->create_backup(
	array(
		'type'       => 'database',
		'trigger'    => 'scheduled',
		'passphrase' => 'correct horse battery',
	)
)['ok'] );
$db->tables['wp_posts']['rows'][0]['post_title'] = 'Changed again';
check( 'encrypted restore needs passphrase', ! $manager->restore_backup( $encrypted['id'], 'RESTORE' )['ok'] );
check( 'encrypted restore wrong passphrase refused', ! $manager->restore_backup( $encrypted['id'], 'RESTORE', 'wrong passphrase here' )['ok'] );
check( 'encrypted restore ok', $manager->restore_backup( $encrypted['id'], 'RESTORE', 'correct horse battery' )['ok']
	&& 'Hello' === $db->tables['wp_posts']['rows'][0]['post_title'] );

// Import: exported archive re-imports; hostile archive rejected.
$export_copy = $enc_dir . 'export.zip';
copy( $base . 'wp-content/abss-backups/' . $id . '/backup.zip', $export_copy );
$imported = $manager->import_backup( $export_copy );
check( 'import ok', $imported['ok'] && $imported['id'] !== $id );
check( 'imported backup restorable', $manager->restore_backup( $imported['id'], 'RESTORE' )['ok'] );

$hostile_zip = $enc_dir . 'hostile.zip';
$hz          = new ZipArchive();
$hz->open( $hostile_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE );
$hz->addFromString( 'manifest.json', wp_json_encode( array( 'format' => 'abss-backup' ) ) );
$hz->addFromString( 'files/plugins/../../wp-config.php', "<?php // evil\n" );
$hz->close();
check( 'hostile traversal import rejected', ! $manager->import_backup( $hostile_zip )['ok'] );

// Hostile SQL inside otherwise valid manifest rejected at import.
$evil_sql = "DROP TABLE IF EXISTS `wp_options`;\nCREATE TABLE `wp_options` (`a` int);\nGRANT ALL ON *.* TO 'x'@'%';\n";
$evil_manifest = array(
	'format'          => 'abss-backup',
	'format_version'  => 1,
	'id'              => str_repeat( 'a', 32 ),
	'created_at'      => $now,
	'type'            => 'database',
	'trigger'         => 'manual',
	'table_prefix'    => 'wp_',
	'tables'          => array( 'wp_options' ),
	'table_rows'      => array( 'wp_options' => 0 ),
	'database_file'   => 'database.sql',
	'database_sha256' => hash( 'sha256', $evil_sql ),
	'database_bytes'  => strlen( $evil_sql ),
	'files'           => array(),
	'dirs'            => array(),
	'files_count'     => 0,
	'files_bytes'     => 0,
	'encrypted'       => false,
);
$evil_zip = $enc_dir . 'evil-sql.zip';
$ez       = new ZipArchive();
$ez->open( $evil_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE );
$ez->addFromString( 'manifest.json', wp_json_encode( $evil_manifest ) );
$ez->addFromString( 'database.sql', $evil_sql );
$ez->close();
check( 'hostile SQL import rejected', ! $manager->import_backup( $evil_zip )['ok'] );

// Audit item 6: SQL scope is prefix-locked and INSERT is
// literal-VALUES only, even when the manifest declares
// the hostile table.
$prefix_allowed = array(
	'wp_posts'    => 0,
	'other_posts' => 1,
);
check( 'literal VALUES accepted', true === BackupManager::validate_sql_statement(
	"INSERT INTO `wp_posts` (`a`,`b`,`c`,`d`,`e`,`f`) VALUES ('x;y',NULL,-1.5e3,X'00ff',TRUE,'it''s'),('y',0,.5,B'01',FALSE,'')",
	$prefix_allowed,
	'wp_'
) );
check( 'sibling DROP refused despite manifest', true !== BackupManager::validate_sql_statement(
	'DROP TABLE IF EXISTS `other_posts`',
	$prefix_allowed,
	'wp_'
) );
check( 'sibling CREATE refused despite manifest', true !== BackupManager::validate_sql_statement(
	'CREATE TABLE `other_posts` (`a` int)',
	$prefix_allowed,
	'wp_'
) );
check( 'sibling INSERT refused despite manifest', true !== BackupManager::validate_sql_statement(
	"INSERT INTO `other_posts` (`a`) VALUES ('x')",
	$prefix_allowed,
	'wp_'
) );
check( 'empty prefix fails closed', true !== BackupManager::validate_sql_statement(
	'DROP TABLE IF EXISTS `wp_posts`',
	$prefix_allowed,
	''
) );
$insert_tails = array(
	'on duplicate key update' => "INSERT INTO `wp_posts` (`a`) VALUES ('x') ON DUPLICATE KEY UPDATE `a` = (SELECT option_value FROM wp_options)",
	'subquery value'          => 'INSERT INTO `wp_posts` (`a`) VALUES ((SELECT option_value FROM wp_options LIMIT 1))',
	'function value'          => "INSERT INTO `wp_posts` (`a`) VALUES (LOAD_FILE('/etc/passwd'))",
	'now function'            => 'INSERT INTO `wp_posts` (`a`) VALUES (NOW())',
	'insert select'           => 'INSERT INTO `wp_posts` (`a`) SELECT option_value FROM wp_options',
	'column reference'        => 'INSERT INTO `wp_posts` (`a`) VALUES (a)',
	'expression value'        => 'INSERT INTO `wp_posts` (`a`) VALUES (1 + 1)',
	'collate tail'            => "INSERT INTO `wp_posts` (`a`) VALUES ('x' COLLATE utf8mb4_bin)",
	'value count mismatch'    => "INSERT INTO `wp_posts` (`a`,`b`) VALUES ('x')",
	'duplicate column'        => "INSERT INTO `wp_posts` (`a`,`a`) VALUES ('x','y')",
	'union tail'              => "INSERT INTO `wp_posts` (`a`) VALUES ('x') UNION SELECT option_value FROM wp_options",
	'schema qualified'        => "INSERT INTO `otherdb`.`wp_posts` (`a`) VALUES ('x')",
);
foreach ( $insert_tails as $label => $sql ) {
	check( 'insert tail refused: ' . $label, true !== BackupManager::validate_sql_statement( $sql, $prefix_allowed, 'wp_' ) );
}
check( 'create FK to own-prefix table accepted', true === BackupManager::validate_sql_statement(
	'CREATE TABLE `wp_posts` (`a` bigint, CONSTRAINT `fk` FOREIGN KEY (`a`) REFERENCES `wp_options` (`option_id`))',
	$prefix_allowed,
	'wp_'
) );
check( 'create FK to sibling refused', true !== BackupManager::validate_sql_statement(
	'CREATE TABLE `wp_posts` (`a` bigint, CONSTRAINT `fk` FOREIGN KEY (`a`) REFERENCES `other_posts` (`id`))',
	$prefix_allowed,
	'wp_'
) );
check( 'create FK unquoted refused', true !== BackupManager::validate_sql_statement(
	'CREATE TABLE `wp_posts` (`a` bigint, FOREIGN KEY (`a`) REFERENCES other_posts (`id`))',
	$prefix_allowed,
	'wp_'
) );
check( 'create data directory refused', true !== BackupManager::validate_sql_statement(
	"CREATE TABLE `wp_posts` (`a` int) DATA DIRECTORY = '/tmp/evil'",
	$prefix_allowed,
	'wp_'
) );

// Audit item 6: pre-extraction archive stat caps.
$stat_entry = static function ( $name, $size, $comp, $extra = array() ) {
	return array_merge(
		array(
			'name'      => $name,
			'size'      => $size,
			'comp_size' => $comp,
		),
		$extra
	);
};
$legit_stats = array(
	$stat_entry( 'manifest.json', 4096, 1024 ),
	$stat_entry( 'database.sql', 104857600, 10485760 ),
	$stat_entry( 'files/uploads/photo.jpg', 52428800, 50331648 ),
);
check( 'archive stats: legitimate archive accepted', null === BackupManager::archive_stat_error( $legit_stats, 62914560, 10737418240 ) );
check( 'archive stats: unknown free disk accepted', null === BackupManager::archive_stat_error( $legit_stats, 62914560, null ) );
check( 'archive stats: archive over 2GB refused', null !== BackupManager::archive_stat_error( $legit_stats, BackupManager::MAX_UPLOAD_BYTES + 1, null ) );
check( 'archive stats: entry count refused', null !== BackupManager::archive_stat_error(
	array_fill( 0, BackupManager::MAX_ARCHIVE_ENTRIES + 1, $stat_entry( 'files/uploads/x.txt', 1, 1 ) ),
	1048576,
	null
) );
check( 'archive stats: total uncompressed refused', null !== BackupManager::archive_stat_error(
	array_merge(
		array( $stat_entry( 'database.sql', BackupManager::MAX_DATABASE_BYTES, 107374182 ) ),
		array_fill( 0, 4, $stat_entry( 'files/uploads/big.bin', BackupManager::MAX_UPLOAD_BYTES, 268435456 ) )
	),
	BackupManager::MAX_UPLOAD_BYTES,
	null
) );
check( 'archive stats: per-file entry refused', null !== BackupManager::archive_stat_error(
	array( $stat_entry( 'files/uploads/big.bin', BackupManager::MAX_UPLOAD_BYTES + 1, 1048576 ) ),
	2097152,
	null
) );
check( 'archive stats: manifest entry refused', null !== BackupManager::archive_stat_error(
	array( $stat_entry( 'manifest.json', BackupManager::MAX_MANIFEST_BYTES + 1, 1048576 ) ),
	2097152,
	null
) );
check( 'archive stats: database entry refused', null !== BackupManager::archive_stat_error(
	array( $stat_entry( 'database.sql', BackupManager::MAX_DATABASE_BYTES + 1, 104857600 ) ),
	209715200,
	null
) );
check( 'archive stats: ratio bomb refused', null !== BackupManager::archive_stat_error(
	array( $stat_entry( 'files/uploads/bomb.bin', 104857600, 102400 ) ),
	1048576,
	null
) );
check( 'archive stats: small repetitive entry accepted', null === BackupManager::archive_stat_error(
	array( $stat_entry( 'files/uploads/zeros.bin', 1048576, 1024 ) ),
	1048576,
	null
) );
$disk_error = BackupManager::archive_stat_error( $legit_stats, 62914560, 1048576 );
check( 'archive stats: insufficient disk refused', null !== $disk_error && 'disk_space' === $disk_error['code'] );
$symlink_error = BackupManager::archive_stat_error(
	array( $stat_entry( 'files/uploads/link', 11, 11, array( 'external_attr' => 0120777 << 16 ) ) ),
	1048576,
	null
);
check( 'archive stats: symlink entry refused', null !== $symlink_error && 'bad_entry' === $symlink_error['code'] );
check( 'archive stats: regular entry accepted', null === BackupManager::archive_stat_error(
	array( $stat_entry( 'files/uploads/x.txt', 11, 11, array( 'external_attr' => 0100644 << 16 ) ) ),
	1048576,
	null
) );
check( 'archive stats: encrypted entry refused', null !== BackupManager::archive_stat_error(
	array( $stat_entry( 'files/uploads/x.txt', 11, 11, array( 'encryption_method' => 1 ) ) ),
	1048576,
	null
) );
check( 'archive stats: comp larger than archive refused', null !== BackupManager::archive_stat_error(
	array( $stat_entry( 'files/uploads/x.txt', 2097152, 2097152 ) ),
	1048576,
	null
) );

// Crafted-archive imports: sibling tables, wrong prefix,
// INSERT tails and zip bombs are rejected before storage;
// a legitimate same-prefix literal dump imports/restores.
$crafted = static function ( $path, $manifest_overrides, $sql, $extra_entries = array() ) use ( $now ) {
	$manifest = array_merge(
		array(
			'format'          => 'abss-backup',
			'format_version'  => 1,
			'id'              => str_repeat( 'b', 32 ),
			'created_at'      => $now,
			'type'            => 'database',
			'trigger'         => 'manual',
			'table_prefix'    => 'wp_',
			'tables'          => array( 'wp_options' ),
			'table_rows'      => array( 'wp_options' => 0 ),
			'database_file'   => 'database.sql',
			'database_sha256' => hash( 'sha256', (string) $sql ),
			'database_bytes'  => strlen( (string) $sql ),
			'files'           => array(),
			'dirs'            => array(),
			'files_count'     => 0,
			'files_bytes'     => 0,
			'encrypted'       => false,
		),
		$manifest_overrides
	);
	$zip = new ZipArchive();
	$zip->open( $path, ZipArchive::CREATE | ZipArchive::OVERWRITE );
	$zip->addFromString( 'manifest.json', wp_json_encode( $manifest ) );
	if ( null !== $sql ) {
		$zip->addFromString( 'database.sql', $sql );
	}
	foreach ( $extra_entries as $name => $contents ) {
		$zip->addFromString( $name, $contents );
	}
	$zip->close();
	return $path;
};

$sibling_sql = "DROP TABLE IF EXISTS `other_app`;\nCREATE TABLE `other_app` (`id` int);\n";
$crafted( $enc_dir . 'sibling.zip', array( 'tables' => array( 'wp_options', 'other_app' ) ), $sibling_sql );
$sibling_import = $manager->import_backup( $enc_dir . 'sibling.zip' );
check( 'sibling-table import rejected', ! $sibling_import['ok'] && 'sql_validation' === $sibling_import['code']
	&& isset( $db->tables['other_app'] ) );

$crafted(
	$enc_dir . 'wrong-prefix.zip',
	array(
		'table_prefix' => 'other_',
		'tables'       => array( 'other_options' ),
	),
	"DROP TABLE IF EXISTS `other_options`;\nCREATE TABLE `other_options` (`a` int);\n"
);
$wrong_prefix_import = $manager->import_backup( $enc_dir . 'wrong-prefix.zip' );
check( 'wrong-prefix import rejected', ! $wrong_prefix_import['ok'] && 'prefix_mismatch' === $wrong_prefix_import['code'] );

$tail_sql = "DROP TABLE IF EXISTS `wp_options`;\n"
	. "CREATE TABLE `wp_options` (`option_id` bigint, `option_name` varchar(191), `option_value` longtext);\n"
	. "INSERT INTO `wp_options` (`option_id`,`option_name`,`option_value`) VALUES (1,'x',(SELECT option_value FROM other_app));\n";
$crafted( $enc_dir . 'insert-tail.zip', array(), $tail_sql );
$tail_import = $manager->import_backup( $enc_dir . 'insert-tail.zip' );
check( 'insert-tail import rejected', ! $tail_import['ok'] && 'sql_validation' === $tail_import['code'] );

$bomb_zip = $enc_dir . 'bomb.zip';
$bz       = new ZipArchive();
$bz->open( $bomb_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE );
$bz->addFromString( 'manifest.json', wp_json_encode( array( 'format' => 'abss-backup' ) ) );
$bz->addFromString( 'files/uploads/bomb.bin', str_repeat( "\0", 33554432 ) );
$bz->close();
$bomb_import = $manager->import_backup( $bomb_zip );
check( 'zip-bomb import rejected pre-extraction', ! $bomb_import['ok'] && 'archive_too_large' === $bomb_import['code'] );

$many_zip = $enc_dir . 'many.zip';
$mz       = new ZipArchive();
$mz->open( $many_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE );
$mz->addFromString( 'manifest.json', wp_json_encode( array( 'format' => 'abss-backup' ) ) );
for ( $i = 0; $i < BackupManager::MAX_ARCHIVE_ENTRIES; $i++ ) {
	$mz->addFromString( 'files/uploads/f' . $i . '.txt', 'x' );
}
$mz->close();
$many_import = $manager->import_backup( $many_zip );
check( 'entry-count bomb import rejected', ! $many_import['ok'] && 'archive_too_large' === $many_import['code'] );

$link_zip = $enc_dir . 'link.zip';
$lz       = new ZipArchive();
$lz->open( $link_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE );
$lz->addFromString( 'manifest.json', wp_json_encode( array( 'format' => 'abss-backup' ) ) );
$lz->addFromString( 'files/uploads/link', '/etc/passwd' );
$lz->setExternalAttributesName( 'files/uploads/link', ZipArchive::OPSYS_UNIX, 0120777 << 16 );
$lz->close();
$link_import = $manager->import_backup( $link_zip );
check( 'symlink-entry import rejected', ! $link_import['ok'] && 'bad_entry' === $link_import['code'] );

$legit_sql = "SET FOREIGN_KEY_CHECKS=0;\n"
	. "DROP TABLE IF EXISTS `wp_options`;\n"
	. "CREATE TABLE `wp_options` (`option_id` bigint NOT NULL, `option_name` varchar(191) NOT NULL, `option_value` longtext NOT NULL);\n"
	. "INSERT INTO `wp_options` (`option_id`,`option_name`,`option_value`) VALUES (1,'siteurl','https://example.test'),(2,'binary',X'00ff'),(3,'nothing',NULL);\n"
	. "SET FOREIGN_KEY_CHECKS=1;\n";
$crafted( $enc_dir . 'legit-crafted.zip', array(), $legit_sql );
$legit_import = $manager->import_backup( $enc_dir . 'legit-crafted.zip' );
check( 'legitimate same-prefix import ok', $legit_import['ok'] );
check( 'legitimate same-prefix restore ok', $legit_import['ok']
	&& $manager->restore_backup( $legit_import['id'], 'RESTORE' )['ok']
	&& 'https://example.test' === $db->tables['wp_options']['rows'][0]['option_value']
	&& isset( $db->tables['other_app'] ) );

check( 'create string default keyword accepted', true === BackupManager::validate_sql_statement(
	"CREATE TABLE `wp_posts` (`a` varchar(32) DEFAULT 'select references `other_posts`')",
	$prefix_allowed,
	'wp_'
) );
check( 'create keyword-named column accepted', true === BackupManager::validate_sql_statement(
	'CREATE TABLE `wp_posts` (`select` int, `delete` varchar(8))',
	$prefix_allowed,
	'wp_'
) );
check( 'create FK schema-qualified refused', true !== BackupManager::validate_sql_statement(
	'CREATE TABLE `wp_posts` (`a` bigint, FOREIGN KEY (`a`) REFERENCES `wp_db`.`other_posts` (`id`))',
	$prefix_allowed,
	'wp_'
) );
check( 'set sql_mode plain accepted', true === BackupManager::validate_sql_statement(
	"SET SQL_MODE='STRICT_TRANS_TABLES'",
	$prefix_allowed,
	'wp_'
) );
check( 'set sql_mode no-backslash refused', true !== BackupManager::validate_sql_statement(
	"SET SQL_MODE='NO_BACKSLASH_ESCAPES'",
	$prefix_allowed,
	'wp_'
) );
check( 'set names utf8mb4 accepted', true === BackupManager::validate_sql_statement(
	'SET NAMES utf8mb4',
	$prefix_allowed,
	'wp_'
) );
check( 'set names gbk refused', true !== BackupManager::validate_sql_statement(
	'SET NAMES gbk',
	$prefix_allowed,
	'wp_'
) );

// Central-directory size lies: stat caps alone would pass
// these, so capped streaming must refuse them.
$patch_central_size = static function ( $path, $entry_name, $fake_size ) {
	$bytes  = file_get_contents( $path );
	$offset = 0;
	while ( false !== ( $cd = strpos( $bytes, "PK\x01\x02", $offset ) ) ) {
		$name_length = unpack( 'v', substr( $bytes, $cd + 28, 2 ) )[1];
		$name        = substr( $bytes, $cd + 46, $name_length );
		if ( $name === $entry_name ) {
			$bytes = substr_replace( $bytes, pack( 'V', $fake_size ), $cd + 24, 4 );
			file_put_contents( $path, $bytes );
			return true;
		}
		$offset = $cd + 4;
	}
	return false;
};
$lie_sql = "DROP TABLE IF EXISTS `wp_options`;\nCREATE TABLE `wp_options` (`a` int);\n";
$crafted(
	$enc_dir . 'lie-bomb.zip',
	array(
		'files'       => array(
			'uploads/bomb.bin' => array(
				'size'   => 33554432,
				'sha256' => hash( 'sha256', str_repeat( "\0", 33554432 ) ),
			),
		),
		'files_count' => 1,
		'files_bytes' => 33554432,
	),
	$lie_sql,
	array( 'files/uploads/bomb.bin' => str_repeat( "\0", 33554432 ) )
);
check( 'stat-lie fixture patched', $patch_central_size( $enc_dir . 'lie-bomb.zip', 'files/uploads/bomb.bin', 100 ) );
$lie_import = $manager->import_backup( $enc_dir . 'lie-bomb.zip' );
check( 'stat-lie zip bomb import rejected', ! $lie_import['ok'] && 'archive_too_large' === $lie_import['code'] );

$big_manifest_zip = $enc_dir . 'lie-manifest.zip';
$bmz              = new ZipArchive();
$bmz->open( $big_manifest_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE );
$bmz->addFromString(
	'manifest.json',
	wp_json_encode(
		array(
			'format' => 'abss-backup',
			'pad'    => str_repeat( 'a', BackupManager::MAX_MANIFEST_BYTES + 1048576 ),
		)
	)
);
$bmz->close();
check( 'manifest-lie fixture patched', $patch_central_size( $big_manifest_zip, 'manifest.json', 100 ) );
check( 'stat-lie manifest bomb import rejected', ! $manager->import_backup( $big_manifest_zip )['ok'] );

// Retention: keep newest 2 regular backups.
Settings::update( array( 'backup_retention' => 2 ) );
$now += 60;
$manager->create_backup( array( 'type' => 'database', 'trigger' => 'manual' ) );
$now += 60;
$manager->create_backup( array( 'type' => 'database', 'trigger' => 'manual' ) );
$regular = array_filter(
	$manager->list_backups(),
	static function ( $b ) {
		return 'pre_restore' !== $b['trigger'];
	}
);
check( 'retention keeps newest 2 regular', 2 === count( $regular ) );
Settings::update( array( 'backup_retention' => 5 ) );

// Lock: held lock blocks creation.
update_option(
	BackupManager::LOCK_OPTION,
	array(
		'token' => 'someone-else',
		'at'    => $now,
	),
	false
);
check( 'concurrent backup blocked by lock', ! $manager->create_backup( array( 'type' => 'database', 'trigger' => 'manual' ) )['ok'] );
delete_option( BackupManager::LOCK_OPTION );

// Delete requires confirm.
$victim = $manager->create_backup( array( 'type' => 'database', 'trigger' => 'manual' ) );
check( 'delete without confirm refused', ! $manager->delete_backup( $victim['id'] )['ok'] );
check( 'delete with confirm ok', $manager->delete_backup( $victim['id'], true )['ok']
	&& null === $manager->get_backup( $victim['id'] ) );

// Summary counts only.
$counts = $manager->summary_counts();
check( 'summary counts', $counts['backups'] > 0 && $counts['last_backup_at'] > 0 );

// Pre-update integration: backup provider failure blocks update.
Settings::update( array( 'backup_before_auto_update' => true, 'vuln_auto_update_enabled' => true ) );
$auto = new VulnerableAutoUpdate(
	$clock,
	array(
		'backup' => static function () {
			return array(
				'ok'    => false,
				'error' => 'disk full',
			);
		},
	)
);
$method = new ReflectionMethod( $auto, 'pre_update_backup' );
$method->setAccessible( true );
$provider_result = $method->invoke(
	$auto,
	array(
		'type'              => 'plugin',
		'basename'          => 'p1/p1.php',
		'name'              => 'P1',
		'installed_version' => '1.0',
		'new_version'       => '1.1',
	)
);
check( 'pre-update backup provider used', false === $provider_result['ok'] );
$pre = $manager->create_backup(
	array(
		'type'          => 'pre_update',
		'trigger'       => 'pre_update',
		'component_dir' => 'plugins/p1',
		'label'         => 'Before updating P1',
	)
);
check( 'pre-update backup ok', $pre['ok'] && 1 === $pre['manifest']['files_count']
	&& array( 'wp_options', 'wp_posts' ) === $pre['manifest']['tables'] );
check( 'bad component dir refused', ! $manager->create_backup(
	array(
		'type'          => 'pre_update',
		'trigger'       => 'pre_update',
		'component_dir' => '../wp-config',
	)
)['ok'] );


// ------------------------------------------------------------------
// Audit item 7: exact current-blog table allowlist. A bare
// prefix match admitted prefix-extension siblings
// (wp_2_users subsite, wp_shop_users sibling install) as
// DROP/CREATE/INSERT targets, and the CREATE tail denylist
// admitted ENGINE=MERGE ... UNION=.
// ------------------------------------------------------------------
$sibling_tables = array(
	'wp_2_users',
	'wp_2_posts',
	'wp_2_woocommerce_orders',
	'wp_shop_users',
	'wp_shop_options',
	'wp_shop_postmeta',
	'wp_shop_posts_backup',
	'wp_wc_users',
	'wp_myplugin_users',
	'wp_unknown_plugin_table',
);
$sibling_allowed = array_flip( array_merge( $sibling_tables, array( 'wp_posts' ) ) );
foreach ( $sibling_tables as $sibling_table ) {
	check( 'sibling DROP refused: ' . $sibling_table, true !== BackupManager::validate_sql_statement(
		'DROP TABLE IF EXISTS `' . $sibling_table . '`',
		$sibling_allowed,
		'wp_'
	) );
	check( 'sibling CREATE refused: ' . $sibling_table, true !== BackupManager::validate_sql_statement(
		'CREATE TABLE `' . $sibling_table . '` (`a` int) ENGINE=InnoDB',
		$sibling_allowed,
		'wp_'
	) );
	check( 'sibling INSERT refused: ' . $sibling_table, true !== BackupManager::validate_sql_statement(
		"INSERT INTO `" . $sibling_table . "` (`a`) VALUES ('x')",
		$sibling_allowed,
		'wp_'
	) );
}
$own_tables = array(
	'wp_posts',
	'wp_options',
	'wp_users',
	'wp_usermeta',
	'wp_woocommerce_orders',
	'wp_wc_orders',
	'wp_actionscheduler_actions',
	'wp_abss_rate_limits',
	'wp_yoast_indexable',
);
$own_allowed = array_flip( $own_tables );
foreach ( $own_tables as $own_table ) {
	check( 'own/known table accepted: ' . $own_table, true === BackupManager::validate_sql_statement(
		'CREATE TABLE `' . $own_table . '` (`a` int) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4',
		$own_allowed,
		'wp_'
	) );
}
// Subsite scope: wp_2_* only when restoring blog 2, and
// global tables never from a subsite.
$subsite_allowed = array_flip( array( 'wp_2_posts', 'wp_2_options', 'wp_2_woocommerce_orders', 'wp_2_users', 'wp_2_usermeta', 'wp_3_posts', 'wp_posts', 'wp_users', 'wp_2_3_posts' ) );
foreach ( array( 'wp_2_posts', 'wp_2_options', 'wp_2_woocommerce_orders' ) as $subsite_table ) {
	check( 'subsite table accepted for its blog: ' . $subsite_table, true === BackupManager::validate_sql_statement(
		'DROP TABLE IF EXISTS `' . $subsite_table . '`',
		$subsite_allowed,
		'wp_2_'
	) );
}
foreach ( array( 'wp_2_users', 'wp_2_usermeta', 'wp_3_posts', 'wp_posts', 'wp_users', 'wp_2_3_posts' ) as $foreign_table ) {
	check( 'foreign table refused for subsite: ' . $foreign_table, true !== BackupManager::validate_sql_statement(
		'DROP TABLE IF EXISTS `' . $foreign_table . '`',
		$subsite_allowed,
		'wp_2_'
	) );
}
check( 'create FK to sibling refused', true !== BackupManager::validate_sql_statement(
	'CREATE TABLE `wp_posts` (`a` bigint, FOREIGN KEY (`a`) REFERENCES `wp_shop_users` (`id`))',
	$own_allowed,
	'wp_'
) );
check( 'create FK to subsite refused', true !== BackupManager::validate_sql_statement(
	'CREATE TABLE `wp_posts` (`a` bigint, FOREIGN KEY (`a`) REFERENCES `wp_2_posts` (`id`))',
	$own_allowed,
	'wp_'
) );

// CREATE tail allowlist: legitimate engine/charset tails
// pass, hostile tails are refused.
$legit_tails = array(
	'',
	' ENGINE=InnoDB',
	' ENGINE = innodb AUTO_INCREMENT=42 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci',
	' ENGINE=MyISAM DEFAULT CHARSET=latin1 PACK_KEYS=1 CHECKSUM=1 DELAY_KEY_WRITE=1 ROW_FORMAT=DYNAMIC',
	' ENGINE=Aria PAGE_CHECKSUM=1 TRANSACTIONAL=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin',
	" ENGINE=InnoDB, DEFAULT CHARSET=utf8mb4, COMMENT='shop orders'",
	' ENGINE=MEMORY DEFAULT CHARSET=utf8',
	' DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci',
);
foreach ( $legit_tails as $index => $tail ) {
	check( 'create tail accepted #' . $index, true === BackupManager::validate_sql_statement(
		'CREATE TABLE `wp_posts` (`a` int)' . $tail,
		$own_allowed,
		'wp_'
	) );
}
$hostile_tails = array(
	' ENGINE=MERGE UNION=(`wp_shop_users`)',
	' ENGINE=MRG_MyISAM UNION=(`wp_2_users`)',
	" ENGINE=FEDERATED CONNECTION='mysql://evil.example/db/wp_users'",
	' ENGINE=CSV',
	' ENGINE=ARCHIVE',
	' ENGINE=BLACKHOLE',
	' ENGINE=InnoDB UNION=(`wp_shop_users`)',
	" ENGINE=InnoDB DATA DIRECTORY='/tmp/evil'",
	" ENGINE=InnoDB INDEX DIRECTORY='/tmp/evil'",
	' ENGINE=InnoDB TABLESPACE=evil',
	' ENGINE=InnoDB PARTITION BY HASH (`a`) PARTITIONS 4',
	' ENGINE=InnoDB SLEEP(5)',
	' ENGINE=InnoDB DEFAULT CHARSET=gbk',
	' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=gbk_chinese_ci',
	' ENGINE=InnoDB FOO=1',
	' ENGINE=InnoDB; DROP TABLE `wp_users`',
);
foreach ( $hostile_tails as $index => $tail ) {
	check( 'create tail refused #' . $index, true !== BackupManager::validate_sql_statement(
		'CREATE TABLE `wp_posts` (`a` int)' . $tail,
		$own_allowed,
		'wp_'
	) );
}

// Crafted archives against a database that really contains
// sibling/subsite/plugin tables: inventory admits this
// blog's plugin table, never the siblings.
foreach ( array( 'wp_2_users', 'wp_2_posts', 'wp_shop_users', 'wp_shop_options', 'wp_myplugin_data', 'wp_woocommerce_orders' ) as $extra_table ) {
	$db->tables[ $extra_table ] = array(
		'create' => 'CREATE TABLE `' . $extra_table . '` (`id` int NOT NULL)',
		'rows'   => array( array( 'id' => '7' ) ),
	);
}
foreach ( array( 'wp_2_users', 'wp_shop_users', 'wp_unknown_plugin_table' ) as $hostile_table ) {
	$hostile_sql = 'DROP TABLE IF EXISTS `' . $hostile_table . "`;\n"
		. 'CREATE TABLE `' . $hostile_table . "` (`id` int) ENGINE=InnoDB;\n"
		. 'INSERT INTO `' . $hostile_table . "` (`id`) VALUES (1);\n";
	$crafted(
		$enc_dir . 'hostile-' . $hostile_table . '.zip',
		array( 'tables' => array( $hostile_table ) ),
		$hostile_sql
	);
	$hostile_import = $manager->import_backup( $enc_dir . 'hostile-' . $hostile_table . '.zip' );
	check( 'hostile-table import rejected: ' . $hostile_table, ! $hostile_import['ok']
		&& 'sql_validation' === $hostile_import['code'] );
}
check( 'sibling rows untouched by rejected imports', '7' === $db->tables['wp_shop_users']['rows'][0]['id']
	&& '7' === $db->tables['wp_2_users']['rows'][0]['id'] );

$merge_sql = "DROP TABLE IF EXISTS `wp_posts`;\n"
	. "CREATE TABLE `wp_posts` (`id` int) ENGINE=MERGE UNION=(`wp_shop_users`);\n";
$crafted( $enc_dir . 'merge-tail.zip', array( 'tables' => array( 'wp_posts' ) ), $merge_sql );
$merge_import = $manager->import_backup( $enc_dir . 'merge-tail.zip' );
check( 'MERGE/UNION import rejected', ! $merge_import['ok'] && 'sql_validation' === $merge_import['code'] );

// Legitimate plugin-table restore still works: an existing
// unknown plugin table (inventory route) and a known
// WooCommerce-pattern table that does not exist yet.
$plugin_sql = "DROP TABLE IF EXISTS `wp_myplugin_data`;\n"
	. "CREATE TABLE `wp_myplugin_data` (`id` int NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;\n"
	. "INSERT INTO `wp_myplugin_data` (`id`) VALUES (42);\n";
$crafted( $enc_dir . 'plugin-table.zip', array( 'tables' => array( 'wp_myplugin_data' ) ), $plugin_sql );
$plugin_import = $manager->import_backup( $enc_dir . 'plugin-table.zip' );
check( 'existing plugin-table import ok', $plugin_import['ok'] );
check( 'existing plugin-table restore ok', $plugin_import['ok']
	&& $manager->restore_backup( $plugin_import['id'], 'RESTORE' )['ok']
	&& '42' === (string) $db->tables['wp_myplugin_data']['rows'][0]['id']
	&& '7' === $db->tables['wp_shop_users']['rows'][0]['id'] );

$woo_sql = "DROP TABLE IF EXISTS `wp_wc_orders`;\n"
	. "CREATE TABLE `wp_wc_orders` (`id` bigint NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n"
	. "INSERT INTO `wp_wc_orders` (`id`) VALUES (1001);\n";
$crafted( $enc_dir . 'woo-table.zip', array( 'tables' => array( 'wp_wc_orders' ) ), $woo_sql );
$woo_import = $manager->import_backup( $enc_dir . 'woo-table.zip' );
check( 'known-pattern absent table import+restore ok', $woo_import['ok']
	&& $manager->restore_backup( $woo_import['id'], 'RESTORE' )['ok']
	&& '1001' === (string) $db->tables['wp_wc_orders']['rows'][0]['id'] );

// FK to an existing plugin table not in the manifest is
// in scope via inventory; FK to a sibling is not.
$fk_sql = "DROP TABLE IF EXISTS `wp_posts`;\n"
	. "CREATE TABLE `wp_posts` (`a` bigint, FOREIGN KEY (`a`) REFERENCES `wp_myplugin_data` (`id`)) ENGINE=InnoDB;\n";
$crafted( $enc_dir . 'fk-plugin.zip', array( 'tables' => array( 'wp_posts' ) ), $fk_sql );
check( 'FK to inventory plugin table import ok', $manager->import_backup( $enc_dir . 'fk-plugin.zip' )['ok'] );

// Backup creation uses the same scope: this blog's tables
// only, never subsite/sibling tables sharing the prefix.
Settings::update( array( 'backup_include_all_tables' => false ) );
$scoped = $manager->create_backup( array( 'type' => 'database', 'trigger' => 'manual' ) );
check( 'scoped backup ok', $scoped['ok'] );
check( 'scoped backup includes own plugin tables', in_array( 'wp_myplugin_data', $scoped['manifest']['tables'], true )
	&& in_array( 'wp_woocommerce_orders', $scoped['manifest']['tables'], true )
	&& in_array( 'wp_options', $scoped['manifest']['tables'], true ) );
check( 'scoped backup excludes subsite/sibling tables', ! in_array( 'wp_2_users', $scoped['manifest']['tables'], true )
	&& ! in_array( 'wp_2_posts', $scoped['manifest']['tables'], true )
	&& ! in_array( 'wp_shop_users', $scoped['manifest']['tables'], true )
	&& ! in_array( 'wp_shop_options', $scoped['manifest']['tables'], true )
	&& ! in_array( 'other_app', $scoped['manifest']['tables'], true ) );
check( 'scoped backup restores, siblings untouched', $manager->restore_backup( $scoped['id'], 'RESTORE' )['ok']
	&& '7' === $db->tables['wp_shop_users']['rows'][0]['id']
	&& '7' === $db->tables['wp_2_users']['rows'][0]['id'] );

// Multisite subsite manager: prefix wp_2_, base wp_.
// Its backup contains only blog 2 tables and a crafted
// global/sibling manifest is refused.
$GLOBALS['abss_test_is_multisite'] = true;
$sub_db                            = new ABSS_Backup_Fake_DB();
$sub_db->prefix                    = 'wp_2_';
$sub_db->base_prefix               = 'wp_';
foreach ( array( 'wp_2_posts', 'wp_2_options', 'wp_posts', 'wp_users', 'wp_3_posts', 'wp_blogs' ) as $sub_table ) {
	$sub_db->tables[ $sub_table ] = array(
		'create' => 'CREATE TABLE `' . $sub_table . '` (`id` int NOT NULL)',
		'rows'   => array( array( 'id' => '3' ) ),
	);
}
$sub_base    = sys_get_temp_dir() . '/abss-backup-sub-' . getmypid() . '/';
mkdir( $sub_base . 'wp-content/plugins', 0777, true );
$sub_manager = new BackupManager( $clock, $sub_base, $sub_base . 'wp-content/', null, $sub_db );
delete_option( BackupManager::LOCK_OPTION );
$sub_backup = $sub_manager->create_backup( array( 'type' => 'database', 'trigger' => 'manual' ) );
check( 'subsite backup contains only blog tables', $sub_backup['ok']
	&& array( 'wp_2_options', 'wp_2_posts' ) === $sub_backup['manifest']['tables'] );
check( 'subsite backup restores', $sub_manager->restore_backup( $sub_backup['id'], 'RESTORE' )['ok']
	&& '3' === $sub_db->tables['wp_users']['rows'][0]['id'] );
$sub_hostile_sql = "DROP TABLE IF EXISTS `wp_2_users`;\nCREATE TABLE `wp_2_users` (`id` int);\n";
$crafted(
	$enc_dir . 'sub-hostile.zip',
	array(
		'table_prefix' => 'wp_2_',
		'tables'       => array( 'wp_2_users' ),
	),
	$sub_hostile_sql
);
$sub_hostile_import = $sub_manager->import_backup( $enc_dir . 'sub-hostile.zip' );
check( 'subsite global-table import rejected', ! $sub_hostile_import['ok']
	&& 'sql_validation' === $sub_hostile_import['code'] );
$GLOBALS['abss_test_is_multisite'] = false;
delete_option( BackupManager::LOCK_OPTION );


echo $failures ? "\n{$failures} FAILURES\n" : "\nALL PASS\n";
exit( $failures ? 1 : 0 );
