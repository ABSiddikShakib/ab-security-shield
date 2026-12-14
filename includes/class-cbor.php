<?php
/**
 * Minimal, bounded CBOR decoder (RFC 8949 subset).
 *
 * @package ABSecurityShield
 */

namespace ABSecurityShield;

defined( 'ABSPATH' ) || exit;

/*
Minimal, bounded CBOR decoder (RFC 8949 subset).

Written for WebAuthn attestation objects and COSE keys
only. It deliberately supports just the major types those
structures use and rejects everything else, so malformed
or hostile input fails closed instead of being interpreted
creatively:

- Major types 0 (unsigned), 1 (negative), 2 (byte string),
	3 (text string, must be valid UTF-8), 4 (array), 5 (map).
- Major type 7 only for false / true / null.
- Tags (major 6), floats, other simple values, indefinite
	lengths and reserved additional-info values are rejected.
- Hard bounds on input size, nesting depth, items per
	container and string length; duplicate map keys are
	rejected (a second "fmt" or COSE label must never
	override the first); integers that overflow a PHP int
	are rejected rather than wrapped or floated.

Byte strings and text strings both decode to PHP strings;
callers validate the fields they expect. Maps decode to
PHP arrays with int|string keys, lists to PHP arrays with
sequential int keys. An empty map and an empty list both
decode to array() — callers that care (attestation
statement) treat empty as empty either way.
*/

/**
 * Bounded CBOR decoder for WebAuthn/COSE structures.
 */
class Cbor {

	/**
	 * Maximum input size in bytes.
	 */
	const MAX_INPUT = 65536;

	/**
	 * Maximum nesting depth of arrays/maps.
	 */
	const MAX_DEPTH = 8;

	/**
	 * Maximum items in one array or map.
	 */
	const MAX_ITEMS = 128;

	/**
	 * Maximum byte/text string length in bytes.
	 */
	const MAX_STRING = 32768;

	/**
	 * Decode a complete CBOR document. Trailing bytes are
	 * an error: an attestation object with junk appended
	 * must not verify.
	 *
	 * @param string $bytes Raw CBOR bytes.
	 * @return array{ok:bool,value:mixed,consumed:int}
	 */
	public static function decode( $bytes ) {
		$result = self::decode_prefix( $bytes );

		if ( ! $result['ok'] || strlen( (string) $bytes ) !== $result['consumed'] ) {
			return array(
				'ok'       => false,
				'value'    => null,
				'consumed' => 0,
			);
		}

		return $result;
	}

	/**
	 * Decode one CBOR item from the start of a byte string,
	 * reporting how many bytes it consumed. Used for the
	 * COSE key embedded in authenticator data, where more
	 * bytes (extensions) may follow.
	 *
	 * @param string $bytes Raw CBOR bytes.
	 * @return array{ok:bool,value:mixed,consumed:int}
	 */
	public static function decode_prefix( $bytes ) {
		$bytes = (string) $bytes;

		if ( '' === $bytes || strlen( $bytes ) > self::MAX_INPUT ) {
			return array(
				'ok'       => false,
				'value'    => null,
				'consumed' => 0,
			);
		}

		$offset = 0;
		$value  = self::decode_item( $bytes, $offset, 0 );

		if ( null === $value && ! self::last_was_null() ) {
			return array(
				'ok'       => false,
				'value'    => null,
				'consumed' => 0,
			);
		}

		return array(
			'ok'       => true,
			'value'    => $value,
			'consumed' => $offset,
		);
	}

	/**
	 * Whether the most recent decode_item() returned a
	 * genuine CBOR null rather than an error. Both are PHP
	 * null; this flag keeps them apart without exceptions.
	 *
	 * @var bool
	 */
	private static $decoded_null = false;

	/**
	 * Read the decoded-null flag and clear it.
	 *
	 * @return bool
	 */
	private static function last_was_null() {
		$was                = self::$decoded_null;
		self::$decoded_null = false;
		return $was;
	}

	/**
	 * Decode one item at $offset, advancing it. Returns the
	 * value, or null on any error (with $decoded_null set
	 * only for a genuine CBOR null).
	 *
	 * @param string $bytes  Input bytes.
	 * @param int    $offset Current offset, advanced by reference.
	 * @param int    $depth  Current nesting depth.
	 * @return mixed
	 */
	private static function decode_item( $bytes, &$offset, $depth ) {
		self::$decoded_null = false;

		if ( $depth > self::MAX_DEPTH || $offset >= strlen( $bytes ) ) {
			return null;
		}

		$initial = ord( $bytes[ $offset ] );
		++$offset;
		$major = $initial >> 5;
		$info  = $initial & 0x1f;

		// Major 7: only false/true/null, no argument follows.
		if ( 7 === $major ) {
			if ( 20 === $info ) {
				return false;
			}
			if ( 21 === $info ) {
				return true;
			}
			if ( 22 === $info ) {
				self::$decoded_null = true;
				return null;
			}
			// Simple values, floats, break: rejected.
			return null;
		}

		// Tags are never valid in WebAuthn/COSE structures here.
		if ( 6 === $major ) {
			return null;
		}

		$argument = self::decode_argument( $bytes, $offset, $info );

		if ( null === $argument ) {
			return null;
		}

		switch ( $major ) {
			case 0:
				return $argument;

			case 1:
				// Value is -1 - argument; argument is already
				// bounded to PHP_INT_MAX, so this cannot
				// underflow past PHP_INT_MIN.
				return -1 - $argument;

			case 2:
			case 3:
				if ( $argument > self::MAX_STRING
					|| $offset + $argument > strlen( $bytes ) ) {
					return null;
				}
				$string  = substr( $bytes, $offset, $argument );
				$offset += $argument;
				if ( 3 === $major && 1 !== preg_match( '//u', $string ) ) {
					return null;
				}
				return $string;

			case 4:
				if ( $argument > self::MAX_ITEMS ) {
					return null;
				}
				$list = array();
				for ( $i = 0; $i < $argument; $i++ ) {
					$item = self::decode_item( $bytes, $offset, $depth + 1 );
					if ( null === $item && ! self::last_was_null() ) {
						return null;
					}
					$list[] = $item;
				}
				return $list;

			case 5:
				if ( $argument > self::MAX_ITEMS ) {
					return null;
				}
				$map  = array();
				$seen = array();
				for ( $i = 0; $i < $argument; $i++ ) {
					$key = self::decode_item( $bytes, $offset, $depth + 1 );
					if ( null === $key && ! self::last_was_null() ) {
						return null;
					}
					// Only int|string keys are meaningful in
					// attestation/COSE maps.
					if ( ! is_int( $key ) && ! is_string( $key ) ) {
						return null;
					}
					$signature = is_int( $key ) ? 'i' . $key : 's' . $key;
					if ( isset( $seen[ $signature ] ) ) {
						return null;
					}
					$seen[ $signature ] = true;

					$value = self::decode_item( $bytes, $offset, $depth + 1 );
					if ( null === $value && ! self::last_was_null() ) {
						return null;
					}
					$map[ $key ] = $value;
				}
				return $map;
		}

		return null;
	}

	/**
	 * Decode the argument (value/length) for additional-info
	 * values 0-27. Indefinite lengths (31) and reserved
	 * values (28-30) are rejected, as are integers that
	 * would overflow a PHP int.
	 *
	 * @param string $bytes  Input bytes.
	 * @param int    $offset Current offset, advanced by reference.
	 * @param int    $info   Additional-info value.
	 * @return int|null Argument, or null on error.
	 */
	private static function decode_argument( $bytes, &$offset, $info ) {
		if ( $info < 24 ) {
			return $info;
		}

		$widths = array(
			24 => 1,
			25 => 2,
			26 => 4,
			27 => 8,
		);

		if ( ! isset( $widths[ $info ] ) ) {
			return null;
		}

		$width = $widths[ $info ];

		if ( $offset + $width > strlen( $bytes ) ) {
			return null;
		}

		$value = 0;
		for ( $i = 0; $i < $width; $i++ ) {
			$byte = ord( $bytes[ $offset + $i ] );
			// Overflow guard: shifting a value that no longer
			// fits would silently wrap in PHP.
			if ( $value > intdiv( PHP_INT_MAX - $byte, 256 ) ) {
				return null;
			}
			$value = ( $value * 256 ) + $byte;
		}

		$offset += $width;
		return $value;
	}
}
