/**
 * Serialize a JSON value with object keys sorted lexicographically.
 * Undefined object properties are omitted; undefined array entries are invalid.
 * @param value JSON-compatible value.
 * @returns Canonical UTF-8 JSON text.
 */
export declare function canonicalJson(value: unknown): string;
/**
 * Hash UTF-8 bytes with SHA-256.
 * @param text Input text.
 * @returns Lowercase hexadecimal digest.
 */
export declare function sha256Hex(text: string): string;
/**
 * Generate a prefixed opaque id with 64 bits of randomness.
 * @param prefix Identifier prefix without underscore.
 * @returns `<prefix>_<16 lowercase hex>`.
 */
export declare function randomId(prefix: string): string;
