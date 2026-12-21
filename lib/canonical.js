/** Deterministic JSON digest helpers shared by plans and the audit chain. */
import { createHash, randomBytes } from 'node:crypto';
/**
 * Serialize a JSON value with object keys sorted lexicographically.
 * Undefined object properties are omitted; undefined array entries are invalid.
 * @param value JSON-compatible value.
 * @returns Canonical UTF-8 JSON text.
 */
export function canonicalJson(value) {
    if (value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
        if (typeof value === 'number' && !Number.isFinite(value))
            throw new TypeError('non-finite number is not canonical JSON');
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
        return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(',')}]`;
    }
    if (typeof value === 'object') {
        const record = value;
        const parts = [];
        for (const key of Object.keys(record).sort()) {
            const item = record[key];
            if (item === undefined)
                continue;
            parts.push(`${JSON.stringify(key)}:${canonicalJson(item)}`);
        }
        return `{${parts.join(',')}}`;
    }
    throw new TypeError(`unsupported canonical JSON value: ${typeof value}`);
}
/**
 * Hash UTF-8 bytes with SHA-256.
 * @param text Input text.
 * @returns Lowercase hexadecimal digest.
 */
export function sha256Hex(text) {
    return createHash('sha256').update(text, 'utf8').digest('hex');
}
/**
 * Generate a prefixed opaque id with 64 bits of randomness.
 * @param prefix Identifier prefix without underscore.
 * @returns `<prefix>_<16 lowercase hex>`.
 */
export function randomId(prefix) {
    return `${prefix}_${randomBytes(8).toString('hex')}`;
}
