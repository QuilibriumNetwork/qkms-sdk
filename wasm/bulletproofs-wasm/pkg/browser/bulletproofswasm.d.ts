/* tslint:disable */
/* eslint-disable */

export function js_alt_generator(): string;

export function js_generate_input_commitments(values: string, blinding: string): string;

export function js_generate_range_proof(values: string, blinding: string, bit_size: bigint): string;

export function js_hash_to_scalar(input: string): string;

export function js_keygen(): string;

export function js_point_addition(input_point: string, public_point: string): string;

export function js_point_subtraction(input_point: string, public_point: string): string;

export function js_scalar_addition(lhs: string, rhs: string): string;

export function js_scalar_inverse(input_scalar: string): string;

export function js_scalar_mult(lhs: string, rhs: string): string;

export function js_scalar_mult_hash_to_scalar(input_scalar: string, public_point: string): string;

export function js_scalar_mult_point(input_scalar: string, public_point: string): string;

export function js_scalar_subtraction(lhs: string, rhs: string): string;

export function js_scalar_to_point(input: string): string;

export function js_sign_hidden(x: string, t: string, a: string, r: string): string;

export function js_sign_simple(secret: string, message: string): string;

export function js_sum_check(input_commitments: string, additional_input_values: string, output_commitments: string, additional_output_values: string): string;

export function js_verify_hidden(c: string, t: string, s1: string, s2: string, s3: string, p_point: string, c_point: string): string;

export function js_verify_range_proof(proof: string, commitment: string, bit_size: bigint): string;

export function js_verify_simple(message: string, signature: string, public_point: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly js_alt_generator: () => [number, number];
    readonly js_generate_input_commitments: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_generate_range_proof: (a: number, b: number, c: number, d: number, e: bigint) => [number, number];
    readonly js_hash_to_scalar: (a: number, b: number) => [number, number];
    readonly js_keygen: () => [number, number];
    readonly js_point_addition: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_point_subtraction: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_scalar_addition: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_scalar_inverse: (a: number, b: number) => [number, number];
    readonly js_scalar_mult: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_scalar_mult_hash_to_scalar: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_scalar_mult_point: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_scalar_subtraction: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_scalar_to_point: (a: number, b: number) => [number, number];
    readonly js_sign_hidden: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly js_sign_simple: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_sum_check: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly js_verify_hidden: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number) => [number, number];
    readonly js_verify_range_proof: (a: number, b: number, c: number, d: number, e: bigint) => [number, number];
    readonly js_verify_simple: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
