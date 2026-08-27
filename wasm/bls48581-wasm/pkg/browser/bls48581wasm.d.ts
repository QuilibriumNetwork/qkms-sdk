/* tslint:disable */
/* eslint-disable */

export function js_bls_aggregate(pks: string, sigs: string): string;

export function js_bls_g1_add(a: string, b: string): string;

export function js_bls_g8_add(a: string, b: string): string;

export function js_bls_keygen(): string;

export function js_bls_scalar_add(a: string, b: string): string;

export function js_bls_scalar_from_u64(v: bigint): string;

export function js_bls_scalar_inv(a: string): string;

export function js_bls_scalar_mul(a: string, b: string): string;

export function js_bls_scalar_neg(a: string): string;

export function js_bls_scalar_random(): string;

export function js_bls_scalar_sub(a: string, b: string): string;

export function js_bls_scalar_to_g1(scalar: string): string;

export function js_bls_scalar_to_g8(scalar: string): string;

export function js_bls_sign(sk: string, msg: string, domain: string): string;

export function js_bls_verify(pk: string, sig: string, msg: string, domain: string): string;

export function js_commit_raw(data: string, poly_size: bigint): string;

export function js_init(): void;

export function js_prove_multiple(commitments: string, polys: string, indices: string, poly_size: bigint): string;

export function js_prove_raw(data: string, index: bigint, poly_size: bigint): string;

export function js_verify_multiple(commits: string, y_bytes: string, indices: string, poly_size: bigint, c_q_bytes: string, proof_bytes: string): string;

export function js_verify_raw(data: string, commit: string, index: bigint, proof: string, poly_size: bigint): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly js_bls_aggregate: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_bls_g1_add: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_bls_g8_add: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_bls_keygen: () => [number, number];
    readonly js_bls_scalar_add: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_bls_scalar_from_u64: (a: bigint) => [number, number];
    readonly js_bls_scalar_inv: (a: number, b: number) => [number, number];
    readonly js_bls_scalar_mul: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_bls_scalar_neg: (a: number, b: number) => [number, number];
    readonly js_bls_scalar_random: () => [number, number];
    readonly js_bls_scalar_sub: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_bls_scalar_to_g1: (a: number, b: number) => [number, number];
    readonly js_bls_scalar_to_g8: (a: number, b: number) => [number, number];
    readonly js_bls_sign: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly js_bls_verify: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly js_commit_raw: (a: number, b: number, c: bigint) => [number, number];
    readonly js_init: () => void;
    readonly js_prove_multiple: (a: number, b: number, c: number, d: number, e: number, f: number, g: bigint) => [number, number];
    readonly js_prove_raw: (a: number, b: number, c: bigint, d: bigint) => [number, number];
    readonly js_verify_multiple: (a: number, b: number, c: number, d: number, e: number, f: number, g: bigint, h: number, i: number, j: number, k: number) => [number, number];
    readonly js_verify_raw: (a: number, b: number, c: number, d: number, e: bigint, f: number, g: number, h: bigint) => [number, number];
    readonly ffi_bls48581_rust_future_cancel_f32: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_complete_f32: (a: bigint, b: number) => number;
    readonly ffi_bls48581_rust_future_complete_f64: (a: bigint, b: number) => number;
    readonly ffi_bls48581_rust_future_complete_i16: (a: bigint, b: number) => number;
    readonly ffi_bls48581_rust_future_complete_i32: (a: bigint, b: number) => number;
    readonly ffi_bls48581_rust_future_complete_i64: (a: bigint, b: number) => bigint;
    readonly ffi_bls48581_rust_future_complete_i8: (a: bigint, b: number) => number;
    readonly ffi_bls48581_rust_future_complete_rust_buffer: (a: number, b: bigint, c: number) => void;
    readonly ffi_bls48581_rust_future_complete_u16: (a: bigint, b: number) => number;
    readonly ffi_bls48581_rust_future_complete_u8: (a: bigint, b: number) => number;
    readonly ffi_bls48581_rust_future_complete_void: (a: bigint, b: number) => void;
    readonly ffi_bls48581_rust_future_free_f32: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_f32: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rustbuffer_alloc: (a: number, b: bigint, c: number) => void;
    readonly ffi_bls48581_rustbuffer_free: (a: number, b: number) => void;
    readonly ffi_bls48581_rustbuffer_from_bytes: (a: number, b: number, c: number) => void;
    readonly ffi_bls48581_rustbuffer_reserve: (a: number, b: number, c: bigint, d: number) => void;
    readonly ffi_bls48581_uniffi_contract_version: () => number;
    readonly uniffi_bls48581_checksum_func_bls_aggregate: () => number;
    readonly uniffi_bls48581_checksum_func_bls_keygen: () => number;
    readonly uniffi_bls48581_checksum_func_bls_sign: () => number;
    readonly uniffi_bls48581_checksum_func_bls_verify: () => number;
    readonly uniffi_bls48581_checksum_func_bls_verify_msig_mmsg: () => number;
    readonly uniffi_bls48581_checksum_func_commit_raw: () => number;
    readonly uniffi_bls48581_checksum_func_init: () => number;
    readonly uniffi_bls48581_checksum_func_prove_multiple: () => number;
    readonly uniffi_bls48581_checksum_func_prove_raw: () => number;
    readonly uniffi_bls48581_checksum_func_verify_multiple: () => number;
    readonly uniffi_bls48581_checksum_func_verify_raw: () => number;
    readonly uniffi_bls48581_fn_func_bls_aggregate: (a: number, b: number, c: number, d: number) => void;
    readonly uniffi_bls48581_fn_func_bls_keygen: (a: number, b: number) => void;
    readonly uniffi_bls48581_fn_func_bls_sign: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly uniffi_bls48581_fn_func_bls_verify: (a: number, b: number, c: number, d: number, e: number) => number;
    readonly uniffi_bls48581_fn_func_bls_verify_msig_mmsg: (a: number, b: number, c: number, d: number, e: number) => number;
    readonly uniffi_bls48581_fn_func_commit_raw: (a: number, b: number, c: bigint, d: number) => void;
    readonly uniffi_bls48581_fn_func_init: (a: number) => void;
    readonly uniffi_bls48581_fn_func_prove_multiple: (a: number, b: number, c: number, d: number, e: bigint, f: number) => void;
    readonly uniffi_bls48581_fn_func_prove_raw: (a: number, b: number, c: bigint, d: bigint, e: number) => void;
    readonly uniffi_bls48581_fn_func_verify_multiple: (a: number, b: number, c: number, d: bigint, e: number, f: number, g: number) => number;
    readonly uniffi_bls48581_fn_func_verify_raw: (a: number, b: number, c: bigint, d: number, e: bigint, f: number) => number;
    readonly ffi_bls48581_rust_future_poll_pointer: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_pointer: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_cancel_pointer: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_u8: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_u8: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_cancel_u8: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_i8: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_i8: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_cancel_i8: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_i16: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_i16: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_cancel_i16: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_i32: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_i32: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_complete_pointer: (a: bigint, b: number) => number;
    readonly ffi_bls48581_rust_future_cancel_i32: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_i64: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_i64: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_cancel_i64: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_f64: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_f64: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_cancel_f64: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_u32: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_u32: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_complete_u32: (a: bigint, b: number) => number;
    readonly ffi_bls48581_rust_future_cancel_u32: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_u16: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_u16: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_cancel_u16: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_void: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_void: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_cancel_void: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_u64: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_u64: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_complete_u64: (a: bigint, b: number) => bigint;
    readonly ffi_bls48581_rust_future_cancel_u64: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_poll_rust_buffer: (a: bigint, b: number, c: bigint) => void;
    readonly ffi_bls48581_rust_future_free_rust_buffer: (a: bigint) => void;
    readonly ffi_bls48581_rust_future_cancel_rust_buffer: (a: bigint) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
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
