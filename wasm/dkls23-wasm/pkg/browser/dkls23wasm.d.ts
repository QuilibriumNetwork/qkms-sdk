/* tslint:disable */
/* eslint-disable */

export function js_dkls23_dkg_finalize(session_state_hex: string, messages_json: string): string;

/**
 * Initialize a DKG session with a shared session id (hex-encoded). All
 * participating parties must call this with the same session_id.
 */
export function js_dkls23_dkg_init(party_id: number, threshold: number, total_parties: number, session_id_hex: string, curve: string): string;

export function js_dkls23_dkg_round1(session_state_hex: string): string;

export function js_dkls23_dkg_round2(session_state_hex: string, messages_json: string): string;

export function js_dkls23_dkg_round3(session_state_hex: string, messages_json: string): string;

export function js_dkls23_get_public_key(key_share_hex: string): string;

export function js_dkls23_init(): void;

export function js_dkls23_refresh_finalize(session_state_hex: string, messages_json: string): string;

export function js_dkls23_refresh_init(key_share_hex: string, party_id: number, refresh_id_hex: string): string;

export function js_dkls23_refresh_round1(session_state_hex: string): string;

export function js_dkls23_refresh_round2(session_state_hex: string, messages_json: string): string;

export function js_dkls23_refresh_round3(session_state_hex: string, messages_json: string): string;

export function js_dkls23_resize_init(key_share_hex: string, party_id: number, new_threshold: number, new_total_parties: number, new_party_ids_json: string, curve: string): string;

export function js_dkls23_resize_round1(session_state_hex: string): string;

export function js_dkls23_resize_round2(session_state_hex: string, messages_json: string): string;

export function js_dkls23_sign_finalize(session_state_hex: string, messages_json: string): string;

export function js_dkls23_sign_init(key_share_hex: string, message_hash_hex: string, signer_party_ids_json: string, sign_id_hex: string): string;

export function js_dkls23_sign_round1(session_state_hex: string): string;

export function js_dkls23_sign_round2(session_state_hex: string, messages_json: string): string;

export function js_dkls23_sign_round3(session_state_hex: string, messages_json: string): string;

export function js_dkls23_validate_key_share(key_share_hex: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly js_dkls23_dkg_finalize: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_dkg_init: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number];
    readonly js_dkls23_dkg_round1: (a: number, b: number) => [number, number];
    readonly js_dkls23_dkg_round2: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_dkg_round3: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_get_public_key: (a: number, b: number) => [number, number];
    readonly js_dkls23_init: () => void;
    readonly js_dkls23_refresh_finalize: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_refresh_init: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly js_dkls23_refresh_round1: (a: number, b: number) => [number, number];
    readonly js_dkls23_refresh_round2: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_refresh_round3: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_resize_init: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number];
    readonly js_dkls23_resize_round1: (a: number, b: number) => [number, number];
    readonly js_dkls23_resize_round2: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_sign_finalize: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_sign_init: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly js_dkls23_sign_round1: (a: number, b: number) => [number, number];
    readonly js_dkls23_sign_round2: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_sign_round3: (a: number, b: number, c: number, d: number) => [number, number];
    readonly js_dkls23_validate_key_share: (a: number, b: number) => [number, number];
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
