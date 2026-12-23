export function sha256(data: Uint8Array): Uint8Array;
export function createScrypt(N: number, r: number): (pass: Uint8Array, salt: Uint8Array) => Uint8Array;
export function scryptPrep(pass: Uint8Array, salt: Uint8Array, r: number): { keyed: unknown; B: Uint8Array };
export function scryptFinish(keyed: unknown, B: Uint8Array): Uint8Array;
export function powInput(seed: Uint8Array, index: number, nonce: number): Uint8Array;
export function leadingZeroBits(hash: Uint8Array): number;
