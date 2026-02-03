export type SecretKey = {
    seed: Uint8Array;
    b: number[];
};
export type PublicKey = {
    B: number[];
    pseed: Uint8Array;
};
export type EncryptionCiphertext = {offs: number[];};
export type Ciphertext = EncryptionCiphertext & {
    
    k: Uint8Array;
    a: Uint8Array;
};
export type Parameters = {
    hash(data: Uint8Array[]): Uint8Array;
    h: number;
};
function x(i: number): Uint8Array{
     const x = new Uint8Array(2);
        x[0] = (i > 0 ? i : -i) & 0xFF;
        x[1] = (i > 0 ? i >> 8 & 0x7f : (-i >> 8 & 0x7f) | 0x80);
        return x;
}
function walk(p: Parameters, opts: {a: number, n: number, s: Uint8Array, dir?: number, ii?: number}): number{
    const { a: startA, n, s, dir = 1, ii = 0 } = opts;
    let a = startA;
    for(let i = ii; i < ii + n; i++){
        a += dir * ((p.hash([s, x(i >> 8)])[(i >> 3) & 31] & (1 << (i & 7))) ? 1 : -1);
    }
    return a;
}
export function keygen(p: Parameters, rand: () => Uint8Array): [SecretKey, PublicKey]{
    const seed = rand();
    const pseed = rand();
    const idx = [...p.hash([seed])].map(a => a & 0x80 ? -(a - 0x80) : a);
    const b = idx.map(idx => walk(p, { a: idx & 0x8000 ? -(idx - 0x8000) : idx, n: p.h, s: pseed }));
    const B = b.map((b,i) => walk(p, { a: b, n: p.h, s: p.hash([seed,x(i)]) }));
    return [{seed,b},{B,pseed}];
}
function encrypt(p: Parameters, pk: PublicKey, session: Uint8Array, k: Uint8Array): {offs2: number[], offs: number[], a: Uint8Array}{
    const offs = [...session].map((x,i) => walk(p, { a: pk.B[i] + x, n: p.h, s: pk.pseed }));
    const offs2 = offs.map((off,i) => walk(p, { a: off, n: k[i], s: pk.pseed, dir: 1, ii: k[i] }));
    return {offs,offs2,a: p.hash([session,k,new Uint8Array(offs.map(off => off & 0xFF))])};
}
export function encaps(p: Parameters, pk: PublicKey, rand: () => Uint8Array): [Uint8Array,Ciphertext]{
const session = rand();
const k = rand();
const {offs2,offs,a} = encrypt(p, pk, session, k);
return [session,{
    offs: offs2,k,a
}];
}
function decrypt(p: Parameters, sk: SecretKey, pk: PublicKey, ct: EncryptionCiphertext, k: Uint8Array): {offs2: number[], offs: number[], session: Uint8Array}{
 const seed = p.hash([sk.seed]);
    const offs = ct.offs.map((off,i) => {
        const w = walk(p, { a: sk.b[i] + off, n: p.h - k[i], s: p.hash([sk.seed,x(i)]), dir: -1 });
        return w;
    });
    const offs2 = offs.map((off,i) => {
        const w = walk(p, { a: off, n: k[i], s: pk.pseed, dir: 1, ii: k[i] });
        return w;
    });
    const ox = (off: number,i: number) => {
        const y = seed[i];
        return off - (y & 0x80 ? -(y - 0x80) : y);
    };
    const session = new Uint8Array(offs2.map(ox));
    return {offs2,offs,session};
}
export function decaps(p: Parameters, sk: SecretKey, pk: PublicKey, ct: Ciphertext): Uint8Array{
    const seed = p.hash([sk.seed]);
    const {offs,offs2,session} = decrypt(p, sk, pk, ct, ct.k);
    const ox = (off: number,i: number) => {
        const y = seed[i];
        return off - (y & 0x80 ? -(y - 0x80) : y);
    };
    const at = p.hash([session,ct.k,new Uint8Array(offs.map(off => off & 0xFF))]);
    for(let i=0;i<at.length;i++){
        if(at[i] !== ct.a[i]){
            return at; // invalid session
        }
    }
    return session;
}