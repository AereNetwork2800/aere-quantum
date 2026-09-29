export function sign(x) {
  return Math.sign(x);
}

export function createHash(n) {
  return { n, hash: n * 31 };
}

export const rezultat = [sign(-3), createHash(7)].map((v) => JSON.stringify(v));
