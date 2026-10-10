// Canonical JSON interoperability: NFC strings/keys, sorted keys, ECMAScript numbers.
// This is an independent implementation, not application storage code.
export function canonicalize(value, depth = 0) {
  if (depth > 64) throw new TypeError('DEPTH_LIMIT');
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('NON_FINITE_NUMBER');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') {
    if (!value.isWellFormed()) throw new TypeError('INVALID_STRING');
    return JSON.stringify(value.normalize('NFC'));
  }
  if (Array.isArray(value)) {
    if (Reflect.ownKeys(value).length !== value.length+1) throw new TypeError('NOT_JSON_ARRAY');
    const parts=[];
    for(let i=0;i<value.length;i++) {
      const d=Object.getOwnPropertyDescriptor(value,String(i));
      if(!d||!d.enumerable||!Object.hasOwn(d,'value')) throw new TypeError('NOT_JSON_ARRAY');
      parts.push(canonicalize(d.value,depth+1));
    }
    return '[' + parts.join(',') + ']';
  }
  if (!value || typeof value !== 'object' || ![Object.prototype,null].includes(Object.getPrototypeOf(value))) throw new TypeError('NOT_JSON');
  const entries = new Map();
  for (const key of Reflect.ownKeys(value)) {
    const d = Object.getOwnPropertyDescriptor(value,key);
    if (typeof key !== 'string' || !key.isWellFormed() || !d.enumerable || !Object.hasOwn(d,'value')) throw new TypeError('NOT_JSON');
    const normalized = key.normalize('NFC');
    if (entries.has(normalized)) throw new TypeError('NFC_KEY_COLLISION');
    entries.set(normalized, d.value);
  }
  return '{' + [...entries.keys()].sort().map(k => JSON.stringify(k)+':'+canonicalize(entries.get(k),depth+1)).join(',') + '}';
}
