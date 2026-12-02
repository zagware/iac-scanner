// Generated declarations: never scanned.
import * as crypto from 'crypto';
export declare function digest(): ReturnType<typeof crypto.createHash>;
declare const md5: ReturnType<typeof crypto.createHash>;
// crypto.createHash('md5')
export declare const h: typeof crypto.createHash extends (a: 'md5') => infer R ? R : never;
