/**
 * SRP (Secure Remote Password) 認証ヘルパー
 */

import * as crypto from 'crypto-js';
import bigInt from 'big-integer';

type BigInteger = ReturnType<typeof bigInt>;

// 3072-bit safe prime (AWS Cognito標準)
const INIT_N = 
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1' +
  '29024E088A67CC74020BBEA63B139B22514A08798E3404DD' +
  'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245' +
  'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D' +
  'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' +
  '83655D23DCA3AD961C62F356208552BB9ED529077096966D' +
  '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9' +
  'DE2BCBF6955817183995497CEA956AE515D2261898FA0510' +
  '15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64' +
  'ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7' +
  'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B' +
  'F12FFA06D98A0864D87602733EC86A64521F2B18177B200C' +
  'BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31' +
  '43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF';

// AWS Cognito SRP認証用の曜日名
const WEEK_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

// AWS Cognito SRP認証用の月名
const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/**
 * AWS Amplifyの実装を忠実に再現した日付文字列生成関数
 */
export const getNowString = (): string => {
  const now = new Date();

  const weekDay = WEEK_NAMES[now.getUTCDay()];
  const month = MONTH_NAMES[now.getUTCMonth()];
  const day = now.getUTCDate();

  let hours: string | number = now.getUTCHours();
  if (hours < 10) {
    hours = `0${hours}`;
  }

  let minutes: string | number = now.getUTCMinutes();
  if (minutes < 10) {
    minutes = `0${minutes}`;
  }

  let seconds: string | number = now.getUTCSeconds();
  if (seconds < 10) {
    seconds = `0${seconds}`;
  }

  const year = now.getUTCFullYear();

  // ddd MMM D HH:mm:ss UTC YYYY
  const dateNow = `${weekDay} ${month} ${day} ${hours}:${minutes}:${seconds} UTC ${year}`;

  return dateNow;
};

/**
 * BigIntegerを16進数文字列に変換（パディング付き）
 * Goの実装と完全に一致させる
 */
function padHex(bigInt: BigInteger): string {
  const isNegative = bigInt.isNegative();
  
  // 絶対値を取得
  let hexStr = bigInt.abs().toString(16);
  
  // 偶数長にする
  if (hexStr.length % 2 !== 0) {
    hexStr = '0' + hexStr;
  }
  
  // 最上位ビットが1の場合は00を追加
  if ('89abcdef'.includes(hexStr[0])) {
    hexStr = '00' + hexStr;
  }
  
  // 負の数の処理（Goの実装と同じ）
  if (isNegative) {
    const chars = '0123456789abcdef';
    const invertedNibbles: string[] = [];
    
    // 各ニブル（4ビット）を反転
    for (let i = 0; i < hexStr.length; i++) {
      const nibble = parseInt(hexStr[i], 16);
      invertedNibbles.push(chars[~nibble & 0xf]);
    }
    
    // 反転したニブルを数値に変換して+1
    const flippedBitsStr = invertedNibbles.join('');
    // @ts-ignore - bigIntは関数として使用可能
    const flippedBits: BigInteger = bigInt(flippedBitsStr, 16);
    // @ts-ignore - bigIntは関数として使用可能
    hexStr = flippedBits.add(bigInt(1)).toString(16);
    
    // "ff8"で始まる場合は最初の2文字を削除
    if (hexStr.startsWith('ff8')) {
      hexStr = hexStr.substring(2);
    }
  }
  
  return hexStr;
}

/**
 * 16進数文字列をバイト配列に変換
 */
function hexToBytes(hex: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    bytes.push(parseInt(hex.substr(i, 2), 16));
  }
  return bytes;
}

/**
 * バイト配列を16進数文字列に変換
 */
function bytesToHex(bytes: number[]): string {
  return bytes.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * SHA-256ハッシュを計算
 */
function getHashFromData(data: number[]): string {
  // バイト配列を32ビットワード配列に変換
  const words: number[] = [];
  for (let i = 0; i < data.length; i += 4) {
    words.push(
      ((data[i] || 0) << 24) |
      ((data[i + 1] || 0) << 16) |
      ((data[i + 2] || 0) << 8) |
      (data[i + 3] || 0)
    );
  }
  const wordArray = crypto.lib.WordArray.create(words, data.length);
  const hash = crypto.SHA256(wordArray);
  return hash.toString(crypto.enc.Hex);
}

/**
 * 16進数文字列のハッシュを計算
 */
function getHashFromHex(hexStr: string): string {
  const bytes = hexToBytes(hexStr);
  return getHashFromData(bytes);
}

/**
 * ランダムな128バイトのBigIntegerを生成
 */
function generateRandomBigInteger(): BigInteger {
  const bytes = new Uint8Array(128);
  window.crypto.getRandomValues(bytes);
  const hexStr = bytesToHex(Array.from(bytes));
  return bigInt(hexStr, 16);
}

/**
 * モジュラー累乗: base^exp mod modulus
 */
function modPow(base: BigInteger, exp: BigInteger, modulus: BigInteger): BigInteger {
  return base.modPow(exp, modulus);
}

/**
 * HKDF鍵導出関数
 * 注意: crypto.HmacSHA256(message, key)の順序
 */
function getHkdfKey(ikm: number[], salt: number[], info: number[]): number[] {
  // バイト配列を32ビットワード配列に変換
  const ikmWords: number[] = [];
  for (let i = 0; i < ikm.length; i += 4) {
    ikmWords.push(
      ((ikm[i] || 0) << 24) |
      ((ikm[i + 1] || 0) << 16) |
      ((ikm[i + 2] || 0) << 8) |
      (ikm[i + 3] || 0)
    );
  }
  const ikmWordArray = crypto.lib.WordArray.create(ikmWords, ikm.length);
  
  const saltWords: number[] = [];
  for (let i = 0; i < salt.length; i += 4) {
    saltWords.push(
      ((salt[i] || 0) << 24) |
      ((salt[i + 1] || 0) << 16) |
      ((salt[i + 2] || 0) << 8) |
      (salt[i + 3] || 0)
    );
  }
  const saltWordArray = crypto.lib.WordArray.create(saltWords, salt.length);
  
  // Extract: HMAC-SHA256(key=salt, message=ikm)
  const prkWordArray = crypto.HmacSHA256(ikmWordArray, saltWordArray);
  
  // Expand: HMAC-SHA256(key=prk, message=info)
  const infoWords: number[] = [];
  for (let i = 0; i < info.length; i += 4) {
    infoWords.push(
      ((info[i] || 0) << 24) |
      ((info[i + 1] || 0) << 16) |
      ((info[i + 2] || 0) << 8) |
      (info[i + 3] || 0)
    );
  }
  const infoWordArray = crypto.lib.WordArray.create(infoWords, info.length);
  const okmWordArray = crypto.HmacSHA256(infoWordArray, prkWordArray);
  
  // 最初の16バイトを返す
  const words = okmWordArray.words;
  const bytes: number[] = [];
  for (let i = 0; i < 4; i++) {
    bytes.push((words[i] >>> 24) & 0xff);
    bytes.push((words[i] >>> 16) & 0xff);
    bytes.push((words[i] >>> 8) & 0xff);
    bytes.push(words[i] & 0xff);
  }
  return bytes;
}

/**
 * Base64URL文字列をバイト配列に変換
 */
function urlB64ToBytes(b64url: string): number[] {
  // パディングを追加
  const padding = (4 - (b64url.length % 4)) % 4;
  const b64 = b64url + '='.repeat(padding);
  
  // Base64URL → Base64
  const replaced = b64.replace(/-/g, '+').replace(/_/g, '/');
  
  // Base64デコード
  const wordArray = crypto.enc.Base64.parse(replaced);
  const bytes: number[] = [];
  for (let i = 0; i < wordArray.sigBytes; i++) {
    bytes.push((wordArray.words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff);
  }
  return bytes;
}

/**
 * SRP認証ヘルパークラス
 */
export class SRPAuthHelper {
  private N: BigInteger;
  private g: BigInteger;
  private k: BigInteger;
  private a: BigInteger;
  private A: BigInteger;

  constructor() {
    // N (3072-bit safe prime)
    this.N = bigInt(INIT_N, 16);
    
    // g (generator)
    this.g = bigInt(2);
    
    // k = H(N | g)
    const kHash = getHashFromHex(padHex(this.N) + padHex(this.g));
    this.k = bigInt(kHash, 16);
    
    // a (random 128-byte value)
    this.a = generateRandomBigInteger();
    
    // A = g^a mod N
    this.A = modPow(this.g, this.a, this.N);
    
    // A mod N != 0 の検証
    if (this.A.mod(this.N).equals(bigInt.zero)) {
      throw new Error('Illegal parameter: A mod N cannot be 0');
    }
  }

  /**
   * 公開値Aを16進数文字列で取得
   */
  public getLargeAValue(): string {
    return this.A.toString(16);
  }

  /**
   * U = H(A | B) を計算
   */
  private calculateU(B: BigInteger): BigInteger {
    const uHash = getHashFromHex(padHex(this.A) + padHex(B));
    const U = bigInt(uHash, 16);
    
    if (U.equals(bigInt.zero)) {
      throw new Error('U cannot be zero');
    }
    
    return U;
  }

  /**
   * パスワード認証キー(HKDF)を計算
   */
  public getPasswordAuthenticationKey(
    userPoolName: string,
    username: string,
    password: string,
    serverBValue: string,
    salt: string
  ): number[] {
    const B = bigInt(serverBValue, 16);
    const saltBigInt = bigInt(salt, 16);
    
    // B % N != 0 の検証
    if (B.mod(this.N).equals(bigInt.zero)) {
      throw new Error('B cannot be zero');
    }
    
    // U = H(A | B)
    const U = this.calculateU(B);
    
    // x = H(salt | H(userPoolName | username | ":" | password))
    const usernamePassword = userPoolName + username + ':' + password;
    const usernamePasswordBytes = Array.from(new TextEncoder().encode(usernamePassword));
    const usernamePasswordHash = getHashFromData(usernamePasswordBytes);
    
    const saltPadded = padHex(saltBigInt);
    const xInput = saltPadded + usernamePasswordHash;
    const xHash = getHashFromHex(xInput);
    const x = bigInt(xHash, 16);
    
    // S = (B - k * g^x) ^ (a + U * x) mod N
    const gx = modPow(this.g, x, this.N);
    const kgx = this.k.multiply(gx).mod(this.N);
    let base = B.subtract(kgx).mod(this.N);
    if (base.isNegative()) {
      base = base.add(this.N);
    }
    
    const exp = this.a.add(U.multiply(x));
    const S = modPow(base, exp, this.N);
    
    // HKDF
    const SBytes = hexToBytes(padHex(S));
    const UBytes = hexToBytes(padHex(U));
    
    const context = Array.from(new TextEncoder().encode('Caldera Derived Key'));
    const spacer = [1];
    const info = context.concat(spacer);
    
    const hkdfKey = getHkdfKey(SBytes, UBytes, info);
    
    return hkdfKey;
  }

  /**
   * 署名文字列を生成
   */
  public getSignature(
    userPoolName: string,
    username: string,
    secretBlock: string,
    dateNow: string,
    hkdfKey: number[]
  ): string {
    const bufUPID = Array.from(new TextEncoder().encode(userPoolName));
    const bufUN = Array.from(new TextEncoder().encode(username));
    const bufSB = urlB64ToBytes(secretBlock);
    const bufDN = Array.from(new TextEncoder().encode(dateNow));
    
    // 連結
    const concat = bufUPID.concat(bufUN).concat(bufSB).concat(bufDN);
    
    // バイト配列を32ビットワード配列に変換
    const concatWords: number[] = [];
    for (let i = 0; i < concat.length; i += 4) {
      concatWords.push(
        ((concat[i] || 0) << 24) |
        ((concat[i + 1] || 0) << 16) |
        ((concat[i + 2] || 0) << 8) |
        (concat[i + 3] || 0)
      );
    }
    const concatWordArray = crypto.lib.WordArray.create(concatWords, concat.length);
    
    const hkdfWords: number[] = [];
    for (let i = 0; i < hkdfKey.length; i += 4) {
      hkdfWords.push(
        ((hkdfKey[i] || 0) << 24) |
        ((hkdfKey[i + 1] || 0) << 16) |
        ((hkdfKey[i + 2] || 0) << 8) |
        (hkdfKey[i + 3] || 0)
      );
    }
    const hkdfWordArray = crypto.lib.WordArray.create(hkdfWords, hkdfKey.length);
    
    // HMAC-SHA256
    const hmac = crypto.HmacSHA256(concatWordArray, hkdfWordArray);
    
    return crypto.enc.Base64.stringify(hmac);
  }
}

// 端末登録用の検証値を生成する。パスワードは API に送らない。
export function createDeviceVerifier(group: string, key: string) {
  const passwordBytes = new Uint8Array(40);
  const saltBytes = new Uint8Array(16);
  window.crypto.getRandomValues(passwordBytes);
  window.crypto.getRandomValues(saltBytes);
  const password = bytesToHex(Array.from(passwordBytes));
  const salt = bigInt(bytesToHex(Array.from(saltBytes)), 16);
  const userHash = getHashFromData(Array.from(new TextEncoder().encode(group + key + ':' + password)));
  const x = bigInt(getHashFromHex(padHex(salt) + userHash), 16);
  const verifier = bigInt(2).modPow(x, bigInt(INIT_N, 16));
  return {
    password,
    salt: crypto.enc.Base64.stringify(crypto.enc.Hex.parse(padHex(salt))),
    passwordVerifier: crypto.enc.Base64.stringify(crypto.enc.Hex.parse(padHex(verifier))),
  };
}
