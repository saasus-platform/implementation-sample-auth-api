/**
 * Cookie操作のユーティリティ関数
 */

/**
 * Cookieから指定された名前の値を取得
 * @param name Cookie名
 * @returns Cookie値、存在しない場合はnull
 */
export function getCookie(name: string): string | null {
  const value = `; ${document.cookie}`;
  const parts = value.split(`; ${name}=`);
  if (parts.length === 2) {
    const cookieValue = parts.pop()?.split(';').shift();
    return cookieValue || null;
  }
  return null;
}

/**
 * Cookieを設定
 * @param name Cookie名
 * @param value Cookie値
 * @param maxAge 有効期限（秒）
 */
export function setCookie(name: string, value: string, maxAge: number = 3600): void {
  document.cookie = `${name}=${value}; path=/; max-age=${maxAge}; SameSite=Lax`;
}

/**
 * Cookieを削除
 * @param name Cookie名
 */
export function deleteCookie(name: string): void {
  document.cookie = `${name}=; path=/; max-age=0`;
}
