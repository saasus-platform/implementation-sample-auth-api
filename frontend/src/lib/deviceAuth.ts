import axios from 'axios';
import apiClient from './api';
import { createDeviceVerifier, getNowString, SRPAuthHelper } from './srpAuth';

type Device = { key: string; group: string; password: string };
type AuthResult = {
  success: boolean;
  message: string;
  username?: string;
  session?: string;
  challenge_name?: string;
  device_remembering?: string;
  device_warning?: string;
  new_device_metadata?: { device_key?: string; device_group_key?: string };
};

// 端末認証用の情報はユーザーごとに保持し、ログアウト後の再ログインにも利用する。
const storageKey = (username: string) => `sample.device.${username}`;

export function getDevice(username: string): Device | null {
  try {
    const raw = localStorage.getItem(storageKey(username));
    if (!raw) return null;
    const device = JSON.parse(raw) as Device;
    return device.key && device.group && device.password ? device : null;
  } catch { return null; }
}

// 端末チャレンジと新しい端末の登録は各ログイン画面から共通して処理する。
export async function completeDeviceAuthentication(result: AuthResult, username: string, remember: boolean): Promise<AuthResult> {
  const device = getDevice(username);
  if (result.challenge_name === 'DEVICE_SRP_AUTH') {
    if (!device) throw new Error('端末情報を確認できません。もう一度ログインしてください。');
    try {
      // 保存した端末パスワードから署名を生成する。パスワード自体は送信しない。
      const srp = new SRPAuthHelper();
      const start = await apiClient.post('/device/challenge', { username, device_key: device.key, session: result.session, srp_a: srp.getLargeAValue() });
      const params = start.data.challenge_parameters;
      if (!params?.SRP_B || !params?.SALT || !params?.SECRET_BLOCK) throw new Error('端末認証の応答が不正です。');
      const key = srp.getPasswordAuthenticationKey(device.group, device.key, device.password, params.SRP_B, params.SALT);
      const timestamp = getNowString();
      const signature = srp.getSignature(device.group, device.key, params.SECRET_BLOCK, timestamp, key);
      const verified = await apiClient.post<AuthResult>('/device/verify', { username, device_key: device.key, session: start.data.session || '', signature, secret_block: params.SECRET_BLOCK, timestamp });
      result = verified.data;
    } catch (error) {
      // 端末情報が拒否された場合は削除し、通常ログインからやり直す。
      if (axios.isAxiosError(error) && error.response?.status === 409 && error.response.data?.device_retry) {
        localStorage.removeItem(storageKey(username));
      }
      throw error;
    }
  }
  // 認証成功後、新しい端末の検証値を生成して SaaSus に登録する。
  const metadata = result.new_device_metadata;
  if (result.success && metadata) {
    try {
      if (!metadata.device_key || !metadata.device_group_key) throw new Error('端末情報が不足しています');
      const verifier = createDeviceVerifier(metadata.device_group_key, metadata.device_key);
      // 設定が always の場合は常に記憶し、userOptIn は利用者の選択に従う。
      const shouldRemember = result.device_remembering === 'always' || (result.device_remembering === 'userOptIn' && remember);
      // 端末パスワードはブラウザにのみ保存する。
      if (shouldRemember) localStorage.setItem(storageKey(username), JSON.stringify({ key: metadata.device_key, group: metadata.device_group_key, password: verifier.password }));
      try {
        await apiClient.post('/device/confirm', { device_key: metadata.device_key, password_verifier: verifier.passwordVerifier, salt: verifier.salt, remember_device: shouldRemember });
      } catch (error) {
        localStorage.removeItem(storageKey(username));
        throw error;
      }
    } catch {
      result.device_warning = 'ログインしましたが、端末を記憶できませんでした。';
    }
  }
  return result;
}
