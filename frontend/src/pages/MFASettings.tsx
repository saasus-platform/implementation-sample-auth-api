import React, { useCallback, useEffect, useState } from 'react';
import axios from 'axios';
import { QRCodeSVG } from 'qrcode.react';
import apiClient from '../lib/api';

type Settings = {
  enabled: boolean;
  method?: string;
  email_available: boolean;
  email_unavailable_reason: string;
};

function MFASettings({ account }: { account: string }) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [secret, setSecret] = useState('');
  const [code, setCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState('');

  const refresh = useCallback(async () => {
    const { data } = await apiClient.get<Settings>('/mfa/settings');
    setSettings(data);
  }, []);

  useEffect(() => {
    refresh().catch(() => setMessage('MFA 設定を取得できませんでした。ログイン状態を確認してください。'));
  }, [refresh]);

  const run = async (path: string, body: object = {}) => {
    setLoading(true);
    setMessage('');
    try {
      const { data } = await apiClient.post(path, body);
      if (path === '/mfa/setup') {
        setSecret(data.secret_code);
      } else {
        setSecret('');
        setCode('');
        setMessage(data.message);
        await refresh();
      }
    } catch (error) {
      setMessage(axios.isAxiosError(error) && error.response?.data?.message || 'MFA の設定に失敗しました。');
    } finally {
      setLoading(false);
    }
  };

  // セットアップキーを認証アプリが読み取れる otpauth URL にする。
  const otpAuthUrl = `otpauth://totp/${encodeURIComponent(`SaaSus:${account}`)}?secret=${encodeURIComponent(secret)}&issuer=SaaSus`;
  const methodName = settings?.method === 'email' ? 'メール' : settings?.method === 'softwareToken' ? '認証アプリ' : '不明';

  return (
    <section aria-labelledby="mfa-settings-title" style={{ marginTop: 24 }}>
      <h2 id="mfa-settings-title">多要素認証（MFA）</h2>
      {!settings ? <p>設定を取得しています。</p> : <>
        <p>現在の設定: {settings.enabled ? `有効（${methodName}）` : '無効'}</p>
        {!secret && <button type="button" className="login-button" disabled={loading} onClick={() => run('/mfa/setup')}>
          認証アプリを設定する
        </button>}
        {secret && <form className="mfa-setup" onSubmit={e => { e.preventDefault(); run('/mfa/setup/verify', { code }); }}>
          <h3>認証アプリの設定</h3>
          <p>1. 認証アプリで QR コードを読み取ってください。</p>
          <div className="mfa-qr"><QRCodeSVG value={otpAuthUrl} size={200} title="認証アプリ登録用 QR コード" /></div>
          <details className="mfa-manual">
            <summary>QR コードを読み取れない場合</summary>
            <p>認証アプリの手動登録で、次のキーを入力してください。キーは他の人に教えないでください。</p>
            <label htmlFor="mfa-secret">セットアップキー</label>
            <textarea id="mfa-secret" value={secret} readOnly autoComplete="off" rows={3} />
          </details>
          <div className="form-group mfa-code">
            <label htmlFor="setup-code">2. 認証アプリの6桁のコード</label>
            <input id="setup-code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={e => setCode(e.target.value)} pattern="[0-9]{6}" required />
          </div>
          <div className="mfa-actions">
            <button type="submit" className="login-button" disabled={loading}>認証アプリを有効にする</button>
            <button type="button" className="mfa-cancel" disabled={loading} onClick={() => { setSecret(''); setCode(''); }}>キャンセル</button>
          </div>
        </form>}
        {!secret && <>
        <button type="button" className="login-button" style={{ marginTop: 12 }} disabled={loading || !settings.email_available} onClick={() => run('/mfa/settings/email')}>
          メール方式を有効にする
        </button>
        {!settings.email_available && <p>{settings.email_unavailable_reason}</p>}
        {settings.enabled && <button type="button" className="login-button" style={{ marginTop: 12 }} disabled={loading} onClick={() => { if (window.confirm('多要素認証を無効にしますか？')) run('/mfa/settings/disable'); }}>
          多要素認証を無効にする
        </button>}
        <p>認証手段を利用できなくなった場合は管理者にお問い合わせください。</p>
        </>}
      </>}
      {message && <p role="status">{message}</p>}
    </section>
  );
}

export default MFASettings;
