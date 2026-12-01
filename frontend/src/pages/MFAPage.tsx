import React, { useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import axios from 'axios';
import apiClient from '../lib/api';
import { completeDeviceAuthentication, getDevice } from '../lib/deviceAuth';

interface Challenge {
  username: string;
  session: string;
  challenge_name: string;
  remember_device?: boolean;
}

function MFAPage() {
  const { state } = useLocation();
  const navigate = useNavigate();
  const challenge = state as Challenge | null;
  const [code, setCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState('');

  if (!challenge?.username || !challenge.session || !['SOFTWARE_TOKEN_MFA', 'EMAIL_OTP'].includes(challenge.challenge_name)) {
    return <Navigate to="/" replace />;
  }

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setMessage('');
    try {
      // session は MFA チャレンジの応答として、受け取った値をそのまま渡す。
      const response = await apiClient.post('/mfa', { username: challenge.username, session: challenge.session, challenge_name: challenge.challenge_name, code, device_key: getDevice(challenge.username)?.key });
      // MFA の後に端末認証が必要になる場合がある。
      response.data = await completeDeviceAuthentication(response.data, challenge.username, !!challenge.remember_device);
      if (response.data.challenge_name) {
        setMessage('対応していない認証チャレンジです。');
      } else if (response.data.success) {
        navigate('/dashboard', { replace: true, state: { notice: response.data.device_warning } });
      } else {
        setMessage('認証に失敗しました。もう一度ログインしてください。');
      }
    } catch (error) {
      if (axios.isAxiosError(error) && error.response?.status === 409 && error.response.data?.device_retry) {
        navigate('/', { state: { notice: '端末情報を確認できませんでした。もう一度ログインしてください。' } });
        return;
      }
      setMessage(axios.isAxiosError(error) && error.response?.data?.message || '認証コードを確認できませんでした。コードと有効期限を確認してください。');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-container">
      <form className="login-form" onSubmit={submit}>
        <h1>認証コードの入力</h1>
        <p className="info-text">
          {challenge.challenge_name === 'SOFTWARE_TOKEN_MFA'
            ? '認証アプリのコードを入力してください。'
            : '送信された認証コードを入力してください。'}
        </p>
        <div className="form-group">
          <label htmlFor="mfa-code">認証コード</label>
          <input id="mfa-code" value={code} onChange={e => setCode(e.target.value)} autoComplete="one-time-code" inputMode="numeric" required disabled={loading} />
        </div>
        <button className="login-button" type="submit" disabled={loading}>
          {loading ? '認証中...' : '認証する'}
        </button>
        <button className="login-button" type="button" onClick={() => navigate('/')} disabled={loading} style={{ marginTop: 10, background: '#6c757d' }}>
          ログイン画面に戻る
        </button>
        {message && <div role="alert" className="error-message">{message}</div>}
      </form>
    </div>
  );
}

export default MFAPage;
