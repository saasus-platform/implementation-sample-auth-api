import React, { useState, useMemo, useEffect } from 'react';
import { useNavigate, useSearchParams, useLocation } from 'react-router-dom';
import axios from 'axios';
import apiClient from '../lib/api';
import { completeDeviceAuthentication, getDevice } from '../lib/deviceAuth';
import { SRPAuthHelper, getNowString } from '../lib/srpAuth';

// バックエンドの実際のレスポンス形状（snake_case）
interface ChallengeApiResponse {
  success: boolean;
  message: string;
  srp_b?: string;
  salt?: string;
  secret_block?: string;
  pool_name?: string;
  username?: string;
  session?: string;
  challenge_name?: string;
}

interface VerifyApiResponse {
  success: boolean;
  message: string;
  challenge_name?: string;
  session?: string;
  username?: string;
  device_warning?: string;
}

type LoginMode = 'standard' | 'tenantDomain';

function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams] = useSearchParams();

  // URLクエリパラメータからtenant_idを取得（ID認証用）
  const tenantIdFromUrl = useMemo(() => searchParams.get('tenant_id') || '', [searchParams]);
  const hasTenantIdInUrl = tenantIdFromUrl !== '';

  // 通常のログインと、テナント属性からメールアドレスを組み立てる応用例を切り替える。
  const [loginMode, setLoginMode] = useState<LoginMode>(hasTenantIdInUrl ? 'tenantDomain' : 'standard');

  // メールアドレスまたは SaaSus のログイン ID
  const [account, setAccount] = useState('');

  // ID認証用
  const [userId, setUserId] = useState('');
  const [tenantId, setTenantId] = useState(tenantIdFromUrl);

  // 共通
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState((location.state as { notice?: string } | null)?.notice || '');
  const [isError, setIsError] = useState(false);
  const [deviceMode, setDeviceMode] = useState('');
  const [rememberDevice, setRememberDevice] = useState(false);
  useEffect(() => {
    apiClient.get('/device/settings').then(({ data }) => setDeviceMode(data.mode)).catch(() => setDeviceMode('unavailable'));
  }, []);

  const handleSubmit = async (e: React.FormEvent, deviceRetry = false) => {
    e.preventDefault();

    if (loginMode === 'standard') {
      if (!account || !password) {
        setMessage('メールアドレスまたはログイン ID とパスワードを入力してください');
        setIsError(true);
        return;
      }
    } else {
      if (!userId || !password) {
        setMessage('ユーザー名とパスワードを入力してください');
        setIsError(true);
        return;
      }
      if (!tenantId) {
        setMessage('テナントIDを入力してください');
        setIsError(true);
        return;
      }
    }

    setLoading(true);
    setMessage('');
    setIsError(false);

    try {
      // Step 1: SRP_A を生成
      const srpHelper = new SRPAuthHelper();
      const srpA = srpHelper.getLargeAValue();

      // Step 2: チャレンジリクエスト（ログインモードに応じてエンドポイントとパラメータを切り替え）
      const challengeEndpoint = loginMode === 'tenantDomain' ? '/challenge-id' : '/challenge';
      const challengeBody = loginMode === 'tenantDomain'
        ? { user_id: userId, tenant_id: tenantId, srp_a: srpA }
        : { username: account, srp_a: srpA };

      const challengeResponse = await apiClient.post<ChallengeApiResponse>(
        challengeEndpoint,
        challengeBody
      );

      if (!challengeResponse.data.success) {
        setMessage(challengeResponse.data.message);
        setIsError(true);
        return;
      }

      // Step 3: HKDF キーと署名を計算（パスワードはブラウザ内でのみ使用）
      const hkdfKey = srpHelper.getPasswordAuthenticationKey(
        challengeResponse.data.pool_name!,
        challengeResponse.data.username!,
        password,
        challengeResponse.data.srp_b!,
        challengeResponse.data.salt!
      );

      const dateNow = getNowString();
      const signature = srpHelper.getSignature(
        challengeResponse.data.pool_name!,
        challengeResponse.data.username!,
        challengeResponse.data.secret_block!,
        dateNow,
        hkdfKey
      );

      // Step 4: 検証リクエスト（verify は共通）
      const verifyResponse = await apiClient.post<VerifyApiResponse>(
        '/verify',
        {
          username: challengeResponse.data.username!,
          signature,
          timestamp: dateNow,
          secret_block: challengeResponse.data.secret_block!,
          session: challengeResponse.data.session || '',
          // 記憶済み端末がある場合は、パスワード検証時に端末キーを渡す。
          device_key: getDevice(challengeResponse.data.username!)?.key,
        }
      );

      // 端末認証が必要な場合は続けて処理し、新しい端末があれば登録する。
      verifyResponse.data = await completeDeviceAuthentication(verifyResponse.data, challengeResponse.data.username!, rememberDevice);

      // 選択した端末記憶の設定は、追加認証の画面へ引き継ぐ。
      // NEW_PASSWORD_REQUIRED チャレンジの検知（初回ログイン時の仮パスワード）
      if (verifyResponse.data.challenge_name === 'NEW_PASSWORD_REQUIRED') {
        navigate('/change-password', {
          state: {
            session: verifyResponse.data.session,
            username: verifyResponse.data.username,
            remember_device: rememberDevice,
          },
        });
        return;
      }

      if (verifyResponse.data.challenge_name) {
        if (['SOFTWARE_TOKEN_MFA', 'EMAIL_OTP'].includes(verifyResponse.data.challenge_name)) {
          navigate('/mfa', { state: { ...verifyResponse.data, remember_device: rememberDevice } });
        } else {
          setMessage('対応していない認証チャレンジです。');
          setIsError(true);
        }
        return;
      }

      if (verifyResponse.data.success) {
        navigate('/dashboard', { state: { notice: verifyResponse.data.device_warning } });
      } else {
        setMessage(verifyResponse.data.message);
        setIsError(true);
      }
    } catch (error) {
      if (axios.isAxiosError(error) && error.response?.status === 409 && error.response.data?.device_retry && !deviceRetry) {
        await handleSubmit(e, true);
        return;
      }
      if (axios.isAxiosError(error)) {
        if (error.response) {
          setMessage(error.response.data?.message || '認証に失敗しました');
        } else if (error.request) {
          setMessage('サーバーに接続できませんでした');
        } else {
          setMessage('リクエストの送信に失敗しました');
        }
      } else {
        setMessage('予期しないエラーが発生しました: ' + (error as Error).message);
      }
      setIsError(true);
    } finally {
      setLoading(false);
    }
  };

  const handleTabChange = (mode: LoginMode) => {
    setLoginMode(mode);
    setMessage('');
    setIsError(false);
  };

  return (
    <div className="login-container">
      <form className="login-form" onSubmit={handleSubmit}>
        <h1>サインイン</h1>

        {/* ログインモード切り替えタブ */}
        <div className="login-tabs">
          <button
            type="button"
            className={`login-tab ${loginMode === 'standard' ? 'active' : ''}`}
            onClick={() => handleTabChange('standard')}
            disabled={loading}
          >
            メール / ID
          </button>
          <button
            type="button"
            className={`login-tab ${loginMode === 'tenantDomain' ? 'active' : ''}`}
            onClick={() => handleTabChange('tenantDomain')}
            disabled={loading}
          >
            ユーザー名＋テナント
          </button>
        </div>

        {/* メールアドレスとログイン ID は同じ API に渡す。 */}
        {loginMode === 'standard' && (
          <div className="form-group">
            <label htmlFor="account">メールアドレスまたはログイン ID</label>
            <input
              type="text"
              id="account"
              value={account}
              onChange={(e) => setAccount(e.target.value)}
              disabled={loading}
              autoComplete="username"
              required
            />
          </div>
        )}

        {/* ID認証フォーム */}
        {loginMode === 'tenantDomain' && (
          <>
            <p className="info-text">
              応用例：テナント属性の login_domain とユーザー名からメールアドレスを組み立ててログインします。利用には事前設定が必要です。
            </p>
            {hasTenantIdInUrl && (
              <p className="tenant-info">
                テナントID: <strong>{tenantIdFromUrl}</strong>（URLパラメータから取得）
              </p>
            )}

            <div className="form-group">
              <label htmlFor="userId">ユーザー名（@より前の部分）</label>
              <input
                type="text"
                id="userId"
                value={userId}
                onChange={(e) => setUserId(e.target.value)}
                placeholder="例: taro"
                disabled={loading}
                autoComplete="username"
                required
              />
            </div>

            {!hasTenantIdInUrl && (
              <div className="form-group">
                <label htmlFor="tenantId">テナントID</label>
                <input
                  type="text"
                  id="tenantId"
                  value={tenantId}
                  onChange={(e) => setTenantId(e.target.value)}
                  placeholder="テナントIDを入力"
                  disabled={loading}
                  required
                />
              </div>
            )}
          </>
        )}

        {/* パスワード（共通） */}
        <div className="form-group">
          <label htmlFor="password">パスワード</label>
          <input
            type="password"
            id="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="パスワードを入力"
            disabled={loading}
            autoComplete="current-password"
            required
          />
        </div>

        {deviceMode === 'userOptIn' && <label><input type="checkbox" checked={rememberDevice} onChange={e => setRememberDevice(e.target.checked)} disabled={loading} /> この端末を記憶する</label>}
        {deviceMode === 'unavailable' && <p role="status">端末記憶の設定を確認できませんでした。</p>}
        <button type="submit" className="login-button" disabled={loading}>
          {loading ? 'サインイン中...' : 'サインイン'}
        </button>

        {message && (
          <div className={isError ? 'error-message' : 'success-message'}>
            {message}
          </div>
        )}
      </form>
    </div>
  );
}

export default LoginPage;
