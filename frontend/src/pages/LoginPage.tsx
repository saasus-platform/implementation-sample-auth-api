import React, { useState, useMemo } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import axios from 'axios';
import apiClient from '../lib/api';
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
}

type LoginMode = 'email' | 'id';

function LoginPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  // URLクエリパラメータからtenant_idを取得（ID認証用）
  const tenantIdFromUrl = useMemo(() => searchParams.get('tenant_id') || '', [searchParams]);
  const hasTenantIdInUrl = tenantIdFromUrl !== '';

  // ログインモード（メールアドレス or ID認証）
  const [loginMode, setLoginMode] = useState<LoginMode>(hasTenantIdInUrl ? 'id' : 'email');

  // メールアドレス認証用
  const [email, setEmail] = useState('');

  // ID認証用
  const [userId, setUserId] = useState('');
  const [tenantId, setTenantId] = useState(tenantIdFromUrl);

  // 共通
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState('');
  const [isError, setIsError] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    if (loginMode === 'email') {
      if (!email || !password) {
        setMessage('メールアドレスとパスワードを入力してください');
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
      const challengeEndpoint = loginMode === 'email' ? '/challenge' : '/challenge-id';
      const challengeBody = loginMode === 'email'
        ? { email, srp_a: srpA }
        : { user_id: userId, tenant_id: tenantId, srp_a: srpA };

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
        }
      );

      // NEW_PASSWORD_REQUIRED チャレンジの検知（初回ログイン時の仮パスワード）
      if (verifyResponse.data.challenge_name === 'NEW_PASSWORD_REQUIRED') {
        navigate('/change-password', {
          state: {
            session: verifyResponse.data.session,
            username: verifyResponse.data.username,
          },
        });
        return;
      }

      if (verifyResponse.data.success) {
        navigate('/dashboard');
      } else {
        setMessage(verifyResponse.data.message);
        setIsError(true);
      }
    } catch (error) {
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
        <h1>サインイン（SRP認証）</h1>
        <p className="info-text">
          パスワードはブラウザ内でのみ使用され、サーバーに送信されません
        </p>

        {/* ログインモード切り替えタブ */}
        <div className="login-tabs">
          <button
            type="button"
            className={`login-tab ${loginMode === 'email' ? 'active' : ''}`}
            onClick={() => handleTabChange('email')}
            disabled={loading}
          >
            メールアドレス
          </button>
          <button
            type="button"
            className={`login-tab ${loginMode === 'id' ? 'active' : ''}`}
            onClick={() => handleTabChange('id')}
            disabled={loading}
          >
            ID認証
          </button>
        </div>

        {/* メールアドレス認証フォーム */}
        {loginMode === 'email' && (
          <div className="form-group">
            <label htmlFor="email">メールアドレス</label>
            <input
              type="email"
              id="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="example@example.com"
              disabled={loading}
              autoComplete="email"
              required
            />
          </div>
        )}

        {/* ID認証フォーム */}
        {loginMode === 'id' && (
          <>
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
