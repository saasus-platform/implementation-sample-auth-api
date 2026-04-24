import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import apiClient from '../lib/api';

interface UserInfo {
  id: string;
  email: string;
  tenants?: any[];
  [key: string]: any;
}

interface GetUserInfoResponse {
  success: boolean;
  message: string;
  user_info?: UserInfo;
}

interface TokenInfo {
  access_token: string;
  id_token: string;
  refresh_token: string;
}

interface GetTokenInfoResponse {
  success: boolean;
  message: string;
  access_token?: string;
  id_token?: string;
  refresh_token?: string;
}

function DashboardPage() {
  const navigate = useNavigate();

  const [userInfo, setUserInfo] = useState<UserInfo | null>(null);
  const [loadingUserInfo, setLoadingUserInfo] = useState(false);
  const [userInfoMessage, setUserInfoMessage] = useState('');
  const [isUserInfoError, setIsUserInfoError] = useState(false);

  const [tokenInfo, setTokenInfo] = useState<TokenInfo | null>(null);
  const [loadingTokenInfo, setLoadingTokenInfo] = useState(false);
  const [tokenInfoMessage, setTokenInfoMessage] = useState('');
  const [isTokenInfoError, setIsTokenInfoError] = useState(false);

  useEffect(() => {
    handleGetUserInfo();
    handleGetTokenInfo();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleGetUserInfo = async () => {
    setLoadingUserInfo(true);
    setUserInfoMessage('');
    setIsUserInfoError(false);
    setUserInfo(null);

    try {
      // Cookieにid_tokenが含まれるためリクエストボディは不要
      const response = await apiClient.post<GetUserInfoResponse>(
        '/userinfo',
        {}
      );

      if (response.data.success && response.data.user_info) {
        setUserInfo(response.data.user_info);
        setUserInfoMessage('ユーザー情報を取得しました');
        setIsUserInfoError(false);
      } else {
        setUserInfoMessage(response.data.message);
        setIsUserInfoError(true);
      }
    } catch (error) {
      if (axios.isAxiosError(error)) {
        if (error.response) {
          setUserInfoMessage(error.response.data?.message || 'ユーザー情報の取得に失敗しました');
        } else if (error.request) {
          setUserInfoMessage('サーバーに接続できませんでした');
        } else {
          setUserInfoMessage('リクエストの送信に失敗しました');
        }
      } else {
        setUserInfoMessage('予期しないエラーが発生しました');
      }
      setIsUserInfoError(true);
    } finally {
      setLoadingUserInfo(false);
    }
  };

  const handleGetTokenInfo = async () => {
    setLoadingTokenInfo(true);
    setTokenInfoMessage('');
    setIsTokenInfoError(false);
    setTokenInfo(null);

    try {
      const response = await apiClient.post<GetTokenInfoResponse>('/tokeninfo', {});

      if (response.data.success) {
        setTokenInfo({
          access_token: response.data.access_token || '',
          id_token: response.data.id_token || '',
          refresh_token: response.data.refresh_token || '',
        });
        setTokenInfoMessage('トークン情報を取得しました');
        setIsTokenInfoError(false);
      } else {
        setTokenInfoMessage(response.data.message);
        setIsTokenInfoError(true);
      }
    } catch (error) {
      if (axios.isAxiosError(error)) {
        if (error.response) {
          setTokenInfoMessage(error.response.data?.message || 'トークン情報の取得に失敗しました');
        } else if (error.request) {
          setTokenInfoMessage('サーバーに接続できませんでした');
        } else {
          setTokenInfoMessage('リクエストの送信に失敗しました');
        }
      } else {
        setTokenInfoMessage('予期しないエラーが発生しました');
      }
      setIsTokenInfoError(true);
    } finally {
      setLoadingTokenInfo(false);
    }
  };

  const handleLogout = async () => {    try {
      await apiClient.post('/logout');
    } catch (e) {
      // ネットワークエラーでも画面遷移する
    }
    navigate('/');
  };

  return (
    <div className="login-container">
      <div className="login-form">
        <h1>ダッシュボード</h1>
        <p className="info-text">ログインに成功しました</p>

        {loadingUserInfo && <p className="info-text">ユーザー情報取得中...</p>}

        {userInfoMessage && (
          <div className={isUserInfoError ? 'error-message' : 'success-message'}>
            {userInfoMessage}
          </div>
        )}

        {userInfo && (
          <div className="token-info" style={{ marginTop: '20px' }}>
            <h3>ユーザー情報</h3>
            <div className="token-item">
              <label>User ID:</label>
              <input
                type="text"
                value={userInfo.id}
                readOnly
                className="token-textarea"
              />
            </div>
            <div className="token-item">
              <label>Email:</label>
              <input
                type="text"
                value={userInfo.email}
                readOnly
                className="token-textarea"
              />
            </div>
            <div className="token-item">
              <label>詳細情報:</label>
              <textarea
                value={JSON.stringify(userInfo, null, 2)}
                readOnly
                rows={10}
                className="token-textarea"
              />
            </div>
          </div>
        )}

        {/* トークン情報 */}
        {loadingTokenInfo && <p className="info-text">トークン情報取得中...</p>}

        {tokenInfoMessage && (
          <div className={isTokenInfoError ? 'error-message' : 'success-message'}>
            {tokenInfoMessage}
          </div>
        )}

        {tokenInfo && (
          <div className="token-info" style={{ marginTop: '20px' }}>
            <h3>トークン情報</h3>
            <div className="token-item">
              <label>Access Token:</label>
              <textarea
                value={tokenInfo.access_token}
                readOnly
                rows={4}
                className="token-textarea"
              />
            </div>
            <div className="token-item">
              <label>ID Token:</label>
              <textarea
                value={tokenInfo.id_token}
                readOnly
                rows={4}
                className="token-textarea"
              />
            </div>
            {tokenInfo.refresh_token && (
              <div className="token-item">
                <label>Refresh Token:</label>
                <textarea
                  value={tokenInfo.refresh_token}
                  readOnly
                  rows={4}
                  className="token-textarea"
                />
              </div>
            )}
          </div>
        )}
        {/* ログアウトボタン */}
        <button
          type="button"
          className="login-button"
          onClick={handleLogout}
          style={{ marginTop: '20px', background: '#dc3545' }}
        >
          ログアウト
        </button>
      </div>

       
    </div>
  );
}

export default DashboardPage;
