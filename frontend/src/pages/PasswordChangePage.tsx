import React, { useState } from 'react';
import { useLocation, useNavigate, Navigate } from 'react-router-dom';
import axios from 'axios';
import apiClient from '../lib/api';

interface ChangePasswordResponse {
  success: boolean;
  message: string;
}

interface LocationState {
  session: string;
  username: string;
}

function PasswordChangePage() {
  const location = useLocation();
  const navigate = useNavigate();
  const state = location.state as LocationState | null;

  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState('');
  const [isError, setIsError] = useState(false);

  // stateなしで直接アクセスされた場合はログイン画面へリダイレクト
  if (!state?.session || !state?.username) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    if (!newPassword || !confirmPassword) {
      setMessage('新しいパスワードを入力してください');
      setIsError(true);
      return;
    }

    if (newPassword !== confirmPassword) {
      setMessage('パスワードが一致しません');
      setIsError(true);
      return;
    }

    setLoading(true);
    setMessage('');
    setIsError(false);

    try {
      const response = await apiClient.post<ChangePasswordResponse>(
        '/new-password',
        {
          username: state.username,
          new_password: newPassword,
          session: state.session,
        }
      );

      if (response.data.success) {
        // 成功: トークンはhttpOnly Cookieにセット済みのためそのままダッシュボードへ
        navigate('/dashboard');
      } else {
        setMessage(response.data.message || 'パスワードの変更に失敗しました');
        setIsError(true);
      }
    } catch (error) {
      setMessage('パスワードの変更に失敗しました');
      setIsError(true);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-container">
      <form className="login-form" onSubmit={handleSubmit}>
        <h1>パスワード変更</h1>
        <p className="info-text">
          初回ログインのため、新しいパスワードを設定してください
        </p>

        <div className="form-group">
          <label htmlFor="new-password">新しいパスワード</label>
          <input
            type="password"
            id="new-password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="新しいパスワードを入力"
            disabled={loading}
            required
          />
        </div>

        <div className="form-group">
          <label htmlFor="confirm-password">パスワード（確認）</label>
          <input
            type="password"
            id="confirm-password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            placeholder="パスワードを再入力"
            disabled={loading}
            required
          />
        </div>

        <button type="submit" className="login-button" disabled={loading}>
          {loading ? '変更中...' : 'パスワードを変更する'}
        </button>

        <button
          type="button"
          className="login-button"
          onClick={() => navigate('/')}
          disabled={loading}
          style={{ marginTop: '10px', background: '#6c757d' }}
        >
          ログイン画面に戻る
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

export default PasswordChangePage;
