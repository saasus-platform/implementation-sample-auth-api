import React, { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import axios from 'axios';
import apiClient from '../lib/api';
import MFASettings from './MFASettings';

interface UserInfo { id: string; email: string; sign_in_id: string }

function DashboardPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const deviceNotice = (location.state as { notice?: string } | null)?.notice;
  const [user, setUser] = useState<UserInfo | null>(null);
  const [message, setMessage] = useState('ユーザー情報を取得しています...');
  useEffect(() => {
    let active = true;
    apiClient.get('/userinfo').then(({ data }) => {
      if (!active) return;
      if (data.success && data.user_info) { setUser(data.user_info); setMessage(''); }
      else setMessage('ユーザー情報を取得できませんでした。');
    }).catch(error => {
      if (!active) return;
      if (axios.isAxiosError(error) && error.response?.status === 401) navigate('/', { replace: true, state: { notice: 'セッションの有効期限が切れました。再度ログインしてください。' } });
      else setMessage('ユーザー情報を取得できませんでした。');
    });
    return () => { active = false; };
  }, [navigate]);
  const logout = async () => {
    try { await apiClient.post('/logout', {}); navigate('/', { replace: true }); }
    catch { setMessage('ログアウトできませんでした。もう一度お試しください。'); }
  };
  return <div className="login-container"><div className="login-form">
    <h1>ダッシュボード</h1>
    {message && <p role="status">{message}</p>}
    {deviceNotice && <p role="status">{deviceNotice}</p>}
    {user && <><p>ログインに成功しました</p><p>ユーザー ID: {user.id}</p>{user.sign_in_id ? <p>ログインID: {user.sign_in_id}</p> : <p>メールアドレス: {user.email}</p>}</>}
    {user && <MFASettings account={user.email || user.sign_in_id || user.id} />}
    <button type="button" className="login-button" onClick={logout}>ログアウト</button>
  </div></div>;
}
export default DashboardPage;
