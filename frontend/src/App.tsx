import React, { useEffect } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useNavigate } from 'react-router-dom';
import './index.css';
import LoginPage from './pages/LoginPage';
import PasswordChangePage from './pages/PasswordChangePage';
import DashboardPage from './pages/DashboardPage';
import MFAPage from './pages/MFAPage';

function AppRoutes() {
  const navigate = useNavigate();
  useEffect(() => {
    const expired = () => navigate('/', { replace: true, state: { notice: 'セッションの有効期限が切れました。再度ログインしてください。' } });
    window.addEventListener('session-expired', expired);
    return () => window.removeEventListener('session-expired', expired);
  }, [navigate]);
  return <Routes>
    <Route path="/" element={<LoginPage />} />
    <Route path="/change-password" element={<PasswordChangePage />} />
    <Route path="/mfa" element={<MFAPage />} />
    <Route path="/dashboard" element={<DashboardPage />} />
    <Route path="*" element={<Navigate to="/" replace />} />
  </Routes>;
}

function App() {
  return <BrowserRouter><AppRoutes /></BrowserRouter>;
}

export default App;
