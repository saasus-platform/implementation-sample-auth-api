import axios from 'axios';

const API_ENDPOINT = process.env.REACT_APP_API_ENDPOINT || 'http://localhost';

// 認証 Cookie を使う API は、このインスタンスから呼び出す。
export const apiClient = axios.create({
  baseURL: API_ENDPOINT,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
});

// 同じタブの操作を SaaSus の API ログまで追えるようにする。
function getTraceId(): string {
  try {
    const existing = sessionStorage.getItem('SaaSusTraceId');
    if (existing) return existing;
    const traceId = crypto.randomUUID();
    sessionStorage.setItem('SaaSusTraceId', traceId);
    return traceId;
  } catch {
    return crypto.randomUUID();
  }
}

apiClient.interceptors.request.use(config => {
  config.headers['X-SaaSus-Trace-Id'] = getTraceId();
  // URL のクエリには認証情報などが含まれる場合があるため、パスだけを送る。
  config.headers['X-SaaSus-Referer'] = window.location.pathname;
  return config;
});

// 認証が必要な API の 401 に限り、トークン更新を試す。
// ログインやリフレッシュ自体の失敗では再試行しない。
const protectedPaths = [
  '/userinfo',
  '/mfa/settings',
  '/mfa/setup',
  '/mfa/setup/verify',
  '/mfa/settings/email',
  '/mfa/settings/disable',
  '/device/confirm',
];

// 同じタブで複数のリクエストが失敗しても、更新要求は１回にまとめる。
let refreshing: Promise<void> | null = null;

apiClient.interceptors.response.use(
  response => response,
  async error => {
    const request = error.config;
    if (!request || error.response?.status !== 401 || request._retried || !protectedPaths.includes(request.url)) {
      return Promise.reject(error);
    }

    // 更新しても 401 が返る場合に、再試行を繰り返さない。
    request._retried = true;
    if (!refreshing) {
      refreshing = apiClient.post('/refresh', {})
        .then(() => {})
        .finally(() => { refreshing = null; });
    }

    try {
      await refreshing;
      return apiClient(request);
    } catch (refreshError) {
      if (axios.isAxiosError(refreshError) && refreshError.response?.status === 401) {
        window.dispatchEvent(new Event('session-expired'));
      }
      return Promise.reject(refreshError);
    }
  }
);

export default apiClient;
