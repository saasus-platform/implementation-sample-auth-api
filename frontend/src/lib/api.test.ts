import apiClient from './api';

jest.mock('axios', () => {
  const client: any = jest.fn();
  client.post = jest.fn();
  client.interceptors = { request: { use: jest.fn() }, response: { use: jest.fn() } };
  return { __esModule: true, default: { create: () => client, isAxiosError: (error: any) => !!error?.isAxiosError } };
});

const onError = (apiClient.interceptors.response.use as jest.Mock).mock.calls[0][1] as (error: any) => Promise<any>;
const client = apiClient as jest.Mocked<typeof apiClient>;
const onRequest = (apiClient.interceptors.request.use as jest.Mock).mock.calls[0][0];

beforeEach(() => { (apiClient as unknown as jest.Mock).mockReset(); client.post.mockReset(); });

test('401 でリフレッシュして元の API を一度再試行する', async () => {
  client.post.mockResolvedValueOnce({});
  (apiClient as unknown as jest.Mock).mockResolvedValueOnce({ data: 'ok' });
  const request = { url: '/userinfo', method: 'get' };
  await expect(onError({ config: request, response: { status: 401 } })).resolves.toEqual({ data: 'ok' });
  expect(client.post).toHaveBeenCalledWith('/refresh', {});
  expect(apiClient).toHaveBeenCalledWith(expect.objectContaining({ url: '/userinfo', _retried: true }));
});

test('SaaSus の障害による 502 ではリフレッシュしない', async () => {
  const error = { config: { url: '/userinfo' }, response: { status: 502 } };
  await expect(onError(error)).rejects.toBe(error);
  expect(client.post).not.toHaveBeenCalled();
});

test('リフレッシュが 401 の場合にセッション切れを通知する', async () => {
  const expired = { isAxiosError: true, response: { status: 401 } };
  client.post.mockRejectedValueOnce(expired);
  const listener = jest.fn();
  window.addEventListener('session-expired', listener);
  try {
    await expect(onError({ config: { url: '/userinfo' }, response: { status: 401 } })).rejects.toBe(expired);
    expect(listener).toHaveBeenCalledTimes(1);
  } finally {
    window.removeEventListener('session-expired', listener);
  }
});

test('リクエストにタブ単位の Trace ID とクエリを含まない画面パスを付ける', () => {
  const trace = 'b6769956-f2f3-4321-a321-c54b571a5371';
  sessionStorage.setItem('SaaSusTraceId', trace);
  window.history.replaceState({}, '', '/dashboard?code=secret');
  try {
    const first = onRequest({ headers: {} });
    const second = onRequest({ headers: {} });
    expect(first.headers['X-SaaSus-Trace-Id']).toBe(trace);
    expect(second.headers['X-SaaSus-Trace-Id']).toBe(trace);
    expect(first.headers['X-SaaSus-Referer']).toBe('/dashboard');
  } finally {
    sessionStorage.removeItem('SaaSusTraceId');
    window.history.replaceState({}, '', '/');
  }
});
