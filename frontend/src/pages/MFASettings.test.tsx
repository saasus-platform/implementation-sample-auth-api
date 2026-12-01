import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import MFASettings from './MFASettings';
import apiClient from '../lib/api';

jest.mock('axios', () => ({ __esModule: true, default: { isAxiosError: jest.fn() } }));
jest.mock('../lib/api', () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));
jest.mock('qrcode.react', () => ({ QRCodeSVG: ({ value }: { value: string }) => <div data-testid="qr-code" data-value={value} /> }));

it('shows a locally generated registration QR code and a manual key', async () => {
  const post = apiClient.post as jest.Mock;
  (apiClient.get as jest.Mock).mockResolvedValueOnce({ data: { enabled: false, email_available: true } });
  post.mockResolvedValueOnce({ data: { secret_code: 'TESTSECRET' } });
  render(<MFASettings account="user@example.com" />);
  fireEvent.click(await screen.findByRole('button', { name: '認証アプリを設定する' }));
  await waitFor(() => expect(screen.getByTestId('qr-code').getAttribute('data-value')).toBe('otpauth://totp/SaaSus%3Auser%40example.com?secret=TESTSECRET&issuer=SaaSus'));
  expect((screen.getByLabelText('セットアップキー') as HTMLInputElement).value).toBe('TESTSECRET');
  fireEvent.click(screen.getByRole('button', { name: 'キャンセル' }));
  expect(screen.queryByTestId('qr-code')).toBeNull();
});
