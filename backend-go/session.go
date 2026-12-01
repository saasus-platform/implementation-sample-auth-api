package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/labstack/echo/v4"
	"github.com/saasus-platform/saasus-sdk-go/generated/authapi"
)

// secureCookies はローカル開発以外で Cookie に Secure を付ける。
func secureCookies() bool {
	return os.Getenv("APP_ENV") != "local"
}

// maxRefreshCookieAge はブラウザで広く採用されている400日を上限とする。
const maxRefreshCookieAge uint64 = 400 * 24 * 60 * 60

// refreshTokenCookieMaxAge は SaaSus の有効期間を秒に換算し、Cookie の上限を適用する。
func refreshTokenCookieMaxAge(validity authapi.RefreshTokenValidity) (int, error) {
	var multiplier uint64
	switch string(validity.Unit) {
	case "seconds":
		multiplier = 1
	case "minutes":
		multiplier = 60
	case "hours":
		multiplier = 3600
	case "days":
		multiplier = 86400
	default:
		return 0, fmt.Errorf("unsupported refresh token validity unit")
	}
	if validity.Value == 0 {
		return 0, fmt.Errorf("invalid refresh token validity")
	}
	if validity.Value > maxRefreshCookieAge/multiplier {
		return int(maxRefreshCookieAge), nil
	}
	return int(validity.Value * multiplier), nil
}

// refreshTokenWithDeviceKey は SaaSus から取得したアクセストークンの端末キーを付加する。
// JWT の読み取りは署名検証ではなく、認可判定には使用しない。
func refreshTokenWithDeviceKey(refreshToken, accessToken string) (string, error) {
	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("invalid access token format")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("invalid access token payload")
	}
	var claims struct {
		DeviceKey string `json:"device_key"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("invalid access token claims")
	}
	// 提供ログイン画面と同じ形式。SaaSus が端末キーを分割してリフレッシュに使用する。
	if claims.DeviceKey != "" {
		return refreshToken + ".deviceKey." + claims.DeviceKey, nil
	}
	return refreshToken, nil
}

// setTokenCookies は認証トークンを HttpOnly Cookie に保存する。
func setTokenCookies(c echo.Context, creds *authapi.Credentials) error {
	var refreshAge int
	var refreshToken string
	if creds.RefreshToken != nil && *creds.RefreshToken != "" {
		var err error
		refreshToken, err = refreshTokenWithDeviceKey(*creds.RefreshToken, creds.AccessToken)
		if err != nil {
			return err
		}
		settings, err := authClient.GetSignInSettingsWithResponse(c.Request().Context())
		if err != nil || settings == nil || settings.JSON200 == nil {
			return fmt.Errorf("failed to retrieve refresh token validity")
		}
		refreshAge, err = refreshTokenCookieMaxAge(settings.JSON200.RefreshTokenValidity)
		if err != nil {
			return err
		}
	}
	secure := secureCookies()
	c.SetCookie(&http.Cookie{Name: "access_token", Value: creds.AccessToken, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: 3600})
	c.SetCookie(&http.Cookie{Name: "id_token", Value: creds.IdToken, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: 3600})

	// リフレッシュトークンがない場合は、以前の Cookie を残さない。
	if refreshAge > 0 {
		c.SetCookie(&http.Cookie{Name: "refresh_token", Value: refreshToken, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: refreshAge})
	} else {
		c.SetCookie(&http.Cookie{Name: "refresh_token", Value: "", HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: -1})
	}
	return nil
}

// refreshTokens はリフレッシュトークンを使い短命トークンだけを更新する。
// リフレッシュトークンの Cookie は再設定せず、元の期限を維持する。
func refreshTokens(c echo.Context) error {
	if !allowCookieMutation(c) {
		return c.NoContent(http.StatusForbidden)
	}
	cookie, err := c.Cookie("refresh_token")
	if err != nil || cookie.Value == "" {
		return c.NoContent(http.StatusUnauthorized)
	}
	token := cookie.Value
	flow := authapi.GetAuthCredentialsParamsAuthFlow("refreshTokenAuth")
	response, err := authClient.GetAuthCredentialsWithResponse(c.Request().Context(), &authapi.GetAuthCredentialsParams{AuthFlow: &flow, RefreshToken: &token})
	if err != nil || response == nil {
		return c.JSON(http.StatusBadGateway, map[string]string{"message": "認証サービスに接続できませんでした。"})
	}
	if response.JSON200 == nil {
		if response.StatusCode() == http.StatusUnauthorized || response.StatusCode() == http.StatusBadRequest || response.StatusCode() == http.StatusNotFound {
			return c.NoContent(http.StatusUnauthorized)
		}
		return c.JSON(http.StatusBadGateway, map[string]string{"message": "トークンを更新できませんでした。"})
	}
	creds := response.JSON200
	if creds.IdToken == "" || creds.AccessToken == "" {
		return c.NoContent(http.StatusBadGateway)
	}
	secure := secureCookies()
	c.SetCookie(&http.Cookie{Name: "id_token", Value: creds.IdToken, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: 3600})
	c.SetCookie(&http.Cookie{Name: "access_token", Value: creds.AccessToken, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: 3600})
	return c.NoContent(http.StatusOK)
}

// logout はリフレッシュトークンを無効化した後に Cookie を削除する。
func logout(c echo.Context) error {
	if !allowCookieMutation(c) {
		return c.NoContent(http.StatusForbidden)
	}
	token, err := c.Cookie("refresh_token")
	if err == nil && token.Value != "" {
		result, err := authClient.RevokeTokenWithResponse(c.Request().Context(), authapi.RevokeTokenParam{RefreshToken: token.Value})
		if err != nil || result == nil || result.StatusCode() != http.StatusOK {
			return c.JSON(http.StatusBadGateway, map[string]interface{}{"success": false, "message": "ログアウトできませんでした。もう一度お試しください。"})
		}
	}
	secure := secureCookies()
	for _, name := range []string{"access_token", "id_token", "refresh_token"} {
		c.SetCookie(&http.Cookie{Name: name, Value: "", HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: -1})
	}
	return c.JSON(http.StatusOK, map[string]interface{}{"success": true, "message": "Logout successful"})
}

// GetUserInfoResponse はユーザー情報取得レスポンス。
type GetUserInfoResponse struct {
	Success  bool              `json:"success"`
	Message  string            `json:"message"`
	UserInfo *authapi.UserInfo `json:"user_info,omitempty"`
}

// getUserInfo はミドルウェアで検証済みのユーザー情報を返す。
func getUserInfo(c echo.Context) error {
	user, ok := c.Get(authenticatedUserKey).(authenticatedUser)
	if !ok || user.Info == nil {
		return c.NoContent(http.StatusUnauthorized)
	}
	return c.JSON(http.StatusOK, GetUserInfoResponse{Success: true, Message: "User information retrieved successfully", UserInfo: user.Info})
}
