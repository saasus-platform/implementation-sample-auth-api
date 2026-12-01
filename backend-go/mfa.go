package main

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
	"github.com/saasus-platform/saasus-sdk-go/generated/authapi"
)

// mfaIdentity はミドルウェアが検証したユーザーと Cookie のアクセストークンを取得する。
func mfaIdentity(c echo.Context) (*authapi.UserInfo, *string, string, error) {
	user, ok := c.Get(authenticatedUserKey).(authenticatedUser)
	if !ok || user.Info == nil {
		return nil, nil, "", fmt.Errorf("missing authenticated user")
	}
	access, err := c.Cookie("access_token")
	if err != nil || access.Value == "" {
		return nil, nil, "", fmt.Errorf("missing access token")
	}
	return user.Info, user.SignInID, access.Value, nil
}

// mfaEmailAvailability はユーザーのログイン方式と SaaSus のメール送信設定を確認する。
func mfaEmailAvailability(c echo.Context, signInID *string) (bool, string) {
	if signInID == nil {
		return false, "ログイン方式を確認できませんでした。"
	}
	if *signInID != "" {
		return false, "ログインID認証ではメール方式を利用できません。"
	}
	info, err := authClient.GetBasicInfoWithResponse(c.Request().Context())
	if err != nil || info == nil || info.JSON200 == nil {
		return false, "メール送信設定を確認できませんでした。"
	}
	if !info.JSON200.IsDnsValidated || !info.JSON200.IsSesSandboxGranted {
		return false, "メール送信ドメインの設定が完了していません。"
	}
	return true, ""
}

// 状態を変更する操作はブラウザの同一オリジンまたは開発用画面からのみ受け付ける。
func allowCookieMutation(c echo.Context) bool {
	origin := c.Request().Header.Get("Origin")
	expected := "http://" + c.Request().Host
	if c.Request().TLS != nil {
		expected = "https://" + c.Request().Host
	}
	return strings.HasPrefix(c.Request().Header.Get("Content-Type"), "application/json") && (origin == expected || origin == "http://localhost:3000")
}
func mfaSettings(c echo.Context) error {
	c.Response().Header().Set("Cache-Control", "no-store")
	user, signInID, _, err := mfaIdentity(c)
	if err != nil {
		return c.JSON(http.StatusUnauthorized, map[string]string{"message": "ログインし直してください。"})
	}
	pref, err := authClient.GetUserMfaPreferenceWithResponse(c.Request().Context(), user.Id)
	if err != nil || pref == nil || pref.JSON200 == nil {
		return c.JSON(http.StatusBadGateway, map[string]string{"message": "MFA設定を取得できませんでした。"})
	}
	available, reason := mfaEmailAvailability(c, signInID)
	return c.JSON(http.StatusOK, map[string]interface{}{"enabled": pref.JSON200.Enabled, "method": pref.JSON200.Method, "email_available": available, "email_unavailable_reason": reason})
}
func mfaSetup(c echo.Context) error {
	if !allowCookieMutation(c) {
		return c.NoContent(http.StatusForbidden)
	}
	user, _, token, err := mfaIdentity(c)
	if err != nil {
		return c.NoContent(http.StatusUnauthorized)
	}
	response, err := authClient.CreateSecretCodeWithResponse(c.Request().Context(), user.Id, authapi.CreateSecretCodeParam{AccessToken: token})
	if err != nil || response == nil || response.JSON201 == nil {
		return c.JSON(http.StatusBadGateway, map[string]string{"message": "認証アプリの設定情報を取得できませんでした。"})
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, map[string]string{"secret_code": response.JSON201.SecretCode})
}
func mfaSetupVerify(c echo.Context) error {
	if !allowCookieMutation(c) {
		return c.NoContent(http.StatusForbidden)
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := c.Bind(&req); err != nil || len(req.Code) != 6 || strings.Trim(req.Code, "0123456789") != "" {
		return c.JSON(http.StatusBadRequest, map[string]string{"message": "6桁の認証コードを入力してください。"})
	}
	user, _, token, err := mfaIdentity(c)
	if err != nil {
		return c.NoContent(http.StatusUnauthorized)
	}
	response, err := authClient.UpdateSoftwareTokenWithResponse(c.Request().Context(), user.Id, authapi.UpdateSoftwareTokenParam{AccessToken: token, VerificationCode: req.Code})
	if err != nil || response == nil || response.StatusCode() != http.StatusOK {
		return c.JSON(http.StatusBadRequest, map[string]string{"message": "認証コードを確認できませんでした。"})
	}
	// コードの検証後に、認証アプリを利用する MFA 設定を有効にする。
	method := authapi.MfaPreferenceMethod("softwareToken")
	updated, err := authClient.UpdateUserMfaPreferenceWithResponse(c.Request().Context(), user.Id, authapi.MfaPreference{Enabled: true, Method: &method})
	if err != nil || updated == nil || updated.StatusCode() != http.StatusOK {
		return c.JSON(http.StatusBadGateway, map[string]string{"message": "認証アプリの登録後、MFAを有効にできませんでした。設定状態を確認してください。"})
	}
	return c.JSON(http.StatusOK, map[string]string{"message": "認証アプリ方式を有効にしました。"})
}
func mfaEnableEmail(c echo.Context) error {
	if !allowCookieMutation(c) {
		return c.NoContent(http.StatusForbidden)
	}
	user, signInID, _, err := mfaIdentity(c)
	if err != nil {
		return c.NoContent(http.StatusUnauthorized)
	}
	if available, reason := mfaEmailAvailability(c, signInID); !available {
		return c.JSON(http.StatusBadRequest, map[string]string{"message": reason})
	}
	method := authapi.MfaPreferenceMethod("email")
	response, err := authClient.UpdateUserMfaPreferenceWithResponse(c.Request().Context(), user.Id, authapi.MfaPreference{Enabled: true, Method: &method})
	if err != nil || response == nil || response.StatusCode() != http.StatusOK {
		return c.JSON(http.StatusBadGateway, map[string]string{"message": "メール方式を有効にできませんでした。"})
	}
	return c.JSON(http.StatusOK, map[string]string{"message": "メール方式を有効にしました。"})
}

func mfaDisable(c echo.Context) error {
	if !allowCookieMutation(c) {
		return c.NoContent(http.StatusForbidden)
	}
	user, _, _, err := mfaIdentity(c)
	if err != nil {
		return c.NoContent(http.StatusUnauthorized)
	}
	response, err := authClient.UpdateUserMfaPreferenceWithResponse(c.Request().Context(), user.Id, authapi.MfaPreference{Enabled: false})
	if err != nil || response == nil || response.StatusCode() != http.StatusOK {
		return c.JSON(http.StatusBadGateway, map[string]string{"message": "MFAを無効にできませんでした。"})
	}
	return c.JSON(http.StatusOK, map[string]string{"message": "MFAを無効にしました。"})
}
