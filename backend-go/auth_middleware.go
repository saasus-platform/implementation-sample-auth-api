package main

import (
	"encoding/json"
	"net/http"

	"github.com/labstack/echo/v4"
	"github.com/saasus-platform/saasus-sdk-go/generated/authapi"
)

const authenticatedUserKey = "authenticated_user"

type authenticatedUser struct {
	Info     *authapi.UserInfo
	SignInID *string
}

// authenticateUser は SaaSus の GetUserInfo で ID トークンを検証する。
// 認証後の処理は、取得したユーザー情報を Echo のコンテキストから使う。
func authenticateUser(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		c.Response().Header().Set("Cache-Control", "no-store")
		cookie, err := c.Cookie("id_token")
		if err != nil || cookie.Value == "" {
			return c.JSON(http.StatusUnauthorized, map[string]string{"message": "ログインし直してください。"})
		}
		result, err := authClient.GetUserInfoWithResponse(c.Request().Context(), &authapi.GetUserInfoParams{Token: cookie.Value})
		if err != nil || result == nil {
			return c.JSON(http.StatusBadGateway, map[string]string{"message": "認証サービスに接続できませんでした。"})
		}
		if result.StatusCode() == http.StatusUnauthorized {
			return c.JSON(http.StatusUnauthorized, map[string]string{"message": "ログインし直してください。"})
		}
		if result.JSON200 == nil {
			return c.JSON(http.StatusBadGateway, map[string]string{"message": "ユーザー情報を確認できませんでした。"})
		}
		// sign_in_id の欠落と空文字列を区別し、メール MFA の可否を安全に判定する。
		var identity struct {
			SignInID *string `json:"sign_in_id"`
		}
		if err := json.Unmarshal(result.Body, &identity); err != nil {
			return c.JSON(http.StatusBadGateway, map[string]string{"message": "ユーザー情報を確認できませんでした。"})
		}
		c.Set(authenticatedUserKey, authenticatedUser{Info: result.JSON200, SignInID: identity.SignInID})
		return next(c)
	}
}
