package main

import (
	"net/http"

	"github.com/labstack/echo/v4"
	"github.com/saasus-platform/saasus-sdk-go/generated/authapi"
)

// deviceSettings はログイン画面の端末記憶設定を取得する。
func deviceSettings(c echo.Context) error {
	c.Response().Header().Set("Cache-Control", "no-store")
	settings, err := authClient.GetSignInSettingsWithResponse(c.Request().Context())
	if err != nil || settings == nil || settings.JSON200 == nil {
		return c.NoContent(http.StatusBadGateway)
	}
	return c.JSON(http.StatusOK, map[string]string{"mode": string(settings.JSON200.DeviceConfiguration.DeviceRemembering)})
}

type deviceChallengeRequest struct {
	Username  string `json:"username"`
	DeviceKey string `json:"device_key"`
	Session   string `json:"session"`
	SrpA      string `json:"srp_a"`
}

// deviceChallenge はフロントエンドで生成した公開値を SaaSus に転送する。
func deviceChallenge(c echo.Context) error {
	if !allowCookieMutation(c) {
		return c.NoContent(http.StatusForbidden)
	}
	var req deviceChallengeRequest
	if c.Bind(&req) != nil || req.Username == "" || req.DeviceKey == "" || req.SrpA == "" {
		return c.NoContent(http.StatusBadRequest)
	}
	params := authapi.RespondToSignInChallengeParam{ChallengeName: authapi.ChallengeName("DEVICE_SRP_AUTH"), ChallengeResponses: &map[string]string{"USERNAME": req.Username, "DEVICE_KEY": req.DeviceKey, "SRP_A": req.SrpA}}
	if req.Session != "" {
		params.Session = &req.Session
	}
	result, err := authClient.RespondToSignInChallengeWithResponse(c.Request().Context(), params)
	if err != nil || result == nil {
		return c.NoContent(http.StatusBadGateway)
	}
	if result.JSON200 == nil {
		// 端末情報が拒否された場合は、フロントに通常ログインの再試行を促す。
		if result.StatusCode() == http.StatusUnauthorized || result.StatusCode() == http.StatusBadRequest || result.StatusCode() == http.StatusNotFound {
			return c.JSON(http.StatusConflict, map[string]bool{"device_retry": true})
		}
		return c.NoContent(http.StatusBadGateway)
	}
	if result.JSON200.ChallengeName == nil || string(*result.JSON200.ChallengeName) != "DEVICE_PASSWORD_VERIFIER" || result.JSON200.ChallengeParameters == nil {
		return c.NoContent(http.StatusBadGateway)
	}
	return c.JSON(http.StatusOK, result.JSON200)
}

type deviceVerifyRequest struct {
	Username    string `json:"username"`
	DeviceKey   string `json:"device_key"`
	Session     string `json:"session"`
	Signature   string `json:"signature"`
	SecretBlock string `json:"secret_block"`
	Timestamp   string `json:"timestamp"`
}

// verifyDevice はフロントで計算した端末の署名を SaaSus に渡す。
func verifyDevice(c echo.Context) error {
	if !allowCookieMutation(c) {
		return c.NoContent(http.StatusForbidden)
	}
	var req deviceVerifyRequest
	if c.Bind(&req) != nil || req.Username == "" || req.DeviceKey == "" || req.Signature == "" || req.SecretBlock == "" || req.Timestamp == "" {
		return c.NoContent(http.StatusBadRequest)
	}
	params := authapi.RespondToSignInChallengeParam{ChallengeName: authapi.ChallengeName("DEVICE_PASSWORD_VERIFIER"), ChallengeResponses: &map[string]string{"USERNAME": req.Username, "DEVICE_KEY": req.DeviceKey, "PASSWORD_CLAIM_SECRET_BLOCK": req.SecretBlock, "PASSWORD_CLAIM_SIGNATURE": req.Signature, "TIMESTAMP": req.Timestamp}}
	if req.Session != "" {
		params.Session = &req.Session
	}
	result, err := authClient.RespondToSignInChallengeWithResponse(c.Request().Context(), params)
	if err != nil || result == nil {
		return c.NoContent(http.StatusBadGateway)
	}
	if result.JSON200 == nil && (result.StatusCode() == http.StatusUnauthorized || result.StatusCode() == http.StatusBadRequest || result.StatusCode() == http.StatusNotFound) {
		return c.JSON(http.StatusConflict, map[string]bool{"device_retry": true})
	}
	return handleChallengeResult(c, result, req.Username)
}

type confirmDeviceRequest struct {
	DeviceKey        string `json:"device_key"`
	PasswordVerifier string `json:"password_verifier"`
	Salt             string `json:"salt"`
	RememberDevice   bool   `json:"remember_device"`
}

// confirmDevice は SRP 検証値を登録し、端末の記憶を有効化する。
func confirmDevice(c echo.Context) error {
	if !allowCookieMutation(c) {
		return c.NoContent(http.StatusForbidden)
	}
	var req confirmDeviceRequest
	if c.Bind(&req) != nil || req.DeviceKey == "" || req.PasswordVerifier == "" || req.Salt == "" {
		return c.NoContent(http.StatusBadRequest)
	}
	_, _, access, err := mfaIdentity(c)
	if err != nil {
		return c.NoContent(http.StatusUnauthorized)
	}
	settings, err := authClient.GetSignInSettingsWithResponse(c.Request().Context())
	if err != nil || settings == nil || settings.JSON200 == nil {
		return c.NoContent(http.StatusBadGateway)
	}
	// フロントの選択だけでなく、現在の SaaSus 側の設定も確認する。
	mode := string(settings.JSON200.DeviceConfiguration.DeviceRemembering)
	if mode != "always" && mode != "userOptIn" {
		return c.NoContent(http.StatusBadRequest)
	}
	remember := mode == "always" || (mode == "userOptIn" && req.RememberDevice)
	result, err := authClient.ConfirmDeviceWithResponse(c.Request().Context(), authapi.ConfirmDeviceParam{AccessToken: access, DeviceKey: req.DeviceKey, DeviceSecretVerifierConfig: &authapi.DeviceSecretVerifierConfig{PasswordVerifier: &req.PasswordVerifier, Salt: &req.Salt}})
	if err != nil || result == nil || result.JSON200 == nil {
		return c.NoContent(http.StatusBadGateway)
	}
	// ConfirmDevice 後の記憶状態と希望が異なる場合だけ更新する。
	if (remember && result.JSON200.UserConfirmationNecessary) || (!remember && !result.JSON200.UserConfirmationNecessary) {
		status := authapi.DeviceRememberedStatus("not_remembered")
		if remember {
			status = authapi.DeviceRememberedStatus("remembered")
		}
		updated, err := authClient.UpdateDeviceStatusWithResponse(c.Request().Context(), authapi.UpdateDeviceStatusParam{AccessToken: access, DeviceKey: req.DeviceKey, DeviceRememberedStatus: status})
		if err != nil || updated == nil || updated.StatusCode() != http.StatusOK {
			return c.NoContent(http.StatusBadGateway)
		}
	}
	return c.NoContent(http.StatusOK)
}
