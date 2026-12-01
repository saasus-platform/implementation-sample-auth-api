package main

import (
	"log"
	"net/http"

	"github.com/labstack/echo/v4"
	"github.com/saasus-platform/saasus-sdk-go/generated/authapi"
)

// ChallengeRequest はメールアドレスまたはログイン ID の認証リクエスト。
type ChallengeRequest struct {
	Email    string `json:"email"`
	Username string `json:"username"`
	SrpA     string `json:"srp_a" binding:"required"`
}

// ChallengeResponse は challenge と challengeId に共通するレスポンス。
type ChallengeResponse struct {
	Success     bool   `json:"success"`
	Message     string `json:"message"`
	SrpB        string `json:"srp_b,omitempty"`
	Salt        string `json:"salt,omitempty"`
	SecretBlock string `json:"secret_block,omitempty"`
	PoolName    string `json:"pool_name,omitempty"`
	Username    string `json:"username,omitempty"`
	Session     string `json:"session,omitempty"`
}

// challenge はメールアドレスまたはログイン ID で SRP 認証を開始する。
func challenge(c echo.Context) error {
	// リクエストボディをパース
	var req ChallengeRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, ChallengeResponse{
			Success: false,
			Message: "Invalid request format",
		})
	}

	// 入力値のバリデーション
	username := req.Username
	if username == "" {
		username = req.Email
	}
	if username == "" || req.SrpA == "" {
		return c.JSON(http.StatusBadRequest, ChallengeResponse{
			Success: false,
			Message: "Email or login ID and SRP_A are required",
		})
	}

	ctx := c.Request().Context()

	// SaaSus APIにSignInリクエストを送信
	signInParam := authapi.SignInParam{
		SignInFlow: authapi.USERSRPAUTH,
		SignInParameters: &map[string]string{
			"USERNAME": username,
			"SRP_A":    req.SrpA,
		},
	}

	signInResponse, err := authClient.SignInWithResponse(ctx, signInParam)
	if err != nil {
		log.Printf("ERROR: SignIn request failed: %v", err)
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "Authentication service error",
		})
	}

	// レスポンスの検証
	if signInResponse.JSON200 == nil {
		log.Printf("ERROR: SignIn challenge failed - status: %d, body: %s", signInResponse.StatusCode(), string(signInResponse.Body))
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "SignIn challenge failed",
		})
	}

	signInResult := signInResponse.JSON200

	// チャレンジ名の確認
	if signInResult.ChallengeName == nil {
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "No challenge received",
		})
	}

	// PASSWORD_VERIFIERチャレンジの確認
	if *signInResult.ChallengeName != authapi.PASSWORDVERIFIER {
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "Unexpected authentication challenge",
		})
	}

	if signInResult.ChallengeParameters == nil {
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "Missing challenge parameters",
		})
	}

	// チャレンジパラメータを返す
	challengeParameters := *signInResult.ChallengeParameters

	// Sessionの取得（nilの場合は空文字列）
	session := ""
	if signInResult.Session != nil {
		session = *signInResult.Session
	}

	return c.JSON(http.StatusOK, ChallengeResponse{
		Success:     true,
		Message:     "Challenge parameters retrieved",
		SrpB:        challengeParameters["SRP_B"],
		Salt:        challengeParameters["SALT"],
		SecretBlock: challengeParameters["SECRET_BLOCK"],
		PoolName:    challengeParameters["POOL_NAME"],
		Username:    challengeParameters["USER_ID_FOR_SRP"],
		Session:     session,
	})
}

// ChallengeIdRequest はID認証用チャレンジリクエストの構造体
// メールアドレスの代わりにuser_idとtenant_idを使用する
type ChallengeIdRequest struct {
	UserID   string `json:"user_id" binding:"required"`
	TenantID string `json:"tenant_id" binding:"required"`
	SrpA     string `json:"srp_a" binding:"required"`
}

// challengeId はID認証用のSRPチャレンジを開始する関数
// フロントエンドから受け取ったuser_idとtenant_idを使用し、
// テナント属性のlogin_domainと結合してUSERNAMEを構成する
func challengeId(c echo.Context) error {
	var req ChallengeIdRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, ChallengeResponse{
			Success: false,
			Message: "Invalid request format",
		})
	}

	if req.UserID == "" || req.TenantID == "" || req.SrpA == "" {
		return c.JSON(http.StatusBadRequest, ChallengeResponse{
			Success: false,
			Message: "user_id, tenant_id, and srp_a are required",
		})
	}

	ctx := c.Request().Context()

	// テナント情報を取得してlogin_domain属性を読み取る
	tenantResponse, err := authClient.GetTenantWithResponse(ctx, req.TenantID)
	if err != nil {
		log.Printf("ERROR: GetTenant request failed: %v", err)
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "Failed to retrieve tenant information",
		})
	}

	if tenantResponse.JSON200 == nil {
		log.Printf("ERROR: GetTenant failed - status: %d, body: %s", tenantResponse.StatusCode(), string(tenantResponse.Body))
		return c.JSON(http.StatusBadRequest, ChallengeResponse{
			Success: false,
			Message: "Tenant not found",
		})
	}

	// テナント属性からlogin_domainを取得
	tenant := tenantResponse.JSON200
	loginDomain := ""
	if tenant.Attributes != nil {
		if domain, ok := tenant.Attributes["login_domain"]; ok {
			if domainStr, ok := domain.(string); ok {
				loginDomain = domainStr
			}
		}
	}

	if loginDomain == "" {
		log.Printf("ERROR: login_domain attribute not found for tenant: %s", req.TenantID)
		return c.JSON(http.StatusBadRequest, ChallengeResponse{
			Success: false,
			Message: "Tenant does not have login_domain attribute configured",
		})
	}

	// user_id + login_domain でUSERNAMEを構成
	// 例: "taro" + "@example.com" = "taro@example.com"
	username := req.UserID + loginDomain
	log.Printf("INFO: ID login - user_id=%s, tenant_id=%s, login_domain=%s, username=%s", req.UserID, req.TenantID, loginDomain, username)

	// SaaSus APIにSignInリクエストを送信
	signInParam := authapi.SignInParam{
		SignInFlow: authapi.USERSRPAUTH,
		SignInParameters: &map[string]string{
			"USERNAME": username,
			"SRP_A":    req.SrpA,
		},
	}

	signInResponse, err := authClient.SignInWithResponse(ctx, signInParam)
	if err != nil {
		log.Printf("ERROR: SignIn request failed: %v", err)
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "Authentication service error",
		})
	}

	if signInResponse.JSON200 == nil {
		log.Printf("ERROR: SignIn challenge failed - status: %d, body: %s", signInResponse.StatusCode(), string(signInResponse.Body))
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "SignIn challenge failed",
		})
	}

	signInResult := signInResponse.JSON200

	if signInResult.ChallengeName == nil {
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "No challenge received",
		})
	}

	if *signInResult.ChallengeName != authapi.PASSWORDVERIFIER {
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "Unexpected authentication challenge",
		})
	}

	if signInResult.ChallengeParameters == nil {
		return c.JSON(http.StatusInternalServerError, ChallengeResponse{
			Success: false,
			Message: "Missing challenge parameters",
		})
	}

	challengeParameters := *signInResult.ChallengeParameters

	session := ""
	if signInResult.Session != nil {
		session = *signInResult.Session
	}

	return c.JSON(http.StatusOK, ChallengeResponse{
		Success:     true,
		Message:     "Challenge parameters retrieved",
		SrpB:        challengeParameters["SRP_B"],
		Salt:        challengeParameters["SALT"],
		SecretBlock: challengeParameters["SECRET_BLOCK"],
		PoolName:    challengeParameters["POOL_NAME"],
		Username:    challengeParameters["USER_ID_FOR_SRP"],
		Session:     session,
	})
}

// VerifyRequest は検証リクエストの構造体
type VerifyRequest struct {
	Username    string `json:"username" binding:"required"`
	Signature   string `json:"signature" binding:"required"`
	Timestamp   string `json:"timestamp" binding:"required"`
	SecretBlock string `json:"secret_block" binding:"required"`
	Session     string `json:"session" binding:"required"`
	DeviceKey   string `json:"device_key,omitempty"`
}

// VerifyResponse は署名検証・パスワード変更・MFA 認証に共通するレスポンス。
// 認証成功時はトークンを HttpOnly Cookie に設定し、必要に応じて端末情報を返す。
// 追加認証が必要な場合は challenge_name と、返された session を返す。
type VerifyResponse struct {
	Success           bool                       `json:"success"`
	Message           string                     `json:"message"`
	ChallengeName     string                     `json:"challenge_name,omitempty"`
	Session           string                     `json:"session,omitempty"`
	Username          string                     `json:"username,omitempty"`
	DeviceRemembering string                     `json:"device_remembering,omitempty"`
	DeviceWarning     string                     `json:"device_warning,omitempty"`
	NewDeviceMetadata *authapi.NewDeviceMetadata `json:"new_device_metadata,omitempty"`
}

// verify はSRP認証の検証を行う関数
// フロントエンドで計算された署名を使用して認証を完了
func verify(c echo.Context) error {
	// リクエストボディをパース
	var req VerifyRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, VerifyResponse{
			Success: false,
			Message: "Invalid request format",
		})
	}

	// 入力値のバリデーション
	if req.Username == "" {
		return c.JSON(http.StatusBadRequest, VerifyResponse{
			Success: false,
			Message: "Username is required",
		})
	}
	if req.Signature == "" {
		return c.JSON(http.StatusBadRequest, VerifyResponse{
			Success: false,
			Message: "Signature is required",
		})
	}
	if req.Timestamp == "" {
		return c.JSON(http.StatusBadRequest, VerifyResponse{
			Success: false,
			Message: "Timestamp is required",
		})
	}
	if req.SecretBlock == "" {
		return c.JSON(http.StatusBadRequest, VerifyResponse{
			Success: false,
			Message: "SecretBlock is required",
		})
	}

	ctx := c.Request().Context()

	// PASSWORD_VERIFIERチャレンジに応答
	challengeParam := authapi.RespondToSignInChallengeParam{
		ChallengeName: authapi.PASSWORDVERIFIER,
		ChallengeResponses: &map[string]string{
			"USERNAME":                    req.Username,
			"PASSWORD_CLAIM_SECRET_BLOCK": req.SecretBlock,
			"TIMESTAMP":                   req.Timestamp,
			"PASSWORD_CLAIM_SIGNATURE":    req.Signature,
		},
	}

	if req.DeviceKey != "" {
		(*challengeParam.ChallengeResponses)["DEVICE_KEY"] = req.DeviceKey
	}

	// session は今回の認証の続きとして回答するための値。返された場合はそのまま渡す。
	if req.Session != "" {
		challengeParam.Session = &req.Session
	}

	challengeResponse, err := authClient.RespondToSignInChallengeWithResponse(ctx, challengeParam)
	if err != nil {
		log.Printf("ERROR: RespondToSignInChallenge request failed: %v", err)
		return c.JSON(http.StatusInternalServerError, VerifyResponse{
			Success: false,
			Message: "Authentication service error",
		})
	}

	return handleChallengeResult(c, challengeResponse, req.Username)

}

// NewPasswordRequest は初回ログイン時のパスワード変更リクエストの構造体
type NewPasswordRequest struct {
	Username    string `json:"username" binding:"required"`
	NewPassword string `json:"new_password" binding:"required"`
	Session     string `json:"session" binding:"required"`
	DeviceKey   string `json:"device_key,omitempty"`
}

// newPassword は仮パスワード使用時のパスワード変更に応答する。
func newPassword(c echo.Context) error {
	var req NewPasswordRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, VerifyResponse{
			Success: false,
			Message: "Invalid request format",
		})
	}

	if req.Username == "" || req.NewPassword == "" || req.Session == "" {
		return c.JSON(http.StatusBadRequest, VerifyResponse{
			Success: false,
			Message: "Username, new_password, and session are required",
		})
	}

	ctx := c.Request().Context()

	challengeParam := authapi.RespondToSignInChallengeParam{
		ChallengeName: authapi.NEWPASSWORDREQUIRED,
		ChallengeResponses: &map[string]string{
			"USERNAME":     req.Username,
			"NEW_PASSWORD": req.NewPassword,
		},
		Session: &req.Session,
	}

	if req.DeviceKey != "" {
		(*challengeParam.ChallengeResponses)["DEVICE_KEY"] = req.DeviceKey
	}
	challengeResponse, err := authClient.RespondToSignInChallengeWithResponse(ctx, challengeParam)
	if err != nil {
		log.Printf("ERROR: NewPassword challenge failed: %v", err)
		return c.JSON(http.StatusInternalServerError, VerifyResponse{
			Success: false,
			Message: "Password change service error",
		})
	}

	return handleChallengeResult(c, challengeResponse, req.Username)

}

// MFARequest は MFA チャレンジに応答するための入力。
type MFARequest struct {
	Username      string `json:"username"`
	Session       string `json:"session"`
	ChallengeName string `json:"challenge_name"`
	Code          string `json:"code"`
	DeviceKey     string `json:"device_key,omitempty"`
}

// verifyMFA は MFA の認証コードを検証する。
func verifyMFA(c echo.Context) error {
	var req MFARequest
	if err := c.Bind(&req); err != nil || req.Username == "" || req.Session == "" || req.Code == "" {
		return c.JSON(http.StatusBadRequest, VerifyResponse{Success: false, Message: "Invalid request"})
	}
	codeField := ""
	switch req.ChallengeName {
	case "SOFTWARE_TOKEN_MFA":
		codeField = "SOFTWARE_TOKEN_MFA_CODE"
	case "EMAIL_OTP":
		codeField = "EMAIL_OTP_CODE"
	default:
		return c.JSON(http.StatusBadRequest, VerifyResponse{Success: false, Message: "Unsupported MFA challenge"})
	}
	params := authapi.RespondToSignInChallengeParam{
		ChallengeName:      authapi.ChallengeName(req.ChallengeName),
		ChallengeResponses: &map[string]string{"USERNAME": req.Username, codeField: req.Code},
		Session:            &req.Session,
	}
	if req.DeviceKey != "" {
		(*params.ChallengeResponses)["DEVICE_KEY"] = req.DeviceKey
	}
	result, err := authClient.RespondToSignInChallengeWithResponse(c.Request().Context(), params)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, VerifyResponse{Success: false, Message: "Authentication service error"})
	}
	return handleChallengeResult(c, result, req.Username)
}

// handleChallengeResult はパスワード・MFA・端末認証に共通する応答を処理する。
// 追加チャレンジがあればフロントに返し、認証完了時はトークンを Cookie に保存する。
func handleChallengeResult(c echo.Context, response *authapi.RespondToSignInChallengeResponse, username string) error {
	if response == nil {
		return c.NoContent(http.StatusBadGateway)
	}
	if response.JSON200 != nil {
		result := response.JSON200
		if result.ChallengeName != nil {
			name := string(*result.ChallengeName)
			switch name {
			case "NEW_PASSWORD_REQUIRED", "SOFTWARE_TOKEN_MFA", "EMAIL_OTP", "DEVICE_SRP_AUTH":
				// 端末チャレンジでは session が返らない場合もある。
				if name != "DEVICE_SRP_AUTH" && (result.Session == nil || *result.Session == "") {
					return c.JSON(http.StatusBadGateway, VerifyResponse{Message: "Missing challenge session"})
				}
				session := ""
				if result.Session != nil {
					session = *result.Session
				}
				return c.JSON(http.StatusOK, VerifyResponse{Success: true, Message: "Additional authentication required", ChallengeName: name, Session: session, Username: username})
			default:
				return c.JSON(http.StatusBadGateway, VerifyResponse{Message: "Unsupported authentication challenge"})
			}
		}
		if result.Credentials != nil {
			if err := setTokenCookies(c, result.Credentials); err != nil {
				log.Printf("Failed to configure session cookies: %v", err)
				return c.JSON(http.StatusBadGateway, VerifyResponse{Message: "Authentication settings unavailable"})
			}
			responseData := VerifyResponse{Success: true, Message: "Authentication successful", Username: username}
			settings, err := authClient.GetSignInSettingsWithResponse(c.Request().Context())
			if err != nil || settings == nil || settings.JSON200 == nil {
				responseData.DeviceWarning = "ログインしましたが、端末記憶の設定を確認できませんでした。"
			} else {
				mode := string(settings.JSON200.DeviceConfiguration.DeviceRemembering)
				// 新しい端末の登録に必要な情報をフロントに返す。
				if result.NewDeviceMetadata != nil && mode != "no" {
					responseData.NewDeviceMetadata = result.NewDeviceMetadata
					responseData.DeviceRemembering = mode
				}
			}
			return c.JSON(http.StatusOK, responseData)
		}
	}
	log.Printf("認証応答を取得できませんでした: path=%s status=%d", c.Path(), response.StatusCode())
	return c.JSON(http.StatusUnauthorized, VerifyResponse{Message: "Authentication failed"})
}
