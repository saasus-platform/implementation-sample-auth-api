package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/joho/godotenv"
	"github.com/labstack/echo/v4"
	echomiddleware "github.com/labstack/echo/v4/middleware"
	"github.com/saasus-platform/saasus-sdk-go/generated/authapi"
	"github.com/saasus-platform/saasus-sdk-go/modules/auth"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

var authClient *authapi.ClientWithResponses

// ChallengeRequest はメールアドレス認証用チャレンジリクエストの構造体
type ChallengeRequest struct {
	Email string `json:"email" binding:"required"`
	SrpA  string `json:"srp_a" binding:"required"`
}

// ChallengeIdRequest はID認証用チャレンジリクエストの構造体
// メールアドレスの代わりにuser_idとtenant_idを使用する
type ChallengeIdRequest struct {
	UserID   string `json:"user_id" binding:"required"`
	TenantID string `json:"tenant_id" binding:"required"`
	SrpA     string `json:"srp_a" binding:"required"`
}

// ChallengeResponse はチャレンジレスポンスの構造体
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

// VerifyRequest は検証リクエストの構造体
type VerifyRequest struct {
	Username    string `json:"username" binding:"required"`
	Signature   string `json:"signature" binding:"required"`
	Timestamp   string `json:"timestamp" binding:"required"`
	SecretBlock string `json:"secret_block" binding:"required"`
	Session     string `json:"session" binding:"required"`
}

// VerifyResponse は検証レスポンスの構造体
// 通常の認証成功時はsuccess: trueのみ返す（トークンはhttpOnly Cookieにセット）
// 初回ログイン（NEW_PASSWORD_REQUIRED）時はchallenge_name, session, usernameを返す
type VerifyResponse struct {
	Success       bool   `json:"success"`
	Message       string `json:"message"`
	ChallengeName string `json:"challenge_name,omitempty"`
	Session       string `json:"session,omitempty"`
	Username      string `json:"username,omitempty"`
}

// NewPasswordRequest は初回ログイン時のパスワード変更リクエストの構造体
type NewPasswordRequest struct {
	Username    string `json:"username" binding:"required"`
	NewPassword string `json:"new_password" binding:"required"`
	Session     string `json:"session" binding:"required"`
}

// GetUserInfoResponse はユーザー情報取得レスポンスの構造体
type GetUserInfoResponse struct {
	Success  bool              `json:"success"`
	Message  string            `json:"message"`
	UserInfo *authapi.UserInfo `json:"user_info,omitempty"`
}

// GetTokenInfoResponse はトークン情報取得レスポンスの構造体
type GetTokenInfoResponse struct {
	Success      bool   `json:"success"`
	Message      string `json:"message"`
	AccessToken  string `json:"access_token,omitempty"`
	IdToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

func run() error {
	// .envファイルを読み込み
	err := godotenv.Load()
	if err != nil {
		log.Println("Warning: .env file not found, using environment variables")
	}

	authClient, err = auth.AuthWithResponse()
	if err != nil {
		return fmt.Errorf("failed to create auth client: %w", err)
	}

	e := echo.New()
	e.Use(echomiddleware.Logger())
	e.Use(
		echomiddleware.CORSWithConfig(echomiddleware.CORSConfig{
			AllowCredentials: true,
			AllowOrigins: []string{
				"http://localhost:3000", // React開発サーバー
			},
			AllowMethods: []string{
				http.MethodGet,
				http.MethodPost,
				http.MethodOptions,
			},
			AllowHeaders: []string{
				"Authorization",
				"Content-Type",
				"X-Requested-With",
			},
			MaxAge: 86400,
		}),
	)

	// チャレンジエンドポイント（メールアドレスによるSRP認証の開始）
	e.POST("/challenge", challenge)

	// ID認証用チャレンジエンドポイント（テナント属性からlogin_domainを取得してSRP認証開始）
	e.POST("/challenge-id", challengeId)

	// 検証エンドポイント（SRP認証の完了）
	e.POST("/verify", verify)

	// ユーザー情報取得エンドポイント
	e.POST("/userinfo", getUserInfo)

	// トークン情報取得エンドポイント
	e.POST("/tokeninfo", getTokenInfo)

	// ログアウトエンドポイント（Cookieを削除）
	e.POST("/logout", logout)

	// 初回ログイン時パスワード変更エンドポイント
	e.POST("/new-password", newPassword)

	port := os.Getenv("PORT")
	if port == "" {
		port = "80"
	}

	log.Printf("Server starting on port %s", port)

	return e.Start(":" + port)
}

// challenge はSRP認証のチャレンジを開始する関数
// フロントエンドから受け取ったSRP_Aを使用してチャレンジパラメータを取得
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
	if req.Email == "" || req.SrpA == "" {
		return c.JSON(http.StatusBadRequest, ChallengeResponse{
			Success: false,
			Message: "Email and SRP_A are required",
		})
	}

	ctx := context.Background()

	// SaaSus APIにSignInリクエストを送信
	signInParam := authapi.SignInParam{
		SignInFlow: authapi.USERSRPAUTH,
		SignInParameters: &map[string]string{
			"USERNAME": req.Email,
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

	ctx := context.Background()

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

	ctx := context.Background()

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

	// Sessionが空でない場合のみ設定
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

	// 認証結果の処理
	if challengeResponse.JSON200 != nil {
		challengeResult := challengeResponse.JSON200

		// 初回ログイン: 新パスワード設定が必要（仮パスワード状態）
		if challengeResult.ChallengeName != nil && *challengeResult.ChallengeName == authapi.NEWPASSWORDREQUIRED {
			session := ""
			if challengeResult.Session != nil {
				session = *challengeResult.Session
			}
			log.Printf("INFO: NEW_PASSWORD_REQUIRED for user: %s", req.Username)
			return c.JSON(http.StatusOK, VerifyResponse{
				Success:       true,
				Message:       "New password required",
				ChallengeName: string(authapi.NEWPASSWORDREQUIRED),
				Session:       session,
				Username:      req.Username,
			})
		}

		// 認証成功: トークンをhttpOnly Cookieにセット
		if challengeResult.Credentials != nil {
			setTokenCookies(c, challengeResult.Credentials)

			log.Printf("SUCCESS: tokens set in cookie")

			return c.JSON(http.StatusOK, VerifyResponse{
				Success: true,
				Message: "Authentication successful",
			})
		}
	}

	// 認証失敗
	log.Printf("ERROR: Authentication failed - status: %d, body: %s", challengeResponse.StatusCode(), string(challengeResponse.Body))
	return c.JSON(http.StatusUnauthorized, VerifyResponse{
		Success: false,
		Message: "Invalid credentials",
	})
}

// isSecure はHTTPS接続かどうかを判定するヘルパー関数
func isSecure(c echo.Context) bool {
	return c.Request().TLS != nil
}

// setTokenCookies はトークンをhttpOnly Cookieにセットするヘルパー関数
func setTokenCookies(c echo.Context, creds *authapi.Credentials) {
	secure := isSecure(c)
	c.SetCookie(&http.Cookie{
		Name:     "access_token",
		Value:    creds.AccessToken,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		Path:     "/",
		MaxAge:   3600, // 1時間
	})
	c.SetCookie(&http.Cookie{
		Name:     "id_token",
		Value:    creds.IdToken,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		Path:     "/",
		MaxAge:   3600,
	})
	if creds.RefreshToken != nil {
		c.SetCookie(&http.Cookie{
			Name:     "refresh_token",
			Value:    *creds.RefreshToken,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
			Path:     "/",
			MaxAge:   86400 * 30, // 30日
		})
	}
}

// logout はCookieを削除してログアウトする関数
func logout(c echo.Context) error {
	secure := isSecure(c)
	for _, name := range []string{"access_token", "id_token", "refresh_token"} {
		c.SetCookie(&http.Cookie{
			Name:     name,
			Value:    "",
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
			Path:     "/",
			MaxAge:   -1,
		})
	}
	log.Printf("INFO: Logout successful")
	return c.JSON(http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Logout successful",
	})
}

// newPassword は初回ログイン時のパスワード変更を行う関数
// NEW_PASSWORD_REQUIREDチャレンジに応答し、成功時はトークンをCookieにセットする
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

	ctx := context.Background()

	challengeParam := authapi.RespondToSignInChallengeParam{
		ChallengeName: authapi.NEWPASSWORDREQUIRED,
		ChallengeResponses: &map[string]string{
			"USERNAME":     req.Username,
			"NEW_PASSWORD": req.NewPassword,
		},
		Session: &req.Session,
	}

	challengeResponse, err := authClient.RespondToSignInChallengeWithResponse(ctx, challengeParam)
	if err != nil {
		log.Printf("ERROR: NewPassword challenge failed: %v", err)
		return c.JSON(http.StatusInternalServerError, VerifyResponse{
			Success: false,
			Message: "Password change service error",
		})
	}

	if challengeResponse.JSON200 != nil && challengeResponse.JSON200.Credentials != nil {
		setTokenCookies(c, challengeResponse.JSON200.Credentials)
		log.Printf("INFO: Password changed successfully for user: %s", req.Username)
		return c.JSON(http.StatusOK, VerifyResponse{
			Success: true,
			Message: "Password changed successfully",
		})
	}

	log.Printf("ERROR: NewPassword failed - status: %d, body: %s", challengeResponse.StatusCode(), string(challengeResponse.Body))
	return c.JSON(http.StatusUnauthorized, VerifyResponse{
		Success: false,
		Message: "Password change failed",
	})
}

// getUserInfo はCookieのIDトークンを使用してユーザー情報を取得する関数
func getUserInfo(c echo.Context) error {
	// IDトークンをhttpOnly CookieからServer側で取得（フロントから直接アクセス不可）
	idTokenCookie, err := c.Cookie("id_token")
	if err != nil || idTokenCookie.Value == "" {
		return c.JSON(http.StatusUnauthorized, GetUserInfoResponse{
			Success: false,
			Message: "Not authenticated",
		})
	}
	idToken := idTokenCookie.Value

	ctx := context.Background()

	// SaaSus APIを使用してユーザー情報を取得
	userInfoResponse, err := authClient.GetUserInfoWithResponse(ctx, &authapi.GetUserInfoParams{
		Token: idToken,
	})
	if err != nil {
		log.Printf("ERROR: GetUserInfo request failed: %v", err)
		return c.JSON(http.StatusInternalServerError, GetUserInfoResponse{
			Success: false,
			Message: "Failed to get user information",
		})
	}

	// レスポンスの検証
	if userInfoResponse.JSON200 == nil {
		log.Printf("ERROR: GetUserInfo failed - status: %d, body: %s", userInfoResponse.StatusCode(), string(userInfoResponse.Body))
		return c.JSON(http.StatusUnauthorized, GetUserInfoResponse{
			Success: false,
			Message: "Invalid or expired token",
		})
	}

	userInfo := userInfoResponse.JSON200

	// ユーザー情報をログに出力
	log.Printf("SUCCESS: User information retrieved")
	log.Printf("  User ID: %s", userInfo.Id)
	log.Printf("  Email: %s", userInfo.Email)

	return c.JSON(http.StatusOK, GetUserInfoResponse{
		Success:  true,
		Message:  "User information retrieved successfully",
		UserInfo: userInfo,
	})
}

// getTokenInfo はCookieに保存されたトークンをフロントエンドに返す関数
func getTokenInfo(c echo.Context) error {
	accessToken := ""
	idToken := ""
	refreshToken := ""

	if cookie, err := c.Cookie("access_token"); err == nil {
		accessToken = cookie.Value
	}
	if cookie, err := c.Cookie("id_token"); err == nil {
		idToken = cookie.Value
	}
	if cookie, err := c.Cookie("refresh_token"); err == nil {
		refreshToken = cookie.Value
	}

	if accessToken == "" && idToken == "" {
		return c.JSON(http.StatusUnauthorized, GetTokenInfoResponse{
			Success: false,
			Message: "Not authenticated",
		})
	}

	log.Printf("SUCCESS: Token information retrieved")
	return c.JSON(http.StatusOK, GetTokenInfoResponse{
		Success:      true,
		Message:      "Token information retrieved successfully",
		AccessToken:  accessToken,
		IdToken:      idToken,
		RefreshToken: refreshToken,
	})
}
