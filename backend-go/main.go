package main

import (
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

	if len(allowedOrigins()) == 0 {
		return fmt.Errorf("APP_ORIGIN is required outside local development")
	}

	e := echo.New()
	// 画面パスと Trace ID を Context に保存し、SDK の呼び出しに引き継ぐ。
	e.Use(propagateSaaSusContext)
	// リクエスト単位のログに Trace ID を含める。クエリや Cookie は記録しない。
	e.Use(echomiddleware.LoggerWithConfig(echomiddleware.LoggerConfig{
		Format: "time=${time_rfc3339} method=${method} path=${path} status=${status} trace_id=${header:X-SaaSus-Trace-Id}\n",
	}))
	e.Use(
		echomiddleware.CORSWithConfig(echomiddleware.CORSConfig{
			AllowCredentials: true,
			AllowOrigins:     allowedOrigins(),
			AllowMethods: []string{
				http.MethodGet,
				http.MethodPost,
				http.MethodOptions,
			},
			AllowHeaders: []string{
				"Authorization",
				"Content-Type",
				"X-Requested-With",
				"X-SaaSus-Referer",
				"X-SaaSus-Trace-Id",
			},
			MaxAge: 86400,
		}),
	)

	// 全 POST リクエストの送信元と Content-Type を確認する。
	e.Use(validatePostRequest)

	// メールアドレスまたはログイン ID でログインを開始し、SRP チャレンジを取得する。
	e.POST("/challenge", challenge)

	// テナント属性の login_domain を使ったログインの応用例を開始する。
	e.POST("/challenge-id", challengeId)

	// SRP の署名を検証し、認証結果または追加チャレンジを受け取る。
	e.POST("/verify", verify)

	// 仮パスワードでログインした場合に、新しいパスワードを設定する。
	e.POST("/new-password", newPassword)

	// MFA の認証コードを検証する。
	e.POST("/mfa", verifyMFA)

	// MFA の現在の設定を取得する。
	e.GET("/mfa/settings", mfaSettings, authenticateUser)

	// 認証アプリのセットアップキーを取得する。
	e.POST("/mfa/setup", mfaSetup, authenticateUser)

	// 認証アプリのコードを検証し、MFA を有効にする。
	e.POST("/mfa/setup/verify", mfaSetupVerify, authenticateUser)

	// メール方式の MFA を有効にする。
	e.POST("/mfa/settings/email", mfaEnableEmail, authenticateUser)

	// MFA を無効にする。
	e.POST("/mfa/settings/disable", mfaDisable, authenticateUser)

	// 端末記憶の設定を取得する。
	e.GET("/device/settings", deviceSettings)

	// 端末の SRP 公開値を送り、署名計算に必要なチャレンジを取得する。
	e.POST("/device/challenge", deviceChallenge)

	// 端末の SRP 署名を検証する。
	e.POST("/device/verify", verifyDevice)

	// ログイン後に新しい端末を登録し、記憶状態を設定する。
	e.POST("/device/confirm", confirmDevice, authenticateUser)

	// ログイン中のユーザー情報を取得する。
	e.GET("/userinfo", getUserInfo, authenticateUser)

	// リフレッシュトークンを使って ID・アクセストークンを更新する。
	e.POST("/refresh", refreshTokens)

	// リフレッシュトークンを無効化し、Cookie を削除する。
	e.POST("/logout", logout)

	port := os.Getenv("PORT")
	if port == "" {
		port = "80"
	}

	log.Printf("Server starting on port %s", port)

	return e.Start(":" + port)
}
