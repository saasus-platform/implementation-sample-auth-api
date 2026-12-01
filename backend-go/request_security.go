package main

import (
	"mime"
	"net/http"
	"os"

	"github.com/labstack/echo/v4"
)

// allowedOrigins はブラウザからのリクエストを受け付ける画面のオリジン。
func allowedOrigins() []string {
	origins := []string{}
	if origin := os.Getenv("APP_ORIGIN"); origin != "" {
		origins = append(origins, origin)
	}
	if os.Getenv("APP_ENV") == "local" {
		origins = append(origins, "http://localhost:3000")
	}
	return origins
}

// validatePostRequest は状態を変更する POST の送信元と形式を確認する。
func validatePostRequest(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if c.Request().Method != http.MethodPost {
			return next(c)
		}
		mediaType, _, err := mime.ParseMediaType(c.Request().Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			return c.NoContent(http.StatusForbidden)
		}
		origin := c.Request().Header.Get("Origin")
		for _, allowed := range allowedOrigins() {
			if origin == allowed {
				return next(c)
			}
		}
		return c.NoContent(http.StatusForbidden)
	}
}
