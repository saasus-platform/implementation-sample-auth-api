package main

import (
	"context"
	"regexp"
	"strings"

	"github.com/labstack/echo/v4"
	"github.com/saasus-platform/saasus-sdk-go/ctxlib"
)

var traceIDPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// propagateSaaSusContext は画面パスと Trace ID を SDK のリクエストへ引き継ぐ。
func propagateSaaSusContext(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		req := c.Request()
		ctx := req.Context()
		path := req.Header.Get("X-SaaSus-Referer")
		if strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") && !strings.ContainsAny(path, "?#\r\n") {
			ctx = context.WithValue(ctx, ctxlib.XSaaSusRefererKey, path)
		}
		traceID := req.Header.Get("X-SaaSus-Trace-Id")
		if traceIDPattern.MatchString(traceID) {
			ctx = context.WithValue(ctx, ctxlib.XSaaSusTraceIDKey, traceID)
		} else {
			// クライアントが送った任意の文字列をログへ出さない。
			req.Header.Del("X-SaaSus-Trace-Id")
		}
		c.SetRequest(req.WithContext(ctx))
		return next(c)
	}
}
