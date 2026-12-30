package controlhttp

import (
	"errors"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem/grokimport"
	"github.com/gin-gonic/gin"
)

func grokHTTPError(err error) *httpError {
	switch {
	case errors.Is(err, grokimport.ErrBadLink),
		errors.Is(err, grokimport.ErrCardMissing),
		errors.Is(err, grokimport.ErrNotShared),
		errors.Is(err, grokimport.ErrCursorNotConnected),
		errors.Is(err, grokimport.ErrCursorUnauthorized),
		errors.Is(err, grokimport.ErrCursorPlanRequired),
		errors.Is(err, grokimport.ErrBadAnswer):
		return badRequestErr(err.Error())
	default:
		return domainHTTPError(err)
	}
}

func (cp *Server) handleCursorStatus(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Grok == nil {
		c.JSON(http.StatusOK, grokimport.CursorStatus{})
		return
	}
	st, err := cp.Grok.GetStatus(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, st)
}

func (cp *Server) handleCursorSignIn(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Grok == nil {
		abortHTTPError(c, internalErr("grok import store unavailable"))
		return
	}
	loginURL, err := cp.Grok.StartSignIn(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": loginURL})
}

func (cp *Server) handleCursorSignOut(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Grok == nil {
		c.JSON(http.StatusOK, gin.H{"signed_out": true})
		return
	}
	if err := cp.Grok.SignOut(ctx, caller); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"signed_out": true})
}

func (cp *Server) handleGrokPreview(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Grok == nil {
		abortHTTPError(c, internalErr("grok import store unavailable"))
		return
	}
	var p struct {
		Link string `json:"link"`
	}
	_ = bindJSON(c, &p)
	if strings.TrimSpace(p.Link) == "" {
		abortHTTPError(c, badRequestErr("请粘贴 Grok 岗位链接"))
		return
	}
	card, grokPkg, rawJSON, err := cp.Grok.FetchBotFromLink(ctx, caller, p.Link)
	if err != nil {
		if errors.Is(err, grokimport.ErrCursorNotConnected) {
			c.JSON(http.StatusOK, gin.H{
				"need_cursor_auth": true,
				"message":          err.Error(),
			})
			return
		}
		if errors.Is(err, grokimport.ErrCursorUnauthorized) {
			c.JSON(http.StatusOK, gin.H{
				"need_cursor_auth": true,
				"expired":          true,
				"message":          err.Error(),
			})
			return
		}
		abortHTTPError(c, grokHTTPError(err))
		return
	}
	parsedPkg, perr := bot.ParseBotSpecPackage(rawJSON)
	if perr != nil {
		abortHTTPError(c, badRequestErr(perr.Error()))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"need_cursor_auth": false,
		"card":             card,
		"grok_package":     grokPkg,
		"package":          parsedPkg,
		"raw_json":         string(rawJSON),
	})
}

func (cp *Server) handleGrokImport(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Grok == nil {
		abortHTTPError(c, internalErr("grok import store unavailable"))
		return
	}
	var p struct {
		Link     string `json:"link"`
		RunnerID string `json:"runner_id"`
	}
	if err := bindJSON(c, &p); err != nil || strings.TrimSpace(p.Link) == "" {
		abortHTTPError(c, badRequestErr("请粘贴 Grok 岗位链接"))
		return
	}
	_, _, rawJSON, err := cp.Grok.FetchBotFromLink(ctx, caller, p.Link)
	if err != nil {
		abortHTTPError(c, grokHTTPError(err))
		return
	}
	parsedPkg, perr := bot.ParseBotSpecPackage(rawJSON)
	if perr != nil {
		abortHTTPError(c, badRequestErr(perr.Error()))
		return
	}
	created, ierr := cp.ImportBotPackage(ctx, caller, parsedPkg, p.RunnerID, false)
	if ierr != nil {
		abortDomainError(c, ierr)
		return
	}
	c.JSON(http.StatusOK, created)
}
