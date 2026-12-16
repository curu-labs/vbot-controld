package transport

import (
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/gin-gonic/gin"
)

type BotGrantView struct {
	Connection ecosystem.AppConnection `json:"connection"`
	Enabled    bool                    `json:"enabled"`
	ToolPerms  map[string]string       `json:"tool_perms,omitempty"`
}

func (cp *ControlPlane) handleEcosystemConnectionsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		c.JSON(http.StatusOK, gin.H{"connections": []ecosystem.AppConnection{}})
		return
	}
	list, err := apps.ListConnections(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"connections": list})
}

func (cp *ControlPlane) handleEcosystemConnectionsSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var in ecosystem.SaveConnectionInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	saved, _, err := apps.SaveAndVerifyConnection(ctx, caller, in)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, saved)
}

func (cp *ControlPlane) handleEcosystemConnectionsTest(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var in ecosystem.SaveConnectionInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" {
		in.ConnectionID = id
	}
	var existingSecret string
	if strings.TrimSpace(in.ConnectionID) != "" {
		if cur, plain, derr := apps.DecryptConnectionSecret(ctx, caller, in.ConnectionID); derr == nil {
			existingSecret = plain
			if strings.TrimSpace(in.Kind) == "" {
				in.Kind = cur.Kind
			}
			if strings.TrimSpace(in.EndpointURL) == "" {
				in.EndpointURL = cur.EndpointURL
			}
			if strings.TrimSpace(in.AuthHeader) == "" {
				in.AuthHeader = cur.AuthHeader
			}
			if in.AuthPrefix == nil {
				p := cur.AuthPrefix
				in.AuthPrefix = &p
			}
			if len(in.Headers) == 0 && len(cur.Headers) > 0 {
				in.Headers = cur.Headers
			}
		}
	}
	res, err := apps.ProbeConnection(ctx, in, existingSecret)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *ControlPlane) handleEcosystemConnectionsDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	connID := strings.TrimSpace(c.Param("id"))
	if connID == "" {
		abortHTTPError(c, badRequestErr("missing connection_id"))
		return
	}
	if err := apps.DeleteConnection(ctx, caller, connID); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (cp *ControlPlane) handleEcosystemConnectionsTools(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		c.JSON(http.StatusOK, gin.H{"tools": []ecosystem.RemoteMcpTool{}})
		return
	}
	connID := strings.TrimSpace(c.Param("id"))
	if connID == "" {
		abortHTTPError(c, badRequestErr("missing connection_id"))
		return
	}
	tools, err := apps.DiscoverTools(ctx, caller, connID, queryBool(c, "refresh"))
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"tools": tools})
}

func (cp *ControlPlane) handleBotGrantsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		c.JSON(http.StatusOK, gin.H{"grants": []BotGrantView{}})
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if st := cp.Bots; st != nil {
		if _, err := st.GetBot(ctx, caller, botID); err != nil {
			abortDomainError(c, err)
			return
		}
	}
	conns, err := apps.ListConnections(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	grants, err := apps.ListBotGrants(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	byConn := make(map[string]ecosystem.BotConnectionGrant, len(grants))
	for _, g := range grants {
		byConn[g.ConnectionID] = g
	}
	views := make([]BotGrantView, 0, len(conns))
	for _, conn := range conns {
		g := byConn[conn.ConnectionID]
		views = append(views, BotGrantView{
			Connection: conn,
			Enabled:    g.Enabled,
			ToolPerms:  g.ToolPerms,
		})
	}
	c.JSON(http.StatusOK, gin.H{"grants": views})
}

func (cp *ControlPlane) handleBotGrantsSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var in ecosystem.BotConnectionGrant
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr("invalid bot.grants.save"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		in.BotID = botID
	}
	if in.BotID == "" || in.ConnectionID == "" {
		abortHTTPError(c, badRequestErr("invalid bot.grants.save"))
		return
	}
	if st := cp.Bots; st != nil {
		if _, err := st.GetBot(ctx, caller, in.BotID); err != nil {
			abortDomainError(c, err)
			return
		}
	}
	if err := apps.SaveBotGrant(ctx, caller, in); err != nil {
		abortDomainError(c, err)
		return
	}
	if in.Enabled {
		if conns, cerr := apps.ListConnections(ctx, caller); cerr == nil {
			for _, conn := range conns {
				if conn.ConnectionID == in.ConnectionID {
					cp.autoResolvePendingGrantGate(ctx, caller, in.BotID, conn)
					break
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
