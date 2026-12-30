package controlhttp

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/http/middleware"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleMachineStatus(c *gin.Context) {
	ctx, caller := requestContext(c)
	machineID := providersvc.UserMachineID(caller)
	var machine *providermodel.SandboxInstance
	if cp.Sandboxes != nil {
		for _, inst := range cp.Sandboxes.ListForUser(caller) {
			if inst.SandboxID == machineID || inst.Persistent {
				copyInst := inst
				machine = &copyInst
				break
			}
		}
	}
	var localRunners any = []any{}
	if cp.Runners != nil {
		localRunners = cp.Runners.ListRunners(ctx, caller)
	}
	c.JSON(http.StatusOK, gin.H{
		"machine_id":    machineID,
		"pool_enabled":  cp.Sandboxes != nil,
		"machine":       machine,
		"local_runners": localRunners,
	})
}

func (cp *Server) handleMachineWake(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Sandboxes == nil {
		abortHTTPError(c, internalErr("cloud machine pool is not enabled on this server"))
		return
	}
	inst, err := cp.Sandboxes.EnsureUserMachine(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, inst)
}

func (cp *Server) restSandboxProvision(c *gin.Context) {
	if cp.Sandboxes == nil {
		abortHTTPError(c, internalErr("cloud sandbox pool is not enabled"))
		return
	}
	var req providermodel.ProvisionRequest
	if err := bindJSON(c, &req); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	ctx, caller := requestContext(c)
	inst, err := cp.Sandboxes.Provision(ctx, caller, req)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, inst)
}

func (cp *Server) restSandboxList(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	var list []providermodel.SandboxInstance
	if cp.Sandboxes != nil {
		list = cp.Sandboxes.ListForUser(caller)
	}
	if list == nil {
		list = []providermodel.SandboxInstance{}
	}
	c.JSON(http.StatusOK, gin.H{"sandboxes": list})
}

func (cp *Server) restSandboxRelease(c *gin.Context) {
	if cp.Sandboxes == nil {
		abortHTTPError(c, internalErr("cloud sandbox pool is not enabled"))
		return
	}
	sandboxID := strings.TrimSpace(c.Param("sandboxID"))
	if sandboxID == "" {
		abortHTTPError(c, badRequestErr("missing sandbox_id"))
		return
	}
	ctx, caller := requestContext(c)
	if err := cp.Sandboxes.Release(ctx, caller, sandboxID); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"released": true})
}

func (cp *Server) restRunnerList(c *gin.Context) {
	ctx, caller := requestContext(c)
	runners := cp.Runners.ListRunners(ctx, caller)
	c.JSON(http.StatusOK, gin.H{"runners": runners})
}

func (cp *Server) restWorkspaceFiles(c *gin.Context) {
	runnerID := strings.TrimSpace(c.Query("runner_id"))
	if runnerID == "" {
		abortHTTPError(c, badRequestErr("missing runner_id"))
		return
	}
	maxFiles := 300
	if v, ok, err := queryInt(c, "max_files"); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	} else if ok && v > 0 && v <= 1000 {
		maxFiles = v
	}
	ctx, caller := requestContext(c)
	if err := cp.AuthorizeRunner(ctx, caller, runnerID); err != nil {
		abortDomainError(c, err)
		return
	}
	snap, err := cp.Runners.WorkspaceSnapshot(ctx, runnerID, protocol.WorkspaceSnapshotParams{
		MaxFiles:      maxFiles,
		IncludeGit:    true,
		IncludeSkills: true,
	})
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, snap)
}

func (cp *Server) restWorkspaceReadFile(c *gin.Context) {
	runnerID := strings.TrimSpace(c.Query("runner_id"))
	filePath := strings.TrimSpace(c.Query("path"))
	if runnerID == "" || filePath == "" {
		abortHTTPError(c, badRequestErr("missing runner_id or path"))
		return
	}
	ctx, caller := requestContext(c)
	if err := cp.AuthorizeRunner(ctx, caller, runnerID); err != nil {
		abortDomainError(c, err)
		return
	}
	rawArgs, _ := json.Marshal(map[string]any{"file_path": filePath})
	res, err := cp.Runners.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
		ToolName:  "fs.read",
		Arguments: rawArgs,
		TimeoutMs: 15_000,
	}, nil)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if res.Status != protocol.ToolStatusOk {
		abortHTTPError(c, internalErr(res.Output))
		return
	}
	c.JSON(http.StatusOK, gin.H{"path": filePath, "content": res.Output})
}
