package handler

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/response"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/gin-gonic/gin"
)

// MachineHandler serves `/api/v1/machines/:id` lifecycle endpoints over a `model.Driver`.
type MachineHandler struct {
	driver model.Driver
}

func NewMachineHandler(driver model.Driver) *MachineHandler {
	return &MachineHandler{driver: driver}
}

func (h *MachineHandler) statusOf(ctx context.Context, id string) (model.RuntimeStatus, error) {
	if sp, ok := h.driver.(model.StatusProvider); ok {
		st, err := sp.StatusSandbox(ctx, id)
		if err != nil {
			return model.RuntimeStatus{}, err
		}
		st.SandboxID = id
		return st, nil
	}
	return model.RuntimeStatus{
		SandboxID:    id,
		State:        model.RuntimeStateRunning,
		WorkspaceDir: "/workspace",
	}, nil
}

// Create handles `PUT /api/v1/machines/:id`.
func (h *MachineHandler) Create(c *gin.Context) {
	id := c.Param("id")
	var spec model.SandboxSpec
	if err := c.ShouldBindJSON(&spec); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			response.FailFromError(c, err)
			return
		}
		response.Fail(c, http.StatusBadRequest, response.CodeInvalidArgument, "invalid sandbox spec JSON: "+err.Error())
		return
	}
	spec.SandboxID = id

	wsDir, err := h.driver.CreateSandbox(c.Request.Context(), spec)
	if err != nil {
		response.FailFromError(c, err)
		return
	}
	if wsDir == "" {
		wsDir = "/workspace"
	}

	st, _ := h.statusOf(c.Request.Context(), id)
	if st.State == "" {
		st.State = model.RuntimeStateRunning
	}
	st.SandboxID = id
	st.WorkspaceDir = wsDir
	response.OK(c, st)
}

// Get handles `GET /api/v1/machines/:id`.
func (h *MachineHandler) Get(c *gin.Context) {
	id := c.Param("id")
	st, err := h.statusOf(c.Request.Context(), id)
	if err != nil {
		response.FailFromError(c, err)
		return
	}
	response.OK(c, st)
}

// Start handles `POST /api/v1/machines/:id/start`.
func (h *MachineHandler) Start(c *gin.Context) {
	id := c.Param("id")
	var spec model.SandboxSpec
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&spec); err != nil && !errors.Is(err, io.EOF) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				response.FailFromError(c, err)
				return
			}
			response.Fail(c, http.StatusBadRequest, response.CodeInvalidArgument, "invalid sandbox spec JSON: "+err.Error())
			return
		}
	}
	spec.SandboxID = id

	var (
		wsDir string
		err   error
	)
	if hib, ok := h.driver.(model.HibernatableDriver); ok {
		wsDir, err = hib.StartSandbox(c.Request.Context(), spec)
	} else {
		wsDir, err = h.driver.CreateSandbox(c.Request.Context(), spec)
	}
	if err != nil {
		response.FailFromError(c, err)
		return
	}
	if wsDir == "" {
		wsDir = "/workspace"
	}

	st, _ := h.statusOf(c.Request.Context(), id)
	if st.State == "" {
		st.State = model.RuntimeStateRunning
	}
	st.SandboxID = id
	st.WorkspaceDir = wsDir
	response.OK(c, st)
}

// Stop handles `POST /api/v1/machines/:id/stop`.
func (h *MachineHandler) Stop(c *gin.Context) {
	id := c.Param("id")
	var err error
	if hib, ok := h.driver.(model.HibernatableDriver); ok {
		err = hib.StopSandbox(c.Request.Context(), id)
	} else {
		err = model.DestroyWithStoragePolicy(c.Request.Context(), h.driver, id, false)
	}
	if err != nil {
		response.FailFromError(c, err)
		return
	}
	response.OK(c, model.RuntimeStatus{
		SandboxID: id,
		State:     model.RuntimeStateStopped,
	})
}

// Delete handles `DELETE /api/v1/machines/:id?purge_storage=1|true`.
func (h *MachineHandler) Delete(c *gin.Context) {
	id := c.Param("id")
	rawPurge := strings.TrimSpace(c.Query("purge_storage"))
	purge := rawPurge == "1" || strings.EqualFold(rawPurge, "true")
	if err := model.DestroyWithStoragePolicy(c.Request.Context(), h.driver, id, purge); err != nil {
		response.FailFromError(c, err)
		return
	}
	response.OK(c, model.RuntimeStatus{
		SandboxID: id,
		State:     model.RuntimeStateAbsent,
	})
}
