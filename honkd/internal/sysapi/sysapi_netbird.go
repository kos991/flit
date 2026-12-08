package sysapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"honkd/internal/netbird"
)

func (h *Handler) handleNetbirdStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, h.cfg.NetbirdMgr.Status(ctx))
}

func (h *Handler) handleNetbirdInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()

	res, err := h.cfg.NetbirdMgr.Install(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "netbird_install_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleNetbirdUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	var req netbird.UpRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	st, err := h.cfg.NetbirdMgr.Up(ctx, req)
	if err != nil {
		switch {
		case errors.Is(err, netbird.ErrInvalidInput):
			writeError(w, http.StatusBadRequest, "invalid_netbird_config", err.Error())
		case errors.Is(err, netbird.ErrNotInstalled):
			writeError(w, http.StatusPreconditionFailed, "netbird_not_installed", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "netbird_up_failed", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) handleNetbirdDown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	st, err := h.cfg.NetbirdMgr.Down(ctx)
	if err != nil {
		if errors.Is(err, netbird.ErrNotInstalled) {
			writeError(w, http.StatusPreconditionFailed, "netbird_not_installed", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "netbird_down_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) handleNetbirdConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	var req netbird.Config
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	st, err := h.cfg.NetbirdMgr.UpdateConfig(ctx, req)
	if err != nil {
		if errors.Is(err, netbird.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, "invalid_netbird_config", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "netbird_config_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}
