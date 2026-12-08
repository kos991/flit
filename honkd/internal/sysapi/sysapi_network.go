package sysapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"honkd/internal/auth"
	"honkd/internal/network"
)

func (h *Handler) handleNetworkStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}
	writeJSON(w, http.StatusOK, h.cfg.NetworkMgr.Status(r.Context()))
}

type networkApplyRequest struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
	Gateway   string `json:"gateway"`
	DryRun    bool   `json:"dry_run"`
}

func (h *Handler) handleNetworkApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var reqBody networkApplyRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&reqBody); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	scheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}

	res, err := h.cfg.NetworkMgr.Apply(r.Context(), network.ApplyRequest{
		Interface: reqBody.Interface,
		Address:   reqBody.Address,
		Gateway:   reqBody.Gateway,
		DryRun:    reqBody.DryRun,
		UIScheme:  scheme,
	})
	if err != nil {
		switch {
		case errors.Is(err, network.ErrBackendUnsupported):
			writeError(w, http.StatusNotImplemented, "backend_unsupported", err.Error())
		case errors.Is(err, network.ErrInvalidNetwork):
			writeError(w, http.StatusBadRequest, "invalid_network", err.Error())
		case errors.Is(err, network.ErrNoChange):
			writeError(w, http.StatusBadRequest, "no_change", err.Error())
		case errors.Is(err, network.ErrNetworkPending):
			writeError(w, http.StatusConflict, "network_pending", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "network_apply_failed", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type networkConfirmRequest struct {
	Nonce string `json:"nonce"`
}

func (h *Handler) handleNetworkConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var reqBody networkConfirmRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&reqBody); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	token := auth.ExtractToken(r)
	byBearer := token != "" && h.cfg.Verifier.Verify(r.Context(), token)
	nonce := strings.TrimSpace(reqBody.Nonce)

	if !byBearer && nonce == "" {
		writeUnauthorizedError(w, "missing bearer token or confirm nonce")
		return
	}

	if err := h.cfg.NetworkMgr.Confirm(r.Context(), nonce, byBearer); err != nil {
		switch {
		case errors.Is(err, network.ErrNoPending):
			writeError(w, http.StatusConflict, "no_pending", err.Error())
		case errors.Is(err, network.ErrUnauthorized):
			writeUnauthorizedError(w, "invalid confirmation nonce")
		default:
			writeError(w, http.StatusInternalServerError, "network_confirm_failed", err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleNetworkRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	if err := h.cfg.NetworkMgr.Rollback(r.Context()); err != nil {
		if errors.Is(err, network.ErrNoPending) {
			writeError(w, http.StatusConflict, "no_pending", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "network_rollback_failed", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func writeUnauthorizedError(w http.ResponseWriter, message string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="honkd"`)
	writeError(w, http.StatusUnauthorized, "unauthorized", message)
}
