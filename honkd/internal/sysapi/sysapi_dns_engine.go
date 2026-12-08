package sysapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"honkd/internal/mosdns"
)

func (h *Handler) handleDNSEngineStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}
	writeJSON(w, http.StatusOK, h.cfg.MosdnsMgr.Status(r.Context()))
}

func (h *Handler) handleDNSEngineEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var override *mosdns.Config
	var reqCfg mosdns.Config
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&reqCfg); err != nil {
		if !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
			return
		}
	} else {
		override = &reqCfg
	}

	st, err := h.cfg.MosdnsMgr.Enable(r.Context(), override)
	if err != nil {
		if errors.Is(err, mosdns.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, "invalid_dns_engine_config", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "dns_engine_enable_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) handleDNSEngineDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	st, err := h.cfg.MosdnsMgr.Disable(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dns_engine_disable_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) handleDNSEngineConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var reqCfg mosdns.Config
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&reqCfg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	st, err := h.cfg.MosdnsMgr.UpdateConfig(r.Context(), reqCfg)
	if err != nil {
		if errors.Is(err, mosdns.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, "invalid_dns_engine_config", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "dns_engine_config_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) handleDNSEngineFlush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	flushed, err := h.cfg.MosdnsMgr.FlushCache(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dns_engine_flush_failed", err.Error())
		return
	}
	if flushed == nil {
		flushed = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"flushed": flushed,
	})
}

type dnsEngineWarmupRequest struct {
	Packs         []string `json:"packs"`
	CustomDomains []string `json:"custom_domains"`
}

func (h *Handler) handleDNSEngineWarmup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var reqBody dnsEngineWarmupRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&reqBody); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	wctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	res, err := h.cfg.MosdnsMgr.Warmup(wctx, reqBody.Packs, reqBody.CustomDomains)
	if err != nil {
		if errors.Is(err, mosdns.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, "invalid_dns_engine_config", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "dns_engine_warmup_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleDNSEngineUpdateCNIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	uctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	res, err := h.cfg.MosdnsMgr.UpdateCNIP(uctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dns_engine_update_cn_ip_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleDNSEngineAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}

	q := r.URL.Query()
	opts := mosdns.QueryAuditOptions{
		Query:    q.Get("q"),
		Status:   q.Get("status"),
		ClientIP: q.Get("client_ip"),
	}
	if s := q.Get("limit"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			opts.Limit = n
		}
	}
	if s := q.Get("hours"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			opts.Hours = n
		}
	}

	actx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	res, err := h.cfg.MosdnsMgr.QueryAudit(actx, opts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dns_engine_audit_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleDNSEngineRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, h.cfg.MosdnsMgr.GetRules(r.Context()))
	case http.MethodPost:
		var req mosdns.RulesUpdateRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 2*1024*1024))
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
			return
		}
		res, err := h.cfg.MosdnsMgr.SaveRules(r.Context(), req)
		if err != nil {
			if errors.Is(err, mosdns.ErrInvalidConfig) {
				writeError(w, http.StatusBadRequest, "invalid_dns_rules", err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "dns_engine_rules_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET or POST is allowed")
	}
}

func (h *Handler) handleDNSEngineClearLearned(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	res, err := h.cfg.MosdnsMgr.ClearLearnedCN(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dns_engine_clear_learned_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleDNSEngineAdblockSubscriptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	var req mosdns.AdblockSubscriptionsRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 512*1024))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}
	sctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := h.cfg.MosdnsMgr.SaveAdblockSubscriptions(sctx, req.Subscriptions)
	if err != nil {
		if errors.Is(err, mosdns.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, "invalid_adblock_subscriptions", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "adblock_subscriptions_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleDNSEngineRefreshAdblockSubscriptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	rctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := h.cfg.MosdnsMgr.RefreshAdblockSubscriptions(rctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "adblock_subscriptions_refresh_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
