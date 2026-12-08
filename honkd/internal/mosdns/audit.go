package mosdns

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// QueryAuditOptions controls filtering and aggregation when inspecting OxiDNS query.db.
type QueryAuditOptions struct {
	Limit    int
	Query    string
	Status   string
	ClientIP string
	Hours    int
}

// AuditRankItem represents a single domain or client ranking entry.
type AuditRankItem struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// QueryAuditSummary holds aggregated metrics over the requested audit window.
type QueryAuditSummary struct {
	WindowHours   int             `json:"window_hours"`
	TotalQueries  int64           `json:"total_queries"`
	AdblockCount  int64           `json:"adblock_count"`
	NodataCount   int64           `json:"nodata_count"`
	CacheHitCount int64           `json:"cache_hit_count"`
	CNCount          int64           `json:"cn_count"`
	RemoteCount      int64           `json:"remote_count"`
	IPSelectorCount  int64           `json:"ip_selector_count,omitempty"`
	ErrorCount       int64           `json:"error_count"`
	BlockRatePct     float64         `json:"block_rate_pct"`
	CacheRatePct     float64         `json:"cache_rate_pct"`
	AvgElapsedMs     float64         `json:"avg_elapsed_ms"`
	UniqueClients    int64           `json:"unique_clients"`
	UniqueDomains    int64           `json:"unique_domains"`
	TopDomains       []AuditRankItem `json:"top_domains"`
	TopBlocked       []AuditRankItem `json:"top_blocked"`
	TopIPSelected    []AuditRankItem `json:"top_ip_selected,omitempty"`
	TopClients       []AuditRankItem `json:"top_clients"`
}

// QueryAuditEntry represents one recorded DNS query in OxiDNS query.db.
type QueryAuditEntry struct {
	ID        int64    `json:"id"`
	TsMs      int64    `json:"ts_ms"`
	ClientIP  string   `json:"client_ip"`
	Domain    string   `json:"domain"`
	QType     string   `json:"qtype"`
	RCode     string   `json:"rcode"`
	Action    string   `json:"action"`
	IPSelect  bool     `json:"ip_selected,omitempty"`
	ElapsedMs int64    `json:"elapsed_ms"`
	Answers   []string `json:"answers"`
	Error     string   `json:"error,omitempty"`
}

// QueryAuditResult is the response returned by GET /sys/dns-engine/audit.
type QueryAuditResult struct {
	Available bool              `json:"available"`
	DBPath    string            `json:"db_path"`
	DBSize    int64             `json:"db_size_bytes"`
	Summary   QueryAuditSummary `json:"summary"`
	Records   []QueryAuditEntry `json:"records"`
	Message   string            `json:"message,omitempty"`
}

const auditSQLitePyScript = `
import json, sqlite3, sys, time
from urllib.parse import quote

db_path = sys.argv[1]
limit = max(1, min(500, int(sys.argv[2])))
q_filter = sys.argv[3].strip().lower()
status_filter = sys.argv[4].strip().lower()
client_filter = sys.argv[5].strip().lower()
hours = max(1, min(168, int(sys.argv[6])))

uri = "file:" + quote(db_path.replace("\\", "/"), safe="/:") + "?mode=ro"
conn = sqlite3.connect(uri, uri=True, timeout=0.5)
cur = conn.cursor()
cur.execute("PRAGMA query_only = ON")
cur.execute("PRAGMA busy_timeout = 300")

tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
rec_tbl = next((t for t in tables if t.endswith("_records")), None)
qi_tbl = next((t for t in tables if t.endswith("_question_items")), None)
ts_tbl = next((t for t in tables if t.endswith("_trace_steps")), None)

empty = {
    "summary": {
        "window_hours": hours,
        "total_queries": 0,
        "adblock_count": 0,
        "nodata_count": 0,
        "cache_hit_count": 0,
        "cn_count": 0,
        "remote_count": 0,
        "ip_selector_count": 0,
        "error_count": 0,
        "block_rate_pct": 0.0,
        "cache_rate_pct": 0.0,
        "avg_elapsed_ms": 0.0,
        "unique_clients": 0,
        "unique_domains": 0,
        "top_domains": [],
        "top_blocked": [],
        "top_ip_selected": [],
        "top_clients": [],
    },
    "records": [],
}

if not rec_tbl or not qi_tbl:
    print(json.dumps(empty, ensure_ascii=False))
    sys.exit(0)

trace_tags = {}
if ts_tbl:
    for tid, tag in cur.execute(f"SELECT trace_id, tag FROM {ts_tbl} WHERE tag IS NOT NULL"):
        s = trace_tags.get(tid)
        if s is None:
            s = set()
            trace_tags[tid] = s
        s.add(tag)

trace_action = {}
for tid, tags in trace_tags.items():
    if "block_ads" in tags:
        act = "adblock"
    elif "block_nodata" in tags:
        act = "nodata"
    elif "forward_remote" in tags or "forward_remote_primary" in tags or "forward_remote_backup" in tags:
        act = "remote"
    elif "forward_cn" in tags:
        act = "cn"
    elif "main_cache" in tags:
        act = "cache"
    else:
        act = "other"
    trace_action[tid] = (act, "cn_ip_selector" in tags)

now_ms = int(time.time() * 1000)
cutoff_ms = now_ms - hours * 3600 * 1000

total = 0
adblock_cnt = 0
nodata_cnt = 0
cache_cnt = 0
cn_cnt = 0
remote_cnt = 0
ip_sel_cnt = 0
err_cnt = 0
elapsed_sum = 0
domain_counts = {}
blocked_counts = {}
ip_sel_counts = {}
client_counts = {}
records = []

sql = f"""
SELECT r.id, r.created_at_ms, r.elapsed_ms, r.client_ip, r.trace_id,
       q.name_lc, q.qtype, r.rcode, r.has_response, r.error,
       r.answer_count, r.payload_codec, r.payload
FROM {rec_tbl} r
JOIN {qi_tbl} q ON q.question_set_id = r.question_set_id AND q.question_index = 0
WHERE r.created_at_ms >= ?
ORDER BY r.id DESC
LIMIT 50000
"""

for row in cur.execute(sql, (cutoff_ms,)):
    rid, ts_ms, elapsed_ms, client_ip, trace_id, name_lc, qtype, rcode, has_resp, err_text, ans_cnt, codec, payload = row
    domain = (name_lc or "").rstrip(".")
    act, ip_sel = trace_action.get(trace_id, ("other", False))
    if (err_text and str(err_text).strip()) or (has_resp == 0 and act not in ("adblock", "nodata")):
        act = "error"

    total += 1
    elapsed_sum += int(elapsed_ms or 0)
    if act == "adblock":
        adblock_cnt += 1
        if domain:
            blocked_counts[domain] = blocked_counts.get(domain, 0) + 1
    elif act == "nodata":
        nodata_cnt += 1
    elif act == "cache":
        cache_cnt += 1
    elif act == "cn":
        cn_cnt += 1
    elif act == "remote":
        remote_cnt += 1
    elif act == "error":
        err_cnt += 1

    if ip_sel:
        ip_sel_cnt += 1
        if domain:
            ip_sel_counts[domain] = ip_sel_counts.get(domain, 0) + 1

    if domain:
        domain_counts[domain] = domain_counts.get(domain, 0) + 1
    if client_ip:
        client_counts[client_ip] = client_counts.get(client_ip, 0) + 1

    if len(records) >= limit:
        continue
    if status_filter and status_filter != "all":
        if status_filter == "blocked":
            if act != "adblock":
                continue
        elif status_filter == "ip_selector":
            if not ip_sel:
                continue
        elif status_filter == "ok":
            if act in ("adblock", "nodata", "error"):
                continue
        elif act != status_filter:
            continue
    if client_filter and (client_ip or "").lower() != client_filter:
        continue
    if q_filter and q_filter not in domain.lower() and q_filter not in (client_ip or "").lower():
        continue

    answers = []
    if ans_cnt and ans_cnt > 0 and codec == 0 and payload:
        try:
            raw = payload.decode("utf-8", errors="ignore") if isinstance(payload, (bytes, bytearray)) else str(payload)
            obj = json.loads(raw)
            for item in obj.get("answers_json") or []:
                pt = item.get("payload_text")
                if pt:
                    answers.append(str(pt))
                    if len(answers) >= 6:
                        break
        except Exception:
            pass

    rec = {
        "id": rid,
        "ts_ms": ts_ms,
        "client_ip": client_ip or "",
        "domain": domain,
        "qtype": qtype or "",
        "rcode": rcode or ("SERVFAIL" if act == "error" else ""),
        "action": act,
        "elapsed_ms": int(elapsed_ms or 0),
        "answers": answers,
    }
    if ip_sel:
        rec["ip_selected"] = True
    if err_text:
        rec["error"] = str(err_text)
    records.append(rec)

def top_n(d, n=10):
    items = sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
    return [{"name": k, "count": v} for k, v in items]

block_rate = round((adblock_cnt * 100.0) / total, 1) if total > 0 else 0.0
cacheable = total - adblock_cnt - nodata_cnt
cache_rate = round((cache_cnt * 100.0) / cacheable, 1) if cacheable > 0 else 0.0
avg_ms = round(elapsed_sum / total, 1) if total > 0 else 0.0

out = {
    "summary": {
        "window_hours": hours,
        "total_queries": total,
        "adblock_count": adblock_cnt,
        "nodata_count": nodata_cnt,
        "cache_hit_count": cache_cnt,
        "cn_count": cn_cnt,
        "remote_count": remote_cnt,
        "ip_selector_count": ip_sel_cnt,
        "error_count": err_cnt,
        "block_rate_pct": block_rate,
        "cache_rate_pct": cache_rate,
        "avg_elapsed_ms": avg_ms,
        "unique_clients": len(client_counts),
        "unique_domains": len(domain_counts),
        "top_domains": top_n(domain_counts, 10),
        "top_blocked": top_n(blocked_counts, 10),
        "top_ip_selected": top_n(ip_sel_counts, 10),
        "top_clients": top_n(client_counts, 10),
    },
    "records": records,
}
print(json.dumps(out, ensure_ascii=False))
`

// QueryAudit reads OxiDNS's SQLite query_recorder database in strict read-only
// mode and returns aggregated statistics and filterable recent DNS records.
func (m *Manager) QueryAudit(ctx context.Context, opts QueryAuditOptions) (QueryAuditResult, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	hours := opts.Hours
	if hours <= 0 {
		hours = 24
	}
	if hours > 168 {
		hours = 168
	}
	status := strings.ToLower(strings.TrimSpace(opts.Status))
	if status == "" {
		status = "all"
	}

	dbPath := filepath.Join(m.cacheDirFor(EngineOxiDNS), queryDBFilename)
	res := QueryAuditResult{
		DBPath: dbPath,
		Summary: QueryAuditSummary{
			WindowHours: hours,
			TopDomains:  []AuditRankItem{},
			TopBlocked:  []AuditRankItem{},
			TopClients:  []AuditRankItem{},
		},
		Records: []QueryAuditEntry{},
	}

	info, err := os.Stat(dbPath)
	if err != nil || info.IsDir() || info.Size() == 0 {
		res.Message = "OxiDNS 查询审计数据库尚未生成（query.db）"
		return res, nil
	}
	res.DBSize = info.Size()

	pyBin := "python3"
	for _, cand := range []string{"python3", "python"} {
		if p, lerr := m.lookPath(cand); lerr == nil && strings.TrimSpace(p) != "" {
			if strings.Contains(strings.ToLower(p), "windowsapps") {
				continue
			}
			pyBin = p
			break
		}
	}

	qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	out, err := m.run(
		qctx,
		pyBin,
		"-c", auditSQLitePyScript,
		dbPath,
		strconv.Itoa(limit),
		strings.TrimSpace(opts.Query),
		status,
		strings.TrimSpace(opts.ClientIP),
		strconv.Itoa(hours),
	)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return res, fmt.Errorf("query oxidns audit db: %w: %s", err, detail)
		}
		return res, fmt.Errorf("query oxidns audit db: %w", err)
	}

	var parsed struct {
		Summary QueryAuditSummary `json:"summary"`
		Records []QueryAuditEntry `json:"records"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return res, fmt.Errorf("decode oxidns audit output: %w", err)
	}
	if parsed.Summary.TopDomains == nil {
		parsed.Summary.TopDomains = []AuditRankItem{}
	}
	if parsed.Summary.TopBlocked == nil {
		parsed.Summary.TopBlocked = []AuditRankItem{}
	}
	if parsed.Summary.TopClients == nil {
		parsed.Summary.TopClients = []AuditRankItem{}
	}
	if parsed.Records == nil {
		parsed.Records = []QueryAuditEntry{}
	}
	res.Available = true
	res.Summary = parsed.Summary
	res.Records = parsed.Records
	return res, nil
}
