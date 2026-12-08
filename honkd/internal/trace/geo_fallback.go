package trace

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

const (
	defaultGeoBatchURL  = "http://ip-api.com/batch?lang=zh-CN&fields=status,query,country,countryCode,regionName,city,lat,lon,isp,org,as"
	defaultGeoSingleURL = "https://ipwho.is/"
	geoHTTPTimeout      = 6 * time.Second
	maxGeoHTTPBatchSize = 100
	maxGeoSingleRetries = 8
	naliFailureCooldown = 10 * time.Minute
)

func (h *Handler) geoHTTPClient() *http.Client {
	if h.cfg.HTTPClient != nil {
		return h.cfg.HTTPClient
	}
	return &http.Client{Timeout: geoHTTPTimeout}
}

// lookupGeoViaHTTPFallback resolves IP geolocation using honkd's own HTTP client
// (which can traverse the gateway proxy when direct ISP access to api.nxtrace.org
// is blocked or times out under `pname(nexttrace) -> direct(must)`).
func (h *Handler) lookupGeoViaHTTPFallback(ctx context.Context, ips []string) map[string]GeoInfo {
	out := make(map[string]GeoInfo, len(ips))
	if len(ips) == 0 {
		return out
	}

	batchURL := h.geoBatchURL
	if batchURL == "" {
		batchURL = defaultGeoBatchURL
	}
	client := h.geoHTTPClient()

	// 1. Batch lookup via ip-api.com/batch?lang=zh-CN (up to 100 IPs per POST).
	for start := 0; start < len(ips); start += maxGeoHTTPBatchSize {
		end := start + maxGeoHTTPBatchSize
		if end > len(ips) {
			end = len(ips)
		}
		chunk := ips[start:end]
		if res := fetchIPAPIBatch(ctx, client, batchURL, chunk); len(res) > 0 {
			for ip, info := range res {
				out[ip] = info
			}
		}
	}

	// 2. Secondary single-IP HTTPS fallback via ipwho.is for any still-missing IPs.
	var remaining []string
	for _, ip := range ips {
		if _, ok := out[ip]; !ok {
			remaining = append(remaining, ip)
		}
	}
	if len(remaining) > maxGeoSingleRetries {
		remaining = remaining[:maxGeoSingleRetries]
	}
	if len(remaining) > 0 {
		singleBase := h.geoSingleURL
		if singleBase == "" {
			singleBase = defaultGeoSingleURL
		}
		for _, ip := range remaining {
			if info, ok := fetchIPWhoisSingle(ctx, client, singleBase, ip); ok {
				out[ip] = info
			}
		}
	}

	return out
}

func fetchIPAPIBatch(ctx context.Context, client *http.Client, endpoint string, ips []string) map[string]GeoInfo {
	out := make(map[string]GeoInfo, len(ips))
	if len(ips) == 0 {
		return out
	}
	bodyBytes, err := json.Marshal(ips)
	if err != nil {
		return out
	}
	qctx, cancel := context.WithTimeout(ctx, geoHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(qctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return out
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "honkd-geo/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return out
	}

	var rows []struct {
		Status      string  `json:"status"`
		Query       string  `json:"query"`
		Country     string  `json:"country"`
		CountryCode string  `json:"countryCode"`
		RegionName  string  `json:"regionName"`
		City        string  `json:"city"`
		Lat         float64 `json:"lat"`
		Lon         float64 `json:"lon"`
		ISP         string  `json:"isp"`
		Org         string  `json:"org"`
		AS          string  `json:"as"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return out
	}

	for _, r := range rows {
		if !strings.EqualFold(strings.TrimSpace(r.Status), "success") {
			continue
		}
		ip := strings.TrimSpace(r.Query)
		if ip == "" {
			continue
		}
		owner := strings.TrimSpace(r.Org)
		if owner == "" {
			owner = strings.TrimSpace(r.ISP)
		}
		asn := extractASNPrefix(r.AS)
		out[ip] = buildGeoInfoFromHTTP(
			ip, asn,
			r.Country, r.CountryCode, r.RegionName, r.City, owner,
			r.Lat, r.Lon, "ip-api",
		)
	}
	return out
}

func fetchIPWhoisSingle(ctx context.Context, client *http.Client, baseURL, ip string) (GeoInfo, bool) {
	u := strings.TrimRight(baseURL, "/") + "/" + ip
	qctx, cancel := context.WithTimeout(ctx, geoHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(qctx, http.MethodGet, u, nil)
	if err != nil {
		return GeoInfo{}, false
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "honkd-geo/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return GeoInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return GeoInfo{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return GeoInfo{}, false
	}

	var payload struct {
		IP          string  `json:"ip"`
		Success     bool    `json:"success"`
		Country     string  `json:"country"`
		CountryCode string  `json:"country_code"`
		Region      string  `json:"region"`
		City        string  `json:"city"`
		Latitude    float64 `json:"latitude"`
		Longitude   float64 `json:"longitude"`
		Connection  struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || !payload.Success {
		return GeoInfo{}, false
	}

	owner := strings.TrimSpace(payload.Connection.ISP)
	if owner == "" {
		owner = strings.TrimSpace(payload.Connection.Org)
	}
	asn := ""
	if payload.Connection.ASN > 0 {
		asn = "AS" + itoa(payload.Connection.ASN)
	}
	return buildGeoInfoFromHTTP(
		ip, asn,
		payload.Country, payload.CountryCode, payload.Region, payload.City, owner,
		payload.Latitude, payload.Longitude, "ipwho.is",
	), true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func extractASNPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	fields := strings.Fields(s)
	if len(fields) > 0 && asnTokenRe.MatchString(fields[0]) {
		return strings.ToUpper(fields[0])
	}
	return ""
}

func normalizeHTTPCountry(country, countryCode string) string {
	c := strings.TrimSpace(country)
	cc := strings.ToLower(strings.TrimSpace(countryCode))
	switch cc {
	case "hk":
		return "中国香港"
	case "tw":
		return "中国台湾"
	case "mo":
		return "中国澳门"
	case "us":
		if c == "" || strings.EqualFold(c, "United States") {
			return "美国"
		}
	case "jp":
		if c == "" || strings.EqualFold(c, "Japan") {
			return "日本"
		}
	case "sg":
		if c == "" || strings.EqualFold(c, "Singapore") {
			return "新加坡"
		}
	case "kr":
		if c == "" || strings.EqualFold(c, "South Korea") {
			return "韩国"
		}
	case "gb":
		if c == "" || strings.EqualFold(c, "United Kingdom") {
			return "英国"
		}
	case "de":
		if c == "" || strings.EqualFold(c, "Germany") {
			return "德国"
		}
	case "nl":
		if c == "" || strings.EqualFold(c, "Netherlands") {
			return "荷兰"
		}
	case "fr":
		if c == "" || strings.EqualFold(c, "France") {
			return "法国"
		}
	case "ca":
		if c == "" || strings.EqualFold(c, "Canada") {
			return "加拿大"
		}
	case "au":
		if c == "" || strings.EqualFold(c, "Australia") {
			return "澳大利亚"
		}
	case "cn":
		if c == "" || strings.EqualFold(c, "China") {
			return "中国"
		}
	}
	return c
}

func buildGeoInfoFromHTTP(ip, asn, rawCountry, countryCode, rawProv, rawCity, owner string, rawLat, rawLon float64, source string) GeoInfo {
	country := normalizeHTTPCountry(rawCountry, countryCode)
	prov := strings.TrimSpace(rawProv)
	city := strings.TrimSpace(rawCity)
	owner = strings.TrimSpace(owner)

	flag := strings.ToLower(strings.TrimSpace(countryCode))
	if len(flag) != 2 {
		flag = InferFlag(country, prov, city)
	}
	if flag == "uk" {
		flag = "gb"
	}

	var latPtr, lonPtr *float64
	z := 10
	if !math.IsNaN(rawLat) && !math.IsNaN(rawLon) &&
		!math.IsInf(rawLat, 0) && !math.IsInf(rawLon, 0) &&
		(rawLat != 0 || rawLon != 0) &&
		rawLat >= -90 && rawLat <= 90 && rawLon >= -180 && rawLon <= 180 {
		la := math.Round(rawLat*10000) / 10000
		lo := math.Round(rawLon*10000) / 10000
		latPtr = &la
		lonPtr = &lo
		if flag == "hk" || flag == "tw" || flag == "sg" || flag == "mo" {
			z = 11
		}
	} else {
		latPtr, lonPtr, z = InferCoords(flag, prov, city)
	}

	var regionParts []string
	if country != "" {
		regionParts = append(regionParts, country)
	}
	place := city
	if place == "" {
		place = prov
	}
	if place != "" && place != country && !strings.Contains(country, place) {
		regionParts = append(regionParts, place)
	}
	region := strings.Join(regionParts, " · ")
	if region == "" {
		if owner != "" {
			region = owner
		} else {
			region = ip
		}
	}

	ownerLow := strings.ToLower(owner)
	kind := "机房 IP"
	for _, kw := range residentialKeywords {
		if strings.Contains(ownerLow, kw) {
			kind = "住宅/宽带 IP"
			break
		}
	}

	return GeoInfo{
		IP:      ip,
		AS:      strPtrOrNil(asn),
		Country: strPtrOrNil(country),
		Prov:    strPtrOrNil(prov),
		City:    strPtrOrNil(city),
		Owner:   strPtrOrNil(owner),
		Region:  region,
		Flag:    flag,
		Kind:    kind,
		Lat:     latPtr,
		Lon:     lonPtr,
		Z:       z,
		Source:  source,
	}
}
