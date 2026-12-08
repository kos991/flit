package trace

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const rawFields = 12

var (
	digitsDotsRe    = regexp.MustCompile(`^[\d.]+$`)
	hostLabelRe     = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	naliLineRe      = regexp.MustCompile(`^(\d{1,3}(?:\.\d{1,3}){3})\s*\[([^\]]+)\]`)
	asnTokenRe      = regexp.MustCompile(`(?i)^AS\d+$`)
	twoLettersRe    = regexp.MustCompile(`[A-Za-z]{2,}`)
	whitespaceRe    = regexp.MustCompile(`\s+`)
	inlineCommentRe = regexp.MustCompile(`\s+#.*$`)
	yamlEscapeRe    = regexp.MustCompile(`\\U[0-9a-fA-F]{8}|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\.`)
	flowFieldRe     = regexp.MustCompile(`(?:^|[{,\s])(name|server)\s*:\s*("(?:\\.|[^"\\])*"|'(?:''|[^'])*'|[^,}\]]+)`)
	proxiesHeaderRe = regexp.MustCompile(`^proxies\s*:\s*(#.*)?$`)
	hasProxiesKeyRe = regexp.MustCompile(`(?m)^[ \t]*proxies\s*:`)
	yamlKVRe        = regexp.MustCompile(`^(name|server)\s*:\s*(.+)$`)

	namedNodeRe    = regexp.MustCompile(`(?m)^[ \t]*(?:'([^']+)'|"([^"]+)"|([A-Za-z0-9_.-]+))[ \t]*:[ \t]*['"]([a-zA-Z0-9+.-]+://[^'"]+)['"]`)
	bareNodeRe     = regexp.MustCompile(`(?m)^[ \t]*['"]([a-zA-Z0-9+.-]+://[^'"]+)['"]`)
	subBlockRe     = regexp.MustCompile(`(?:^|\n)[ \t]*(?:'[^']+'|"[^"]+"|[A-Za-z0-9_.-]+)[ \t]*:[ \t]*\{([^{}]*)\}`)
	subKVURLRe     = regexp.MustCompile(`(?:^|\n)[ \t]*url[ \t]*:[ \t]*['"](https?://[^'"]+)['"]`)
	subKVUARe      = regexp.MustCompile(`(?:^|\n)[ \t]*ua[ \t]*:[ \t]*['"]([^'"]+)['"]`)
	subSimpleURLRe = regexp.MustCompile(`(?:^|\n)[ \t]*(?:(?:'[^']+'|"[^"]+"|[A-Za-z0-9_.-]+)[ \t]*:[ \t]*)?['"](https?://[^'"]+)['"]`)
)

// ValidTarget validates an IPv4 address or DNS hostname (rejecting IPv6, empty, >253 chars, malformed labels).
func ValidTarget(t string) bool {
	if t == "" || len(t) > 253 {
		return false
	}
	if ip := net.ParseIP(t); ip != nil {
		return ip.To4() != nil && !strings.Contains(t, ":")
	}
	if digitsDotsRe.MatchString(t) {
		return false
	}
	labels := strings.Split(t, ".")
	for _, label := range labels {
		if !hostLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

// Hop represents one hop parsed from `nexttrace --raw --show-ips`.
type Hop struct {
	Hop      int      `json:"hop"`
	Timeout  bool     `json:"-"`
	IP       *string  `json:"ip"`
	IPMasked bool     `json:"ip_masked"`
	Hostname *string  `json:"hostname"`
	RTTMs    *float64 `json:"rtt_ms"`
	AS       *string  `json:"as"`
	Country  *string  `json:"country"`
	Prov     *string  `json:"prov"`
	City     *string  `json:"city"`
	Owner    *string  `json:"owner"`
	Lat      *float64 `json:"lat,omitempty"`
	Lon      *float64 `json:"lon,omitempty"`
}

// MarshalJSON preserves the exact Python shape: timeout hops emit {"hop":N,"ip":null}.
func (h Hop) MarshalJSON() ([]byte, error) {
	if h.Timeout {
		return json.Marshal(struct {
			Hop int     `json:"hop"`
			IP  *string `json:"ip"`
		}{
			Hop: h.Hop,
			IP:  nil,
		})
	}
	type hopAlias struct {
		Hop      int      `json:"hop"`
		IP       *string  `json:"ip"`
		IPMasked bool     `json:"ip_masked"`
		Hostname *string  `json:"hostname"`
		RTTMs    *float64 `json:"rtt_ms"`
		AS       *string  `json:"as"`
		Country  *string  `json:"country"`
		Prov     *string  `json:"prov"`
		City     *string  `json:"city"`
		Owner    *string  `json:"owner"`
		Lat      *float64 `json:"lat,omitempty"`
		Lon      *float64 `json:"lon,omitempty"`
	}
	return json.Marshal(hopAlias{
		Hop:      h.Hop,
		IP:       h.IP,
		IPMasked: h.IPMasked,
		Hostname: h.Hostname,
		RTTMs:    h.RTTMs,
		AS:       h.AS,
		Country:  h.Country,
		Prov:     h.Prov,
		City:     h.City,
		Owner:    h.Owner,
		Lat:      h.Lat,
		Lon:      h.Lon,
	})
}

// StopInfo describes why traceroute stopped.
type StopInfo struct {
	Hop    int    `json:"hop"`
	Reason string `json:"reason"`
}

// TraceResult is the exact JSON payload returned by GET /sys/trace/run.
type TraceResult struct {
	Target string   `json:"target"`
	Mode   string   `json:"mode"`
	Port   *int     `json:"port"`
	Hops   []Hop    `json:"hops"`
	Stop   StopInfo `json:"stop"`
	Map    *string  `json:"map"`
}

func strPtrOrNil(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return &s
}

func parseRTT(v string) *float64 {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
		return nil
	}
	rounded := math.Round(n*100) / 100
	return &rounded
}

func parseCoordPair(latRaw, lonRaw string) (*float64, *float64) {
	la, err1 := strconv.ParseFloat(strings.TrimSpace(latRaw), 64)
	lo, err2 := strconv.ParseFloat(strings.TrimSpace(lonRaw), 64)
	if err1 != nil || err2 != nil || math.IsNaN(la) || math.IsNaN(lo) || math.IsInf(la, 0) || math.IsInf(lo, 0) {
		return nil, nil
	}
	if (la == 0 && lo == 0) || la < -90 || la > 90 || lo < -180 || lo > 180 {
		return nil, nil
	}
	la = math.Round(la*10000) / 10000
	lo = math.Round(lo*10000) / 10000
	return &la, &lo
}

// ParseRaw parses `nexttrace --raw --show-ips` stdout into hops and optional MapTrace URL.
func ParseRaw(raw string) ([]Hop, *string) {
	var hops []Hop
	var mapURL *string

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "MapTrace URL:") {
			u := strings.TrimSpace(strings.TrimPrefix(line, "MapTrace URL:"))
			mapURL = &u
			continue
		}
		if !strings.Contains(line, "|") {
			continue
		}

		parts := strings.Split(line, "|")
		for len(parts) < rawFields {
			parts = append(parts, "")
		}

		hopNum, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			continue
		}

		ip := strings.TrimSpace(parts[1])
		if ip == "" || ip == "*" {
			hops = append(hops, Hop{Hop: hopNum, Timeout: true, IP: nil})
			continue
		}

		masked := net.ParseIP(ip) == nil
		var ipPtr *string
		if !masked {
			ipCopy := ip
			ipPtr = &ipCopy
		}

		latPtr, lonPtr := parseCoordPair(parts[10], parts[11])

		hops = append(hops, Hop{
			Hop:      hopNum,
			IP:       ipPtr,
			IPMasked: masked,
			Hostname: strPtrOrNil(parts[2]),
			RTTMs:    parseRTT(parts[3]),
			AS:       strPtrOrNil(parts[4]),
			Country:  strPtrOrNil(parts[5]),
			Prov:     strPtrOrNil(parts[6]),
			City:     strPtrOrNil(parts[7]),
			Owner:    strPtrOrNil(parts[9]),
			Lat:      latPtr,
			Lon:      lonPtr,
		})
	}
	return hops, mapURL
}

type kvString struct {
	key string
	val string
}

// Coords holds latitude, longitude, and map zoom level.
type Coords struct {
	Lat float64
	Lon float64
	Z   int
}

type kvCoords struct {
	key string
	val Coords
}

// Ordered slices preserve exact Python insertion order for deterministic substring matching.
var countryFlagEntries = []kvString{
	{"美国", "us"}, {"united states", "us"}, {"usa", "us"}, {"us", "us"},
	{"香港", "hk"}, {"中国香港", "hk"}, {"hong kong", "hk"}, {"hk", "hk"},
	{"台湾", "tw"}, {"中国台湾", "tw"}, {"taiwan", "tw"}, {"tw", "tw"},
	{"澳门", "mo"}, {"中国澳门", "mo"}, {"macau", "mo"}, {"macao", "mo"}, {"mo", "mo"},
	{"新加坡", "sg"}, {"singapore", "sg"}, {"sg", "sg"},
	{"日本", "jp"}, {"japan", "jp"}, {"jp", "jp"},
	{"韩国", "kr"}, {"south korea", "kr"}, {"korea", "kr"}, {"kr", "kr"},
	{"德国", "de"}, {"germany", "de"}, {"de", "de"},
	{"荷兰", "nl"}, {"netherlands", "nl"}, {"nl", "nl"},
	{"英国", "gb"}, {"united kingdom", "gb"}, {"uk", "gb"}, {"gb", "gb"},
	{"法国", "fr"}, {"france", "fr"}, {"fr", "fr"},
	{"俄罗斯", "ru"}, {"russia", "ru"}, {"ru", "ru"},
	{"加拿大", "ca"}, {"canada", "ca"}, {"ca", "ca"},
	{"澳大利亚", "au"}, {"australia", "au"}, {"au", "au"},
	{"中国", "cn"}, {"china", "cn"}, {"cn", "cn"},
}

var countryFlagMap = func() map[string]string {
	m := make(map[string]string, len(countryFlagEntries))
	for _, e := range countryFlagEntries {
		m[e.key] = e.val
	}
	return m
}()

var countryCoordsMap = map[string]Coords{
	"cn": {31.2304, 121.4737, 8},
	"mo": {22.1987, 113.5439, 11},
	"us": {37.7749, -122.4194, 10},
	"hk": {22.3193, 114.1694, 11},
	"tw": {25.0330, 121.5654, 11},
	"sg": {1.3521, 103.8198, 11},
	"jp": {35.6762, 139.6503, 10},
	"kr": {37.5665, 126.9780, 10},
	"de": {50.1109, 8.6821, 10},
	"nl": {52.3676, 4.9041, 10},
	"gb": {51.5072, -0.1276, 10},
	"fr": {48.8566, 2.3522, 10},
	"ru": {55.7558, 37.6173, 10},
	"ca": {43.6532, -79.3832, 10},
	"au": {-33.8688, 151.2093, 10},
}

var cityCoordsEntries = []kvCoords{
	// US West & Major Hubs
	{"洛杉矶", Coords{34.0522, -118.2437, 10}}, {"los angeles", Coords{34.0522, -118.2437, 10}},
	{"西雅图", Coords{47.6062, -122.3321, 10}}, {"seattle", Coords{47.6062, -122.3321, 10}},
	{"肯特", Coords{47.3809, -122.2348, 10}}, {"kent", Coords{47.3809, -122.2348, 10}},
	{"塔科马", Coords{47.2529, -122.4443, 10}}, {"tacoma", Coords{47.2529, -122.4443, 10}},
	{"圣何塞", Coords{37.3382, -121.8863, 10}}, {"san jose", Coords{37.3382, -121.8863, 10}},
	{"圣克拉拉", Coords{37.3541, -121.9552, 10}}, {"santa clara", Coords{37.3541, -121.9552, 10}},
	{"旧金山", Coords{37.7749, -122.4194, 10}}, {"san francisco", Coords{37.7749, -122.4194, 10}},
	{"弗里蒙特", Coords{37.5485, -121.9886, 10}}, {"fremont", Coords{37.5485, -121.9886, 10}},
	{"纽约", Coords{40.7128, -74.0060, 10}}, {"new york", Coords{40.7128, -74.0060, 10}},
	{"纽瓦克", Coords{40.7357, -74.1724, 10}}, {"newark", Coords{40.7357, -74.1724, 10}},
	{"达拉斯", Coords{32.7767, -96.7970, 10}}, {"dallas", Coords{32.7767, -96.7970, 10}},
	{"芝加哥", Coords{41.8781, -87.6298, 10}}, {"chicago", Coords{41.8781, -87.6298, 10}},
	{"迈阿密", Coords{25.7617, -80.1918, 10}}, {"miami", Coords{25.7617, -80.1918, 10}},
	{"阿什本", Coords{39.0438, -77.4874, 10}}, {"ashburn", Coords{39.0438, -77.4874, 10}},
	{"凤凰城", Coords{33.4484, -112.0740, 10}}, {"phoenix", Coords{33.4484, -112.0740, 10}},
	{"波特兰", Coords{45.5152, -122.6784, 10}}, {"portland", Coords{45.5152, -122.6784, 10}},
	{"亚特兰大", Coords{33.7490, -84.3880, 10}}, {"atlanta", Coords{33.7490, -84.3880, 10}},
	{"休斯顿", Coords{29.7604, -95.3698, 10}}, {"houston", Coords{29.7604, -95.3698, 10}},
	{"拉斯维加斯", Coords{36.1699, -115.1398, 10}}, {"las vegas", Coords{36.1699, -115.1398, 10}},
	{"盐湖城", Coords{40.7608, -111.8910, 10}}, {"salt lake", Coords{40.7608, -111.8910, 10}},
	{"丹佛", Coords{39.7392, -104.9903, 10}}, {"denver", Coords{39.7392, -104.9903, 10}},
	// China Mainland Cities (for local gateway WAN geolocation)
	{"常州", Coords{31.8112, 119.9741, 10}}, {"changzhou", Coords{31.8112, 119.9741, 10}},
	{"南京", Coords{32.0603, 118.7969, 10}}, {"nanjing", Coords{32.0603, 118.7969, 10}},
	{"苏州", Coords{31.2989, 120.5853, 10}}, {"suzhou", Coords{31.2989, 120.5853, 10}},
	{"无锡", Coords{31.4912, 120.3119, 10}}, {"wuxi", Coords{31.4912, 120.3119, 10}},
	{"南通", Coords{31.9802, 120.8943, 10}}, {"扬州", Coords{32.3942, 119.4129, 10}},
	{"镇江", Coords{32.1879, 119.4258, 10}}, {"徐州", Coords{34.2058, 117.2841, 10}},
	{"上海", Coords{31.2304, 121.4737, 10}}, {"shanghai", Coords{31.2304, 121.4737, 10}},
	{"北京", Coords{39.9042, 116.4074, 10}}, {"beijing", Coords{39.9042, 116.4074, 10}},
	{"广州", Coords{23.1291, 113.2644, 10}}, {"guangzhou", Coords{23.1291, 113.2644, 10}},
	{"深圳", Coords{22.5431, 114.0579, 10}}, {"shenzhen", Coords{22.5431, 114.0579, 10}},
	{"杭州", Coords{30.2741, 120.1551, 10}}, {"hangzhou", Coords{30.2741, 120.1551, 10}},
	{"宁波", Coords{29.8683, 121.5440, 10}}, {"温州", Coords{27.9943, 120.6994, 10}},
	{"嘉兴", Coords{30.7468, 120.7555, 10}}, {"绍兴", Coords{30.0298, 120.5803, 10}},
	{"合肥", Coords{31.8206, 117.2272, 10}}, {"武汉", Coords{30.5928, 114.3055, 10}},
	{"成都", Coords{30.5728, 104.0668, 10}}, {"重庆", Coords{29.5630, 106.5516, 10}},
	{"西安", Coords{34.3416, 108.9398, 10}}, {"天津", Coords{39.3434, 117.3616, 10}},
	{"青岛", Coords{36.0671, 120.3826, 10}}, {"济南", Coords{36.6512, 117.1201, 10}},
	{"大连", Coords{38.9140, 121.6147, 10}}, {"沈阳", Coords{41.8057, 123.4315, 10}},
	{"厦门", Coords{24.4798, 118.0894, 10}}, {"福州", Coords{26.0745, 119.2965, 10}},
	{"长沙", Coords{28.2282, 112.9388, 10}}, {"郑州", Coords{34.7466, 113.6254, 10}},
	{"昆明", Coords{24.8801, 102.8329, 10}}, {"南宁", Coords{22.8170, 108.3665, 10}},
	{"海口", Coords{20.0440, 110.1999, 10}}, {"哈尔滨", Coords{45.8038, 126.5350, 10}},
	{"长春", Coords{43.8171, 125.3235, 10}}, {"石家庄", Coords{38.0428, 114.5149, 10}},
	{"太原", Coords{37.8706, 112.5489, 10}}, {"南昌", Coords{28.6820, 115.8579, 10}},
	{"贵阳", Coords{26.6470, 106.6302, 10}}, {"兰州", Coords{36.0611, 103.8343, 10}},
	{"乌鲁木齐", Coords{43.8256, 87.6168, 10}}, {"佛山", Coords{23.0215, 113.1214, 10}},
	{"东莞", Coords{23.0207, 113.7518, 10}}, {"珠海", Coords{22.2710, 113.5767, 10}},
	// Province fallbacks for China
	{"江苏", Coords{32.0603, 118.7969, 9}}, {"浙江", Coords{30.2741, 120.1551, 9}},
	{"广东", Coords{23.1291, 113.2644, 9}}, {"福建", Coords{26.0745, 119.2965, 9}},
	{"山东", Coords{36.6512, 117.1201, 9}}, {"四川", Coords{30.5728, 104.0668, 9}},
	{"湖北", Coords{30.5928, 114.3055, 9}}, {"湖南", Coords{28.2282, 112.9388, 9}},
	{"河南", Coords{34.7466, 113.6254, 9}}, {"安徽", Coords{31.8206, 117.2272, 9}},
	{"陕西", Coords{34.3416, 108.9398, 9}}, {"辽宁", Coords{41.8057, 123.4315, 9}},
	// HK / TW / Asia-Pacific / Europe
	{"香港", Coords{22.3193, 114.1694, 11}}, {"hong kong", Coords{22.3193, 114.1694, 11}},
	{"葵涌", Coords{22.3560, 114.1300, 11}},
	{"台北", Coords{25.0330, 121.5654, 11}}, {"taipei", Coords{25.0330, 121.5654, 11}},
	{"彰化", Coords{23.9833, 120.4500, 11}}, {"changhua", Coords{23.9833, 120.4500, 11}},
	{"台中", Coords{24.1477, 120.6736, 11}}, {"taichung", Coords{24.1477, 120.6736, 11}},
	{"高雄", Coords{22.6273, 120.3014, 11}}, {"kaohsiung", Coords{22.6273, 120.3014, 11}},
	{"新加坡", Coords{1.3521, 103.8198, 11}}, {"singapore", Coords{1.3521, 103.8198, 11}},
	{"东京", Coords{35.6762, 139.6503, 10}}, {"tokyo", Coords{35.6762, 139.6503, 10}},
	{"大阪", Coords{34.6937, 135.5023, 10}}, {"osaka", Coords{34.6937, 135.5023, 10}},
	{"首尔", Coords{37.5665, 126.9780, 10}}, {"seoul", Coords{37.5665, 126.9780, 10}},
	{"法兰克福", Coords{50.1109, 8.6821, 10}}, {"frankfurt", Coords{50.1109, 8.6821, 10}},
	{"阿姆斯特丹", Coords{52.3676, 4.9041, 10}}, {"amsterdam", Coords{52.3676, 4.9041, 10}},
	{"伦敦", Coords{51.5072, -0.1276, 10}}, {"london", Coords{51.5072, -0.1276, 10}},
	{"巴黎", Coords{48.8566, 2.3522, 10}}, {"paris", Coords{48.8566, 2.3522, 10}},
	{"莫斯科", Coords{55.7558, 37.6173, 10}}, {"moscow", Coords{55.7558, 37.6173, 10}},
	{"圣彼得堡", Coords{59.9311, 30.3609, 10}}, {"saint petersburg", Coords{59.9311, 30.3609, 10}},
	{"多伦多", Coords{43.6532, -79.3832, 10}}, {"toronto", Coords{43.6532, -79.3832, 10}},
	{"温哥华", Coords{49.2827, -123.1207, 10}}, {"vancouver", Coords{49.2827, -123.1207, 10}},
	{"悉尼", Coords{-33.8688, 151.2093, 10}}, {"sydney", Coords{-33.8688, 151.2093, 10}},
	{"墨尔本", Coords{-37.8136, 144.9631, 10}}, {"melbourne", Coords{-37.8136, 144.9631, 10}},
}

var cityCoordsMap = func() map[string]Coords {
	m := make(map[string]Coords, len(cityCoordsEntries))
	for _, e := range cityCoordsEntries {
		m[e.key] = e.val
	}
	return m
}()

var residentialKeywords = []string{
	"hinet", "chunghwa", "hkt", "pccw", "hkbn", "comcast", "xfinity",
	"verizon", "spectrum", "cox", "att", "ntt", "kddi", "softbank",
	"telekom", "orange", "vodafone", "residential", "broadband", "home",
}

// InferFlag resolves a two-letter country code from city, province, or country strings.
func InferFlag(country, prov, city string) string {
	for _, text := range []string{city, prov, country} {
		if text == "" {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(text))
		if code, ok := countryFlagMap[low]; ok {
			return code
		}
		for _, e := range countryFlagEntries {
			if len([]rune(e.key)) >= 2 && strings.Contains(low, e.key) {
				return e.val
			}
		}
	}
	return ""
}

// InferCoords resolves (lat, lon, zoom) from city, province, or country flag.
func InferCoords(flag, prov, city string) (*float64, *float64, int) {
	for _, text := range []string{city, prov} {
		if text == "" {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(text))
		if c, ok := cityCoordsMap[low]; ok {
			lat, lon := c.Lat, c.Lon
			return &lat, &lon, c.Z
		}
		for _, e := range cityCoordsEntries {
			if strings.Contains(low, e.key) {
				lat, lon := e.val.Lat, e.val.Lon
				return &lat, &lon, e.val.Z
			}
		}
	}
	if flag != "" {
		if c, ok := countryCoordsMap[flag]; ok {
			lat, lon := c.Lat, c.Lon
			return &lat, &lon, c.Z
		}
	}
	return nil, nil, 10
}

// GeoInfo describes geo metadata for an IP address returned by nexttrace --nali.
type GeoInfo struct {
	IP      string   `json:"ip"`
	AS      *string  `json:"as"`
	Country *string  `json:"country"`
	Prov    *string  `json:"prov"`
	City    *string  `json:"city"`
	Owner   *string  `json:"owner"`
	Region  string   `json:"region"`
	Flag    string   `json:"flag"`
	Kind    string   `json:"kind"`
	Lat     *float64 `json:"lat"`
	Lon     *float64 `json:"lon"`
	Z       int      `json:"z"`
	Source  string   `json:"source"`
}

// NodeGeoItem is the per-node value inside GET /sys/trace/geo {"nodes": {...}}.
type NodeGeoItem struct {
	GeoInfo
	Name string `json:"name"`
	Host string `json:"host"`
}

// ParseNaliLine parses a single output line of `nexttrace --nali --no-color -g cn`.
func ParseNaliLine(line string) (string, *GeoInfo) {
	m := naliLineRe.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return "", nil
	}
	ip := m[1]
	rawTokens := strings.Split(m[2], ",")
	tokens := make([]string, 0, len(rawTokens))
	for _, t := range rawTokens {
		if s := strings.TrimSpace(t); s != "" {
			tokens = append(tokens, s)
		}
	}

	asn := ""
	if len(tokens) > 0 && asnTokenRe.MatchString(tokens[0]) {
		asn = strings.ToUpper(tokens[0])
		tokens = tokens[1:]
	}

	owner := ""
	if len(tokens) >= 2 {
		last := tokens[len(tokens)-1]
		if strings.Contains(last, ".") ||
			twoLettersRe.MatchString(last) ||
			strings.Contains(last, "公司") ||
			strings.Contains(last, "电信") ||
			strings.Contains(last, "联通") ||
			strings.Contains(last, "移动") {
			owner = last
			tokens = tokens[:len(tokens)-1]
		}
	}

	country, prov, city := "", "", ""
	if len(tokens) >= 1 {
		country = tokens[0]
	}
	if len(tokens) >= 2 {
		prov = tokens[1]
	}
	if len(tokens) >= 3 {
		city = tokens[2]
	}

	if country == "中国" && (prov == "香港" || prov == "台湾" || prov == "澳门") {
		country = "中国" + prov
		prov = city
		city = ""
	}

	flag := InferFlag(country, prov, city)
	lat, lon, z := InferCoords(flag, prov, city)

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

	return ip, &GeoInfo{
		IP:      ip,
		AS:      strPtrOrNil(asn),
		Country: strPtrOrNil(country),
		Prov:    strPtrOrNil(prov),
		City:    strPtrOrNil(city),
		Owner:   strPtrOrNil(owner),
		Region:  region,
		Flag:    flag,
		Kind:    kind,
		Lat:     lat,
		Lon:     lon,
		Z:       z,
		Source:  "nexttrace",
	}
}

func b64DecodeStr(raw string) (string, error) {
	s := whitespaceRe.ReplaceAllString(raw, "")
	if s == "" {
		return "", nil
	}
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if rem := len(s) % 4; rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ExtractNameAndHostFromLink extracts (nodeName, host) from proxy share URIs
// (vmess://, ssr://, ss://, vless://, trojan://, hysteria2://, etc.).
func ExtractNameAndHostFromLink(link string) (string, string) {
	raw := strings.Trim(strings.TrimSpace(link), `'"`)
	if raw == "" || !strings.Contains(raw, "://") {
		return "", ""
	}
	low := strings.ToLower(raw)
	if strings.HasPrefix(low, "vmess://") {
		rest := raw[8:]
		fragName := ""
		if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
			rawFrag := rest[hashIdx+1:]
			if u, err := url.PathUnescape(rawFrag); err == nil {
				fragName = strings.TrimSpace(u)
			} else {
				fragName = strings.TrimSpace(rawFrag)
			}
			rest = rest[:hashIdx]
		}
		// Strip trailing ?mux=xray&concurrency=8 query before base64 decoding.
		body := strings.TrimSpace(strings.SplitN(rest, "?", 2)[0])
		if decoded, err := b64DecodeStr(body); err == nil {
			var data map[string]any
			if err := json.Unmarshal([]byte(decoded), &data); err == nil {
				host, _ := data["add"].(string)
				if strings.TrimSpace(host) == "" {
					host, _ = data["host"].(string)
				}
				host = strings.TrimSpace(host)
				name, _ := data["ps"].(string)
				name = strings.TrimSpace(name)
				if name == "" {
					name = fragName
				}
				if !ValidTarget(host) {
					host = ""
				}
				return name, host
			}
		}
		// Fallback to URI-style vmess://uuid@host:port?...#remark
	}
	if strings.HasPrefix(low, "ssr://") {
		body := strings.TrimSpace(strings.SplitN(raw[6:], "#", 2)[0])
		decoded, err := b64DecodeStr(body)
		if err != nil {
			return "", ""
		}
		mainPart, query, hasQuery := strings.Cut(decoded, "/?")
		host := strings.TrimSpace(strings.SplitN(mainPart, ":", 2)[0])
		name := ""
		if hasQuery {
			if qs, err := url.ParseQuery(query); err == nil {
				if remarks := qs.Get("remarks"); remarks != "" {
					if d, err := b64DecodeStr(remarks); err == nil {
						name = strings.TrimSpace(d)
					}
				}
			}
		}
		if !ValidTarget(host) {
			host = ""
		}
		return name, host
	}

	frag := ""
	beforeFrag := raw
	if idx := strings.IndexByte(raw, '#'); idx >= 0 {
		beforeFrag = raw[:idx]
		rawFrag := raw[idx+1:]
		if u, err := url.PathUnescape(rawFrag); err == nil {
			frag = strings.TrimSpace(u)
		} else {
			frag = strings.TrimSpace(rawFrag)
		}
	}

	if strings.HasPrefix(low, "ss://") && !strings.Contains(beforeFrag, "@") {
		body := strings.TrimSpace(strings.SplitN(beforeFrag[5:], "?", 2)[0])
		if decoded, err := b64DecodeStr(body); err == nil && strings.Contains(decoded, "@") {
			idx := strings.LastIndexByte(decoded, '@')
			hostport := decoded[idx+1:]
			host := hostport
			if cidx := strings.LastIndexByte(hostport, ':'); cidx >= 0 {
				host = hostport[:cidx]
			}
			host = strings.Trim(host, "[]")
			if !ValidTarget(host) {
				host = ""
			}
			return frag, host
		}
		return "", ""
	}

	// Normalize official Hysteria2 port-hopping authority syntax (host:443,5000-6000) before url.Parse.
	parseTarget := raw
	if strings.HasPrefix(low, "hysteria2://") || strings.HasPrefix(low, "hy2://") || strings.HasPrefix(low, "hysteria://") {
		if sep := strings.Index(raw, "://"); sep > 0 {
			schemePart := raw[:sep+3]
			rest := raw[sep+3:]
			tailIdx := strings.IndexAny(rest, "/?#")
			authority := rest
			tail := ""
			if tailIdx >= 0 {
				authority = rest[:tailIdx]
				tail = rest[tailIdx:]
			}
			userinfo := ""
			hostport := authority
			if at := strings.LastIndexByte(authority, '@'); at >= 0 {
				userinfo = authority[:at+1]
				hostport = authority[at+1:]
			}
			colonIdx := -1
			if strings.HasPrefix(hostport, "[") {
				if rb := strings.IndexByte(hostport, ']'); rb >= 0 && rb+1 < len(hostport) && hostport[rb+1] == ':' {
					colonIdx = rb + 1
				}
			} else {
				colonIdx = strings.LastIndexByte(hostport, ':')
			}
			if colonIdx >= 0 {
				portSpec := hostport[colonIdx+1:]
				if strings.ContainsAny(portSpec, ",-") {
					primary := strings.Split(portSpec, ",")[0]
					if lo, _, ok := strings.Cut(primary, "-"); ok {
						primary = lo
					}
					parseTarget = schemePart + userinfo + hostport[:colonIdx+1] + strings.TrimSpace(primary) + tail
				}
			}
		}
	}

	u, err := url.Parse(parseTarget)
	if err != nil {
		return "", ""
	}
	host := strings.TrimSpace(u.Hostname())
	if !ValidTarget(host) {
		host = ""
	}
	return frag, host
}

// ExtractNamedBlocks extracts the inner body of every `<blockName> { ... }` block
// from a DAE configuration source, respecting quotes and `#` comments.
func ExtractNamedBlocks(content, blockName string) []string {
	var blocks []string
	pat := regexp.MustCompile(`(?:^|\n)[ \t]*` + regexp.QuoteMeta(blockName) + `[ \t]*\{`)
	pos := 0
	n := len(content)
	for pos < n {
		loc := pat.FindStringIndex(content[pos:])
		if loc == nil {
			break
		}
		start := pos + loc[1]
		i := start
		depth := 1
		var quote byte
		inComment := false
		for i < n && depth > 0 {
			ch := content[i]
			if inComment {
				if ch == '\n' {
					inComment = false
				}
			} else if quote != 0 {
				if ch == '\\' && quote == '"' && i+1 < n {
					i++
				} else if ch == quote {
					quote = 0
				}
			} else {
				switch ch {
				case '#':
					inComment = true
				case '\'', '"':
					quote = ch
				case '{':
					depth++
				case '}':
					depth--
				}
			}
			i++
		}
		end := i - 1
		if end < start {
			end = start
		}
		blocks = append(blocks, content[start:end])
		pos = i
	}
	return blocks
}

// UnescapeYAMLScalar unquotes and unescapes single-quoted, double-quoted, or bare YAML scalar values.
func UnescapeYAMLScalar(val string) string {
	s := strings.TrimSpace(val)
	if s == "" {
		return ""
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		return yamlEscapeRe.ReplaceAllStringFunc(inner, func(seq string) string {
			if strings.HasPrefix(seq, `\U`) && len(seq) == 10 {
				if v, err := strconv.ParseInt(seq[2:], 16, 32); err == nil {
					return string(rune(v))
				}
			}
			if strings.HasPrefix(seq, `\u`) && len(seq) == 6 {
				if v, err := strconv.ParseInt(seq[2:], 16, 32); err == nil {
					return string(rune(v))
				}
			}
			if strings.HasPrefix(seq, `\x`) && len(seq) == 4 {
				if v, err := strconv.ParseInt(seq[2:], 16, 32); err == nil {
					return string(rune(v))
				}
			}
			switch seq {
			case `\"`:
				return `"`
			case `\\`:
				return `\`
			case `\n`:
				return "\n"
			case `\t`:
				return "\t"
			case `\r`:
				return "\r"
			case `\/`:
				return "/"
			default:
				return seq
			}
		})
	}
	return strings.TrimSpace(inlineCommentRe.ReplaceAllString(s, ""))
}

// ParseClashYAMLProxies parses proxy `name` -> `server` mappings from Clash / Mihomo YAML.
func ParseClashYAMLProxies(text string) map[string]string {
	hosts := make(map[string]string)
	lines := strings.Split(text, "\n")
	inProxies := false
	proxiesIndent := -1
	curName := ""
	curServer := ""
	itemIndent := -1

	flush := func() {
		if curName != "" && curServer != "" && ValidTarget(curServer) {
			hosts[curName] = curServer
			hosts[strings.TrimSpace(curName)] = curServer
		}
		curName = ""
		curServer = ""
	}

	for _, rawLine := range lines {
		rawLine = strings.TrimRight(rawLine, "\r")
		stripped := strings.TrimSpace(rawLine)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))
		if !inProxies {
			if proxiesHeaderRe.MatchString(stripped) {
				inProxies = true
				proxiesIndent = indent
			}
			continue
		}
		if indent <= proxiesIndent && !strings.HasPrefix(stripped, "-") {
			flush()
			inProxies = false
			continue
		}
		if strings.HasPrefix(stripped, "- ") {
			flush()
			itemIndent = indent
			rest := strings.TrimSpace(stripped[2:])
			if strings.HasPrefix(rest, "{") {
				found := make(map[string]string, 2)
				for _, fm := range flowFieldRe.FindAllStringSubmatch(rest, -1) {
					found[fm[1]] = UnescapeYAMLScalar(fm[2])
				}
				nVal := found["name"]
				sVal := found["server"]
				if nVal != "" && sVal != "" && ValidTarget(sVal) {
					hosts[nVal] = sVal
					hosts[strings.TrimSpace(nVal)] = sVal
				}
				continue
			}
			if m := yamlKVRe.FindStringSubmatch(rest); m != nil {
				if m[1] == "name" {
					curName = UnescapeYAMLScalar(m[2])
				} else {
					curServer = UnescapeYAMLScalar(m[2])
				}
			}
		} else if itemIndent >= 0 && indent > itemIndent {
			if m := yamlKVRe.FindStringSubmatch(stripped); m != nil {
				if m[1] == "name" {
					curName = UnescapeYAMLScalar(m[2])
				} else {
					curServer = UnescapeYAMLScalar(m[2])
				}
			}
		}
	}
	flush()
	return hosts
}

// ParseSubscriptionBody extracts node name -> server host from JSON (sing-box/Clash),
// Clash/Mihomo YAML, plain URI lines, or base64-encoded URI lines.
func ParseSubscriptionBody(text string) map[string]string {
	hosts := make(map[string]string)
	s := strings.TrimSpace(text)
	if s == "" {
		return hosts
	}

	// 1. JSON (sing-box outbounds or clash json)
	if s[0] == '{' || s[0] == '[' {
		var obj map[string]any
		if err := json.Unmarshal([]byte(s), &obj); err == nil && obj != nil {
			if outbounds, ok := obj["outbounds"].([]any); ok {
				for _, raw := range outbounds {
					item, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					tag, _ := item["tag"].(string)
					srv, _ := item["server"].(string)
					tag, srv = strings.TrimSpace(tag), strings.TrimSpace(srv)
					if tag != "" && srv != "" && ValidTarget(srv) {
						hosts[tag] = srv
					}
				}
			}
			if proxies, ok := obj["proxies"].([]any); ok {
				for _, raw := range proxies {
					item, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					name, _ := item["name"].(string)
					srv, _ := item["server"].(string)
					name, srv = strings.TrimSpace(name), strings.TrimSpace(srv)
					if name != "" && srv != "" && ValidTarget(srv) {
						hosts[name] = srv
					}
				}
			}
			if len(hosts) > 0 {
				return hosts
			}
		}
	}

	// 2. Clash / Mihomo YAML
	if hasProxiesKeyRe.MatchString(s) {
		yamlHosts := ParseClashYAMLProxies(s)
		if len(yamlHosts) > 0 {
			return yamlHosts
		}
	}

	// 3. Plain URI lines or Base64-encoded URI lines
	uriText := s
	if !strings.Contains(uriText, "://") {
		if decoded, err := b64DecodeStr(uriText); err == nil && strings.Contains(decoded, "://") {
			uriText = decoded
		}
	}
	for _, line := range strings.Split(uriText, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "://") {
			continue
		}
		name, host := ExtractNameAndHostFromLink(line)
		if name != "" && host != "" {
			hosts[name] = host
			hosts[strings.TrimSpace(name)] = host
		}
	}
	return hosts
}

// SubSpec describes a subscription URL and optional custom User-Agent.
type SubSpec struct {
	URL string
	UA  string
}

// ParseConfigSources extracts inline node hosts and subscription specs from
// honk-core config source strings.
func ParseConfigSources(contents []string) (inlineHosts map[string]string, subs []SubSpec) {
	inlineHosts = make(map[string]string)
	for _, content := range contents {
		for _, block := range ExtractNamedBlocks(content, "node") {
			for _, m := range namedNodeRe.FindAllStringSubmatch(block, -1) {
				name := m[1]
				if name == "" {
					name = m[2]
				}
				if name == "" {
					name = m[3]
				}
				name = strings.TrimSpace(name)
				_, host := ExtractNameAndHostFromLink(m[4])
				if name != "" && host != "" {
					inlineHosts[name] = host
				}
			}
			for _, m := range bareNodeRe.FindAllStringSubmatch(block, -1) {
				name, host := ExtractNameAndHostFromLink(m[1])
				if name != "" && host != "" {
					if _, exists := inlineHosts[name]; !exists {
						inlineHosts[name] = host
					}
				}
			}
		}

		for _, block := range ExtractNamedBlocks(content, "subscription") {
			seenURLs := make(map[string]bool)
			for _, bm := range subBlockRe.FindAllStringSubmatch(block, -1) {
				inner := bm[1]
				um := subKVURLRe.FindStringSubmatch(inner)
				if um == nil {
					continue
				}
				u := strings.TrimSpace(um[1])
				ua := ""
				if uam := subKVUARe.FindStringSubmatch(inner); uam != nil {
					ua = strings.TrimSpace(uam[1])
				}
				if !seenURLs[u] {
					seenURLs[u] = true
					subs = append(subs, SubSpec{URL: u, UA: ua})
				}
			}
			flat := subBlockRe.ReplaceAllString(block, "")
			for _, sm := range subSimpleURLRe.FindAllStringSubmatch(flat, -1) {
				u := strings.TrimSpace(sm[1])
				if !seenURLs[u] {
					seenURLs[u] = true
					subs = append(subs, SubSpec{URL: u, UA: ""})
				}
			}
		}
	}
	return inlineHosts, subs
}
