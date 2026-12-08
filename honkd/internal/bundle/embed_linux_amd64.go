//go:build embedbundle && linux && amd64

package bundle

import (
	"embed"
	"sync"
)

//go:embed assets/amd64/*.gz assets/common/*.gz
var embeddedBundleFS embed.FS

var (
	loadOnce      sync.Once
	cachedEntries []Entry
)

func embeddedEntries() []Entry {
	loadOnce.Do(func() {
		cachedEntries = loadFromEmbedFS(embeddedBundleFS, "amd64")
	})
	return cachedEntries
}

// Embedded reports whether runtime assets are embedded into this binary.
func Embedded() bool {
	return len(embeddedEntries()) > 0
}

// Assets returns metadata for all embedded runtime assets.
func Assets() []Asset {
	return assetsFromEntries(embeddedEntries())
}
