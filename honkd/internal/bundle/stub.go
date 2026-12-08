//go:build !embedbundle || !linux || (!amd64 && !arm64)

package bundle

// Embedded reports whether runtime assets are embedded into this binary.
func Embedded() bool {
	return false
}

// Assets returns metadata for all embedded runtime assets, or nil if none.
func Assets() []Asset {
	return nil
}

func embeddedEntries() []Entry {
	return nil
}
