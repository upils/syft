package pkg

// ChiselDBEntry represents all captured data for a Chisel package entry, parsed from a Chisel manifest
// (manifest.wall). Each entry corresponds to one Debian source package whose file slices have been
// extracted into the rootfs by Chisel.
//
// See https://github.com/canonical/chisel for details on the Chisel tool and its manifest format.
type ChiselDBEntry struct {
	// Package is the Debian package name (e.g. "coreutils")
	Package string `json:"package"`

	// Version is the Debian package version as recorded in the Chisel manifest
	Version string `json:"version"`

	// Architecture is the target architecture (e.g. "amd64", "arm64")
	Architecture string `json:"architecture"`

	// Digest is the SHA-256 digest of the source .deb archive
	Digest string `json:"digest,omitempty"`

	// Slices are the individual Chisel slice names from this package that were installed
	// (e.g. ["coreutils_bins", "coreutils_copyright"])
	Slices []string `json:"slices,omitempty"`
}
