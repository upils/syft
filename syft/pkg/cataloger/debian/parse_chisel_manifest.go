package debian

import (
	"context"
	"fmt"
	"strings"

	"github.com/anchore/packageurl-go"
	chiselManifest "github.com/canonical/chisel/public/manifest"
	"github.com/klauspost/compress/zstd"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// parseChiselManifest parses a Chisel manifest.wall file and returns a pkg.Package per Debian package
// recorded in the manifest. The manifest is a ZSTD-compressed jsonwall database.
func parseChiselManifest(_ context.Context, _ file.Resolver, env *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	zr, err := zstd.NewReader(reader)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to create zstd reader for chisel manifest: %w", err)
	}
	defer zr.Close()

	m, err := chiselManifest.Read(zr)
	if err != nil {
		// Not a valid chisel manifest — skip gracefully. The glob **/manifest.wall may match
		// unrelated files; log at trace so it's visible without being noisy.
		log.WithFields("location", reader.Location.RealPath, "error", err).Trace("skipping file: not a valid chisel manifest")
		return nil, nil, nil
	}

	var release *linux.Release
	if env != nil {
		release = env.LinuxRelease
	}

	var pkgs []pkg.Package

	if err := m.IteratePackages(func(p *chiselManifest.Package) error {
		var slices []string
		if sliceErr := m.IterateSlices(p.Name, func(s *chiselManifest.Slice) error {
			// IterateSlices uses jsonwall prefix matching, which can match slices from
			// packages whose name starts with p.Name (e.g. "libgcc" matches "libgcc-s1_libs").
			// Filter to only slices that genuinely belong to this package.
			if strings.HasPrefix(s.Name, p.Name+"_") {
				slices = append(slices, s.Name)
			}
			return nil
		}); sliceErr != nil {
			return fmt.Errorf("iterating slices for package %q: %w", p.Name, sliceErr)
		}

		entry := pkg.ChiselDBEntry{
			Package:      p.Name,
			Version:      p.Version,
			Architecture: p.Arch,
			Digest:       p.Digest,
			Slices:       slices,
		}

		pkgs = append(pkgs, newChiselPackage(entry, reader.Location, release))
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("iterating chisel manifest packages: %w", err)
	}

	return pkgs, nil, nil
}

func newChiselPackage(entry pkg.ChiselDBEntry, location file.Location, release *linux.Release) pkg.Package {
	p := pkg.Package{
		Name:      entry.Package,
		Version:   entry.Version,
		Type:      pkg.DebPkg,
		PURL:      chiselPackageURL(entry, release),
		Locations: file.NewLocationSet(location.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)),
		Metadata:  entry,
	}
	p.SetID()
	return p
}

func chiselPackageURL(entry pkg.ChiselDBEntry, distro *linux.Release) string {
	if distro == nil {
		// Chisel only runs on Debian/Ubuntu; fall back to a debian identity so packages
		// always get a usable PURL (same approach as deb-archive-cataloger).
		distro = &linux.Release{IDLike: []string{"debian"}}
	}

	if distro.ID != "debian" && !internal.StringInSlice("debian", distro.IDLike) {
		return ""
	}

	return packageurl.NewPackageURL(
		packageurl.TypeDebian,
		distro.ID,
		entry.Package,
		entry.Version,
		pkg.PURLQualifiers(
			map[string]string{
				pkg.PURLQualifierArch: entry.Architecture,
			},
			distro,
		),
		"",
	).ToString()
}
