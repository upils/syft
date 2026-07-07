package debian

import (
	"testing"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestParseChiselManifest(t *testing.T) {
	release := linux.Release{
		ID:     "ubuntu",
		IDLike: []string{"debian"},
	}

	tests := []struct {
		name     string
		fixture  string
		release  *linux.Release
		expected []pkg.Package
	}{
		{
			name:    "parses packages from manifest",
			fixture: "testdata/manifest.wall",
			release: &release,
			expected: []pkg.Package{
				{
					Name:    "base-files",
					Version: "12.4+nmu1ubuntu2",
					Type:    pkg.DebPkg,
					PURL:    "pkg:deb/ubuntu/base-files@12.4%2Bnmu1ubuntu2?arch=amd64&distro=ubuntu",
					Locations: file.NewLocationSet(
						file.NewLocation("testdata/manifest.wall").WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.ChiselDBEntry{
						Package:      "base-files",
						Version:      "12.4+nmu1ubuntu2",
						Architecture: "amd64",
						Digest:       "aabbcc",
						Slices:       []string{"base-files_base", "base-files_copyright"},
					},
				},
				{
					Name:    "libc6",
					Version: "2.39-0ubuntu8.4",
					Type:    pkg.DebPkg,
					PURL:    "pkg:deb/ubuntu/libc6@2.39-0ubuntu8.4?arch=amd64&distro=ubuntu",
					Locations: file.NewLocationSet(
						file.NewLocation("testdata/manifest.wall").WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.ChiselDBEntry{
						Package:      "libc6",
						Version:      "2.39-0ubuntu8.4",
						Architecture: "amd64",
						Digest:       "ddeeff",
						Slices:       []string{"libc6_libs"},
					},
				},
			},
		},
		{
			name:    "packages without distro get debian-fallback PURL",
			fixture: "testdata/manifest.wall",
			release: nil,
			expected: []pkg.Package{
				{
					Name:    "base-files",
					Version: "12.4+nmu1ubuntu2",
					Type:    pkg.DebPkg,
					PURL:    "pkg:deb/base-files@12.4%2Bnmu1ubuntu2?arch=amd64",
					Locations: file.NewLocationSet(
						file.NewLocation("testdata/manifest.wall").WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.ChiselDBEntry{
						Package:      "base-files",
						Version:      "12.4+nmu1ubuntu2",
						Architecture: "amd64",
						Digest:       "aabbcc",
						Slices:       []string{"base-files_base", "base-files_copyright"},
					},
				},
				{
					Name:    "libc6",
					Version: "2.39-0ubuntu8.4",
					Type:    pkg.DebPkg,
					PURL:    "pkg:deb/libc6@2.39-0ubuntu8.4?arch=amd64",
					Locations: file.NewLocationSet(
						file.NewLocation("testdata/manifest.wall").WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.ChiselDBEntry{
						Package:      "libc6",
						Version:      "2.39-0ubuntu8.4",
						Architecture: "amd64",
						Digest:       "ddeeff",
						Slices:       []string{"libc6_libs"},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tester := pkgtest.NewCatalogTester().
				FromFile(t, tt.fixture).
				Expects(tt.expected, nil)

			if tt.release != nil {
				tester = tester.WithLinuxRelease(*tt.release)
			}

			tester.TestParser(t, parseChiselManifest)
		})
	}
}

func TestParseChiselManifest_nonChiselFile(t *testing.T) {
	// A file named manifest.wall that is not a chisel manifest should be skipped gracefully.
	pkgtest.NewCatalogTester().
		FromString("some/path/manifest.wall", "this is not a chisel manifest").
		Expects(nil, nil).
		TestParser(t, parseChiselManifest)
}
