// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"fmt"
	"sync"
	"time"

	"github.com/gardener/gardener/pkg/logger"
	"github.com/go-logr/logr"
	"sigs.k8s.io/yaml"

	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/profile/v1alpha1"
)

type Image struct {
	Repository string
	Tag        string
	Version    string
}

type Version struct {
	Classification string
	ExpirationDate *time.Time
	Version        string
}

type FalcoVersion struct {
	Classification string
	ExpirationDate *time.Time
	Version        string
	RulesVersion   string
}

type FalcoProfileManager struct {
	falcoProfiles         map[string]*v1alpha1.FalcoProfile
	falcoImages           map[string]Image
	falcosidekickImages   map[string]Image
	falcoctlImages        map[string]Image
	falcoVersions         map[string]FalcoVersion
	falcosidekickVersions map[string]Version
	falcoctlVersions      map[string]Version
	mutex                 sync.Mutex
	logger                logr.Logger
}

// NewFalcoProfileManager creates an empty FalcoProfileManager. Its version/image maps are
// populated by the FalcoProfile controller (see controller.go) via Rebuild, which is driven by a
// manager-managed watch. Callers hold the returned instance and inject it where needed (no global).
func NewFalcoProfileManager() *FalcoProfileManager {
	lg, _ := logger.NewZapLogger(logger.InfoLevel, logger.FormatJSON)
	return &FalcoProfileManager{
		falcoProfiles:         make(map[string]*v1alpha1.FalcoProfile),
		falcoImages:           make(map[string]Image),
		falcosidekickImages:   make(map[string]Image),
		falcoctlImages:        make(map[string]Image),
		falcoVersions:         make(map[string]FalcoVersion),
		falcosidekickVersions: make(map[string]Version),
		falcoctlVersions:      make(map[string]Version),
		mutex:                 sync.Mutex{},
		logger:                lg,
	}
}

func GetDummyFalcoProfileManager(falcoVersions *map[string]FalcoVersion, falcoImages *map[string]Image, falcosidekickVersions *map[string]Version, falcosidekickImages *map[string]Image, falcoCtlVersions *map[string]Version, falcoCtlImages *map[string]Image) *FalcoProfileManager {
	return &FalcoProfileManager{
		mutex:                 sync.Mutex{},
		falcoVersions:         *falcoVersions,
		falcoImages:           *falcoImages,
		falcosidekickVersions: *falcosidekickVersions,
		falcosidekickImages:   *falcosidekickImages,
		falcoctlVersions:      *falcoCtlVersions,
		falcoctlImages:        *falcoCtlImages,
	}
}

// NewFalcoProfileManagerFromFalcoProfile builds a FalcoProfileManager from the
// embedded falco-profile.yaml, so tests always use the real version/image data.
func NewFalcoProfileManagerFromFalcoProfile(profileYAML []byte) (*FalcoProfileManager, error) {
	var fp v1alpha1.FalcoProfile
	if err := yaml.Unmarshal(profileYAML, &fp); err != nil {
		return nil, fmt.Errorf("cannot parse falco-profile.yaml: %w", err)
	}

	falcoVersions := make(map[string]FalcoVersion)
	falcoImages := make(map[string]Image)
	falcosidekickVersions := make(map[string]Version)
	falcosidekickImages := make(map[string]Image)
	falcoctlVersions := make(map[string]Version)
	falcoctlImages := make(map[string]Image)

	for _, v := range fp.Spec.Versions.Falco {
		falcoVersions[v.Version] = FalcoVersion{
			Classification: v.Classification,
			ExpirationDate: getExpirationDateFromString(v.ExpirationDate),
			Version:        v.Version,
			RulesVersion:   v.RulesVersion,
		}
	}
	for _, img := range fp.Spec.Images.Falco {
		falcoImages[img.Version] = Image{Repository: img.Repository, Tag: img.Tag, Version: img.Version}
	}
	for _, v := range fp.Spec.Versions.Falcosidekick {
		falcosidekickVersions[v.Version] = Version{
			Classification: v.Classification,
			ExpirationDate: getExpirationDateFromString(v.ExpirationDate),
			Version:        v.Version,
		}
	}
	for _, img := range fp.Spec.Images.Falcosidekick {
		falcosidekickImages[img.Version] = Image{Repository: img.Repository, Tag: img.Tag, Version: img.Version}
	}
	for _, v := range fp.Spec.Versions.Falcoctl {
		falcoctlVersions[v.Version] = Version{
			Classification: v.Classification,
			ExpirationDate: getExpirationDateFromString(v.ExpirationDate),
			Version:        v.Version,
		}
	}
	for _, img := range fp.Spec.Images.Falcoctl {
		falcoctlImages[img.Version] = Image{Repository: img.Repository, Tag: img.Tag, Version: img.Version}
	}

	return GetDummyFalcoProfileManager(
		&falcoVersions, &falcoImages,
		&falcosidekickVersions, &falcosidekickImages,
		&falcoctlVersions, &falcoctlImages,
	), nil
}

// Rebuild replaces the known FalcoProfiles with the given set and rebuilds the version/image
// maps. It is called by the FalcoProfile controller whenever a FalcoProfile is added, changed, or
// removed (the controller lists from its manager-managed, token-refreshing cache). This replaces
// the previous self-managed dynamic-client watch, which failed with "Unauthorized" on non-leader
// replicas because its garden token was not refreshed.
func (p *FalcoProfileManager) Rebuild(profiles []*v1alpha1.FalcoProfile) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	clear(p.falcoProfiles)
	for _, fp := range profiles {
		p.falcoProfiles[fp.Name] = fp
	}
	p.rebuild()
}

// updateEvent upserts a single FalcoProfile and rebuilds the version/image maps.
// Used in tests; production code calls Rebuild with the full list from the cache.
func (p *FalcoProfileManager) updateEvent(fp *v1alpha1.FalcoProfile) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.falcoProfiles == nil {
		p.falcoProfiles = make(map[string]*v1alpha1.FalcoProfile)
	}
	p.falcoProfiles[fp.Name] = fp
	p.rebuild()
}

// deleteEvent removes a single FalcoProfile by name and rebuilds the version/image maps.
// Used in tests; production code calls Rebuild with the full list from the cache.
func (p *FalcoProfileManager) deleteEvent(name string) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	delete(p.falcoProfiles, name)
	p.rebuild()
}

func classificationRank(c string) int {
	switch c {
	case "supported":
		return 2
	case "preview":
		return 1
	case "deprecated":
		return 0
	default:
		return -1
	}
}

func (p *FalcoProfileManager) rebuild() {
	p.logger.Info("rebuilding FalcoProfile data structures")
	clear(p.falcoImages)
	clear(p.falcosidekickImages)
	clear(p.falcoctlImages)
	clear(p.falcoVersions)
	clear(p.falcosidekickVersions)
	clear(p.falcoctlVersions)
	for _, profile := range p.falcoProfiles {
		for _, q := range profile.Spec.Images.Falco {
			im := Image{
				Repository: q.Repository,
				Tag:        q.Tag,
				Version:    q.Version,
			}
			p.falcoImages[q.Version] = im
		}
		for _, q := range profile.Spec.Versions.Falco {
			v := FalcoVersion{
				Classification: q.Classification,
				ExpirationDate: getExpirationDate(q),
				Version:        q.Version,
				RulesVersion:   q.RulesVersion,
			}
			if existing, ok := p.falcoVersions[q.Version]; !ok || classificationRank(q.Classification) > classificationRank(existing.Classification) {
				p.falcoVersions[q.Version] = v
			}
		}
		for _, q := range profile.Spec.Images.Falcosidekick {
			im := Image{
				Repository: q.Repository,
				Tag:        q.Tag,
				Version:    q.Version,
			}
			p.falcosidekickImages[q.Version] = im
		}
		for _, q := range profile.Spec.Versions.Falcosidekick {
			v := Version{
				Classification: q.Classification,
				ExpirationDate: getExpirationDate(q),
				Version:        q.Version,
			}
			if existing, ok := p.falcosidekickVersions[q.Version]; !ok || classificationRank(q.Classification) > classificationRank(existing.Classification) {
				p.falcosidekickVersions[q.Version] = v
			}
		}
		for _, q := range profile.Spec.Images.Falcoctl {
			im := Image{
				Repository: q.Repository,
				Tag:        q.Tag,
				Version:    q.Version,
			}
			p.falcoctlImages[q.Version] = im
		}
		for _, q := range profile.Spec.Versions.Falcoctl {
			v := Version{
				Classification: q.Classification,
				ExpirationDate: getExpirationDate(q),
				Version:        q.Version,
			}
			p.falcoctlVersions[q.Version] = v
		}
	}
}

func (p *FalcoProfileManager) GetFalcoVersions() *map[string]FalcoVersion {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	versionsCopy := make(map[string]FalcoVersion, len(p.falcoVersions))
	for k, v := range p.falcoVersions {
		versionsCopy[k] = v
	}
	return &versionsCopy
}

func (p *FalcoProfileManager) GetFalcosidekickVersions() *map[string]Version {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	versionsCopy := make(map[string]Version, len(p.falcosidekickVersions))
	for k, v := range p.falcosidekickVersions {
		versionsCopy[k] = v
	}
	return &versionsCopy
}

func (p *FalcoProfileManager) GetFalcoctlVersions() *map[string]Version {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	versionsCopy := make(map[string]Version, len(p.falcoctlVersions))
	for k, v := range p.falcoctlVersions {
		versionsCopy[k] = v
	}
	return &versionsCopy
}

func (p *FalcoProfileManager) GetFalcoImage(version string) *Image {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	i, ok := p.falcoImages[version]
	if !ok {
		return nil
	}
	return &Image{
		Repository: i.Repository,
		Tag:        i.Tag,
		Version:    i.Version,
	}
}

func (p *FalcoProfileManager) GetFalcosidekickImage(version string) *Image {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	i, ok := p.falcosidekickImages[version]
	if !ok {
		return nil
	}
	return &Image{
		Repository: i.Repository,
		Tag:        i.Tag,
		Version:    i.Version,
	}
}

func (p *FalcoProfileManager) GetFalcoctlImage(version string) *Image {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	i, ok := p.falcoctlImages[version]
	if !ok {
		return nil
	}
	return &Image{
		Repository: i.Repository,
		Tag:        i.Tag,
		Version:    i.Version,
	}

}

func getExpirationDate(version v1alpha1.Version) *time.Time {
	if version.GetExpirationDate() != nil {
		parsedTime, err := time.Parse(time.RFC3339, *version.GetExpirationDate())
		if err != nil {
			// TODO: has the date been validated already?
			return nil
		}
		return &parsedTime
	} else {
		return nil
	}
}

func getExpirationDateFromString(s *string) *time.Time {
	if s == nil {
		return nil
	}
	parsedTime, err := time.Parse(time.RFC3339, *s)
	if err != nil {
		return nil
	}
	return &parsedTime
}
