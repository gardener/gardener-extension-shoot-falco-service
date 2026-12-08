// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/gardener/gardener/pkg/logger"
	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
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
	client                *dynamic.DynamicClient
	falcoProfiles         map[string]*v1alpha1.FalcoProfile
	falcoImages           map[string]Image
	falcosidekickImages   map[string]Image
	falcoctlImages        map[string]Image
	talonImages           map[string]Image
	falcoVersions         map[string]FalcoVersion
	falcosidekickVersions map[string]Version
	falcoctlVersions      map[string]Version
	talonVersions         map[string]Version
	mutex                 sync.Mutex
	logger                logr.Logger
}

var FalcoProfileManagerInstance *FalcoProfileManager

func NewFalcoProfileManager(client *dynamic.DynamicClient) *FalcoProfileManager {
	lg, _ := logger.NewZapLogger(logger.InfoLevel, logger.FormatJSON)
	FalcoProfileManagerInstance = &FalcoProfileManager{
		client:                client,
		falcoProfiles:         make(map[string]*v1alpha1.FalcoProfile),
		falcoImages:           make(map[string]Image),
		falcosidekickImages:   make(map[string]Image),
		falcoctlImages:        make(map[string]Image),
		talonImages:           make(map[string]Image),
		falcoVersions:         make(map[string]FalcoVersion),
		falcosidekickVersions: make(map[string]Version),
		falcoctlVersions:      make(map[string]Version),
		talonVersions:         make(map[string]Version),
		mutex:                 sync.Mutex{},
		logger:                lg,
	}
	go FalcoProfileManagerInstance.StartWatch()
	return FalcoProfileManagerInstance
}

func GetDummyFalcoProfileManager(falcoVersions *map[string]FalcoVersion, falcoImages *map[string]Image, falcosidekickVersions *map[string]Version, falcosidekickImages *map[string]Image, falcoCtlVersions *map[string]Version, falcoCtlImages *map[string]Image) *FalcoProfileManager {
	FalcoProfileManagerInstance = &FalcoProfileManager{
		mutex:                 sync.Mutex{},
		falcoVersions:         *falcoVersions,
		falcoImages:           *falcoImages,
		falcosidekickVersions: *falcosidekickVersions,
		falcosidekickImages:   *falcosidekickImages,
		falcoctlVersions:      *falcoCtlVersions,
		falcoctlImages:        *falcoCtlImages,
		talonVersions:         make(map[string]Version),
		talonImages:           make(map[string]Image),
	}
	return FalcoProfileManagerInstance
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
	talonVersions := make(map[string]Version)
	talonImages := make(map[string]Image)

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
	for _, v := range fp.Spec.Versions.Talon {
		talonVersions[v.Version] = Version{
			Classification: v.Classification,
			ExpirationDate: getExpirationDateFromString(v.ExpirationDate),
			Version:        v.Version,
		}
	}
	for _, img := range fp.Spec.Images.Talon {
		talonImages[img.Version] = Image{Repository: img.Repository, Tag: img.Tag, Version: img.Version}
	}

	mgr := GetDummyFalcoProfileManager(
		&falcoVersions, &falcoImages,
		&falcosidekickVersions, &falcosidekickImages,
		&falcoctlVersions, &falcoctlImages,
	)
	mgr.talonVersions = talonVersions
	mgr.talonImages = talonImages
	return mgr, nil
}

func (p *FalcoProfileManager) StartWatch() {
	// TODO fail if watch fails
	for {
		err := p.watch()
		if err != nil {
			p.logger.Error(err, "cannot initialize FalcoProfile watcher, retrying ...")
		}
		time.Sleep(time.Second)
	}
}

func (p *FalcoProfileManager) watch() error {
	p.logger.Info("Starting watches for FalcoProfile custom resources")
	resource := p.client.Resource(schema.GroupVersionResource{
		Group:    v1alpha1.GroupName,
		Version:  v1alpha1.GroupVersion,
		Resource: "falcoprofiles",
	})

	list, err := resource.List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("failed to list FalcoProfiles: %w", err)
	}

	p.mutex.Lock()
	clear(p.falcoProfiles)
	for i := range list.Items {
		fp, err := decodeEvent(&list.Items[i])
		if err != nil {
			p.logger.Error(err, "error decoding FalcoProfile during initial list")
			continue
		}
		p.falcoProfiles[fp.Name] = fp
	}
	p.rebuild()
	p.mutex.Unlock()

	watcher, err := resource.Watch(context.Background(), metav1.ListOptions{
		ResourceVersion: list.GetResourceVersion(),
	})
	if err != nil {
		return fmt.Errorf("failed to start FalcoProfile watch: %w", err)
	}
	for event := range watcher.ResultChan() {
		p.logger.V(6).Info("received FalcoProfile event", "event", event)
		switch event.Type {
		case watch.Added, watch.Modified:
			fe, err := decodeEvent(event.Object)
			if err != nil {
				p.logger.Error(err, "error decoding FalcoProfile event")
			} else {
				p.updateEvent(fe)
			}
		case watch.Deleted:
			fe, err := decodeEvent(event.Object)
			if err != nil {
				p.logger.Error(err, "error decoding FalcoProfile event")
			} else {
				p.deleteEvent(fe.Name)
			}
		case watch.Error:
			p.logger.Error(fmt.Errorf("watch error event: %v", event.Object), "FalcoProfile watch returned error, restarting")
			return nil
		}
	}
	return nil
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
	clear(p.talonImages)
	clear(p.falcoVersions)
	clear(p.falcosidekickVersions)
	clear(p.falcoctlVersions)
	clear(p.talonVersions)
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
		for _, q := range profile.Spec.Images.Talon {
			im := Image{
				Repository: q.Repository,
				Tag:        q.Tag,
				Version:    q.Version,
			}
			p.talonImages[q.Version] = im
		}
		for _, q := range profile.Spec.Versions.Talon {
			v := Version{
				Classification: q.Classification,
				ExpirationDate: getExpirationDate(q),
				Version:        q.Version,
			}
			if existing, ok := p.talonVersions[q.Version]; !ok || classificationRank(q.Classification) > classificationRank(existing.Classification) {
				p.talonVersions[q.Version] = v
			}
		}
	}
}

func (p *FalcoProfileManager) updateEvent(profile *v1alpha1.FalcoProfile) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.falcoProfiles[profile.Name] = profile
	p.rebuild()
}

func (p *FalcoProfileManager) deleteEvent(name string) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	delete(p.falcoProfiles, name)
	p.rebuild()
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

func (p *FalcoProfileManager) GetTalonVersions() *map[string]Version {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	versionsCopy := make(map[string]Version, len(p.talonVersions))
	for k, v := range p.talonVersions {
		versionsCopy[k] = v
	}
	return &versionsCopy
}

func (p *FalcoProfileManager) GetTalonImage(version string) *Image {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	i, ok := p.talonImages[version]
	if !ok {
		return nil
	}
	return &Image{
		Repository: i.Repository,
		Tag:        i.Tag,
		Version:    i.Version,
	}
}

func decodeEvent(obj runtime.Object) (*v1alpha1.FalcoProfile, error) {
	var fe v1alpha1.FalcoProfile
	un, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return nil, fmt.Errorf("event object of wrong type")
	}
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(un.Object, &fe)
	if err != nil {
		return nil, fmt.Errorf("cannot convert from unstructured: %w", err)
	}
	return &fe, nil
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
