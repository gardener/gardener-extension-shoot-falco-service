// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gardener/gardener/extensions/pkg/controller"
	"github.com/gardener/gardener/extensions/pkg/controller/extension"
	"github.com/gardener/gardener/extensions/pkg/util"
	extensionsv1alpha1helper "github.com/gardener/gardener/pkg/api/extensions/v1alpha1/helper"
	gardenerv1beta1 "github.com/gardener/gardener/pkg/apis/core/v1beta1"
	extensionsv1alpha1 "github.com/gardener/gardener/pkg/apis/extensions/v1alpha1"
	operatorv1alpha1 "github.com/gardener/gardener/pkg/apis/operator/v1alpha1"
	resourcesv1alpha1 "github.com/gardener/gardener/pkg/apis/resources/v1alpha1"
	"github.com/gardener/gardener/pkg/chartrenderer"
	"github.com/gardener/gardener/pkg/client/kubernetes"
	"github.com/gardener/gardener/pkg/extensions"
	managedresources "github.com/gardener/gardener/pkg/utils/managedresources"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierror "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/gardener/gardener-extension-shoot-falco-service/charts"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/adaptiveresources"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/admission/validator"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/config"
	apisservice "github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/service"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/constants"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/profile"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/secrets"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/utils"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/values"
)

// NewActuator returns an actuator responsible for Extension resources.
func NewActuator(mgr manager.Manager, config config.Configuration) (extension.Actuator, error) {
	setConfigDefaults(config)
	var tokenIssuer *secrets.TokenIssuer = nil
	if config.Falco.CentralStorage != nil && config.Falco.CentralStorage.Enabled {
		if config.Falco.CentralStorage.TokenIssuerPrivateKey == "" {
			return nil, fmt.Errorf("token issuer private key is required")
		}

		if config.Falco.CentralStorage.URL == "" {
			return nil, fmt.Errorf("central storage URL is required")
		}

		var err error
		if tokenIssuer, err = secrets.NewTokenIssuer(
			config.Falco.CentralStorage.TokenIssuerPrivateKey,
			config.Falco.CentralStorage.TokenLifetime,
		); err != nil {
			return nil, err
		}
	}

	var clusterIdentityTokenIssuer *secrets.TokenIssuer
	if config.Falco.ClusterIdentityToken != nil && config.Falco.ClusterIdentityToken.TokenIssuerPrivateKey != "" {
		var err error
		if clusterIdentityTokenIssuer, err = secrets.NewTokenIssuer(
			config.Falco.ClusterIdentityToken.TokenIssuerPrivateKey,
			config.Falco.ClusterIdentityToken.TokenLifetime,
		); err != nil {
			return nil, fmt.Errorf("failed to create cluster identity token issuer: %w", err)
		}
	}

	configBuilder := values.NewConfigBuilder(mgr.GetClient(), tokenIssuer, clusterIdentityTokenIssuer, &config, profile.FalcoProfileManagerInstance)

	gardenRESTConfig, err := kubernetes.RESTConfigFromKubeconfigFile(os.Getenv("GARDEN_KUBECONFIG"), kubernetes.AuthTokenFile)
	if err != nil {
		return nil, err
	}
	dynamicGardenCluster, err := dynamic.NewForConfig(gardenRESTConfig)
	if err != nil {
		return nil, fmt.Errorf("failed creating dynamic garden cluster object: %w", err)
	}

	dynamicRuntimeCluster, err := dynamic.NewForConfig(mgr.GetConfig())
	if err != nil {
		return nil, fmt.Errorf("failed creating dynamic runtime cluster object: %w", err)
	}

	localClusterK8sVersion, err := getLocalClusterK8sVersion(mgr.GetConfig())
	if err != nil {
		return nil, err
	}

	// SEED_NAME is set for seed-class deployments only; garden-class deployments have no seed name.
	var seed *gardenerv1beta1.Seed
	if seedName := os.Getenv("SEED_NAME"); seedName != "" {
		seed, err = getSeed(context.TODO(), dynamicGardenCluster, seedName)
		if err != nil {
			return nil, fmt.Errorf("cannot get seed: %v", err)
		}
	}

	return &actuator{
		client:                 mgr.GetClient(),
		config:                 mgr.GetConfig(),
		decoder:                serializer.NewCodecFactory(mgr.GetScheme(), serializer.EnableStrict).UniversalDecoder(),
		serviceConfig:          config,
		configBuilder:          configBuilder,
		tokenIssuer:            tokenIssuer,
		falcoProfileManger:     profile.FalcoProfileManagerInstance,
		gardenClient:           dynamicGardenCluster,
		runtimeClient:          dynamicRuntimeCluster,
		localClusterK8sVersion: localClusterK8sVersion,
		seed:                   seed,
	}, nil
}

func setConfigDefaults(config config.Configuration) {
	if config.Falco.DefaultEventDestination == nil || *config.Falco.DefaultEventDestination == "" {
		config.Falco.DefaultEventDestination = &constants.DefaultEventDestination
	}

	if config.Falco.SeedPriorityClassName == nil || *config.Falco.SeedPriorityClassName == "" {
		def := constants.DefaultSeedGardenPriorityClassName
		config.Falco.SeedPriorityClassName = &def
	}

	if config.Falco.GardenPriorityClassName == nil || *config.Falco.GardenPriorityClassName == "" {
		def := constants.DefaultSeedGardenPriorityClassName
		config.Falco.GardenPriorityClassName = &def
	}

	if config.Falco.CertificateLifetime == nil {
		config.Falco.CertificateLifetime = &metav1.Duration{
			Duration: constants.DefaultCertificateLifetime,
		}
	}

	if config.Falco.CertificateRenewAfter == nil {
		config.Falco.CertificateRenewAfter = &metav1.Duration{
			Duration: constants.DefaultCertificateRenewAfter,
		}
	}

	if config.Falco.CentralStorage != nil {
		if config.Falco.CentralStorage.TokenLifetime == nil {
			config.Falco.CentralStorage.TokenLifetime =
				&metav1.Duration{
					Duration: constants.DefaultTokenLifetime,
				}
		}
	}

	if config.Falco.ClusterIdentityToken != nil {
		if config.Falco.ClusterIdentityToken.TokenLifetime == nil {
			config.Falco.ClusterIdentityToken.TokenLifetime =
				&metav1.Duration{
					Duration: constants.DefaultClusterIdentityTokenLifetime,
				}
		}
	}
}

type actuator struct {
	client                 client.Client
	config                 *rest.Config
	decoder                runtime.Decoder
	serviceConfig          config.Configuration
	configBuilder          *values.ConfigBuilder
	tokenIssuer            *secrets.TokenIssuer
	falcoProfileManger     *profile.FalcoProfileManager
	gardenClient           *dynamic.DynamicClient
	runtimeClient          *dynamic.DynamicClient
	localClusterK8sVersion string
	seed                   *gardenerv1beta1.Seed
}

// Reconcile the Extension resource.
func (a *actuator) Reconcile(ctx context.Context, log logr.Logger, ex *extensionsv1alpha1.Extension) error {

	var (
		reconcileCtx *utils.ReconcileContext
		err          error
		namespace    = ex.GetNamespace()
	)

	extClass := extensionsv1alpha1helper.GetExtensionClassOrDefault(ex.Spec.Class)
	var currentSeed *gardenerv1beta1.Seed
	var currentGarden *operatorv1alpha1.Garden
	switch extClass {
	case extensionsv1alpha1.ExtensionClassShoot:
		shootCluster, err := controller.GetCluster(ctx, a.client, namespace)
		if err != nil {
			return fmt.Errorf("failed to get cluster config for shoot: %w", err)
		}
		if controller.IsHibernated(shootCluster) {
			return nil
		}
		reconcileCtx = &utils.ReconcileContext{
			TargetClusterK8sVersion: shootCluster.Shoot.Spec.Kubernetes.Version,
			ResourceSection:         a.getClusterResourcesForShoot(shootCluster),
			ClusterIdentity:         shootCluster.Shoot.Status.ClusterIdentity,
			ShootTechnicalId:        shootCluster.Shoot.Status.TechnicalID,
			ClusterName:             shootCluster.Shoot.Name,
			Shoot:                   shootCluster.Shoot,
			Seed:                    shootCluster.Seed,
			CloudProfile:            shootCluster.CloudProfile,
		}
		if shootCluster.Seed.Spec.Ingress != nil {
			reconcileCtx.SeedIngressDomain = shootCluster.Seed.Spec.Ingress.Domain
		}
	case extensionsv1alpha1.ExtensionClassSeed:
		// Re-fetch the seed on every reconcile so spec.resources changes are picked up without restart.
		// a.seed is populated from SEED_NAME at startup; it must be set for a seed-class extension.
		// If it is nil here, the controller was started without SEED_NAME while still being asked to
		// reconcile a seed-class Extension — a serious misconfiguration we surface instead of panicking.
		if a.seed == nil {
			return fmt.Errorf("cannot reconcile seed-class Extension: no seed is configured (SEED_NAME was not set at startup)")
		}
		var seedErr error
		currentSeed, seedErr = getSeed(ctx, a.gardenClient, a.seed.Name)
		if seedErr != nil {
			return fmt.Errorf("failed to re-fetch seed: %w", seedErr)
		}
		reconcileCtx = &utils.ReconcileContext{
			TargetClusterK8sVersion: a.localClusterK8sVersion,
			ResourceSection:         currentSeed.Spec.Resources,
			ClusterIdentity:         currentSeed.Status.ClusterIdentity,
			ClusterName:             currentSeed.Name,
		}
	case extensionsv1alpha1.ExtensionClassGarden:
		// Re-fetch the Garden object on every reconcile so spec changes are picked up without restart.
		var gardenErr error
		currentGarden, gardenErr = utils.GetGarden(ctx, a.runtimeClient)
		if gardenErr != nil {
			return fmt.Errorf("failed to fetch garden object: %w", gardenErr)
		}
		clusterIdentity := currentGarden.Spec.VirtualCluster.Gardener.ClusterIdentity
		reconcileCtx = &utils.ReconcileContext{
			TargetClusterK8sVersion: a.localClusterK8sVersion,
			ResourceSection:         currentGarden.Spec.Resources,
			ClusterIdentity:         &clusterIdentity,
			ClusterName:             currentGarden.Name,
		}
	}
	falcoServiceConfig, err := a.extractFalcoServiceConfig(ex)
	if err != nil {
		return err
	}

	// Validate the FalcoServiceConfig inline. For seed/garden no admission webhook runs at all;
	// for shoot this is a fallback so the config is still validated when admission is not deployed
	// (it covers config correctness, not the admission-only restricted-usage policy checks).
	switch extClass {
	case extensionsv1alpha1.ExtensionClassShoot:
		if err := validator.ValidateForShoot(ctx, falcoServiceConfig, reconcileCtx.ResourceSection, a.serviceConfig.Falco.GlobalDefaultDestinations); err != nil {
			return fmt.Errorf("invalid FalcoServiceConfig for shoot: %w", err)
		}
	case extensionsv1alpha1.ExtensionClassGarden:
		if err := validator.ValidateForGarden(ctx, falcoServiceConfig, currentGarden, a.serviceConfig.Falco.GlobalDefaultDestinations); err != nil {
			return fmt.Errorf("invalid FalcoServiceConfig for garden: %w", err)
		}
	case extensionsv1alpha1.ExtensionClassSeed:
		if err := validator.ValidateForSeed(ctx, falcoServiceConfig, currentSeed, a.serviceConfig.Falco.GlobalDefaultDestinations); err != nil {
			return fmt.Errorf("invalid FalcoServiceConfig for seed: %w", err)
		}
	}

	// Gardener does not project ref- secrets for Garden resources; do it ourselves.
	// Only the resources actually referenced by the FalcoServiceConfig are replicated —
	// never the entire Garden resource set — to avoid copying unrelated secrets into the
	// extension namespace.
	if extClass == extensionsv1alpha1.ExtensionClassGarden {
		referenced := falcoReferencedResourceNames(falcoServiceConfig)
		if err := reconcileGardenRefSecrets(ctx, a.client, namespace, currentGarden.Spec.Resources, referenced); err != nil {
			return fmt.Errorf("failed to reconcile garden ref secrets: %w", err)
		}
	}

	reconcileCtx.FalcoServiceConfig = falcoServiceConfig
	reconcileCtx.Namespace = namespace
	reconcileCtx.IsSeedDeployment = isSeedDeployment(ex)
	reconcileCtx.IsShootDeployment = isShootDeployment(ex)
	reconcileCtx.IsGardenDeployment = isGardenDeployment(ex)
	if reconcileCtx.IsShootDeployment {
		reconcileCtx.FalcoNamespace = metav1.NamespaceSystem

		// The logging backend (Vali / OTel Collector) only exists in a shoot's control-plane
		// namespace and is only consumed by the shoot-only "logging" destination. Detecting it
		// for seed/garden would probe the wrong namespace and serve no purpose.
		loggingBackend, err := utils.DetectLoggingBackend(ctx, a.client, namespace)
		if err != nil {
			return fmt.Errorf("failed to detect logging backend: %w", err)
		}
		reconcileCtx.LoggingBackend = loggingBackend
	} else {
		reconcileCtx.FalcoNamespace = constants.NamespaceFalco
	}

	if err := a.createFalcoResources(ctx, log, reconcileCtx); err != nil {
		return err
	}

	if err := a.createControlPlaneResources(ctx, log, reconcileCtx); err != nil {
		return err
	}
	return nil
}

// createFalcoResources dispatches Falco resource creation by deployment class:
// shoots get per-pool DaemonSets (adaptive resources), seeds and gardens get a single
// monolithic Falco deployment in the falco namespace.
func (a *actuator) createFalcoResources(ctx context.Context, log logr.Logger, reconcileCtx *utils.ReconcileContext) error {
	switch {
	case reconcileCtx.IsShootDeployment:
		return a.createShootResources(ctx, log, reconcileCtx)
	case reconcileCtx.IsSeedDeployment, reconcileCtx.IsGardenDeployment:
		return a.createSeedOrGardenResources(ctx, log, reconcileCtx)
	default:
		return nil
	}
}

// createShootResources renders and applies the per-pool Falco DaemonSets for a shoot.
func (a *actuator) createShootResources(ctx context.Context, log logr.Logger, reconcileCtx *utils.ReconcileContext) error {
	renderer, err := util.NewChartRendererForShoot(reconcileCtx.TargetClusterK8sVersion)
	if err != nil {
		return fmt.Errorf("could not create chart renderer for rendering managed resource chart for shoot: %w", err)
	}
	return a.createPerPoolShootResources(ctx, log, reconcileCtx, renderer)
}

// createSeedOrGardenResources renders the monolithic Falco chart and applies it as a single
// ManagedResource on the seed/garden (runtime) cluster, where there are no worker pools.
func (a *actuator) createSeedOrGardenResources(ctx context.Context, log logr.Logger, reconcileCtx *utils.ReconcileContext) error {
	log.Info("creating Falco resources for " + reconcileCtx.Namespace)
	renderer, err := util.NewChartRendererForShoot(reconcileCtx.TargetClusterK8sVersion)
	if err != nil {
		return fmt.Errorf("could not create chart renderer for rendering managed resource chart: %w", err)
	}

	values, err := a.configBuilder.BuildFalcoValues(ctx, log, reconcileCtx)
	if err != nil {
		return fmt.Errorf("could not generate falco configuration: %w", err)
	}

	// On seed/garden Falco runs in the falco namespace (not kube-system).
	release, err := renderer.RenderEmbeddedFS(charts.InternalChart, filepath.Join(charts.InternalChartsPath, constants.FalcoChartname), constants.FalcoChartname, reconcileCtx.FalcoNamespace, values)
	if err != nil {
		return fmt.Errorf("could not render Falco chart: %w", err)
	}

	data := map[string][]byte{"config.yaml": release.Manifest()}
	// No CreateForGarden exists; CreateForSeed is correct for both seed and garden — both run on
	// the runtime cluster and the resource manager applies the manifests locally.
	if err := managedresources.CreateForSeed(ctx, a.client, reconcileCtx.Namespace, constants.ManagedResourceNameFalco, false, data); err != nil {
		return fmt.Errorf("could not create managed resource for Falco seed/garden deployment: %w", err)
	}
	return nil
}

func (a *actuator) createPerPoolShootResources(ctx context.Context, log logr.Logger, reconcileCtx *utils.ReconcileContext, renderer chartrenderer.Interface) error {
	log.Info("creating per-pool Falco DaemonSets for shoot " + reconcileCtx.Namespace)

	if reconcileCtx.Shoot == nil {
		return fmt.Errorf("per-pool resources require a shoot cluster context")
	}

	baseValues, err := a.configBuilder.BuildFalcoValues(ctx, log, reconcileCtx)
	if err != nil {
		return fmt.Errorf("could not generate base falco configuration: %w", err)
	}

	workers := reconcileCtx.Shoot.Spec.Provider.Workers
	sharedManifest, poolManifests, err := adaptiveresources.RenderPerPoolDaemonSets(
		renderer,
		baseValues,
		workers,
		reconcileCtx.CloudProfile,
		reconcileCtx.FalcoServiceConfig.FalcoConfig,
	)
	if err != nil {
		return fmt.Errorf("could not render per-pool DaemonSets: %w", err)
	}

	ns := reconcileCtx.Namespace

	// Shared ManagedResource: all shared resources (falcosidekick, RBAC, certs, rules); no DaemonSet.
	if err := managedresources.CreateForShoot(ctx, a.client, ns,
		constants.ManagedResourceNameFalco, constants.ExtensionServiceName, false,
		map[string][]byte{"config.yaml": sharedManifest}); err != nil {
		return fmt.Errorf("could not create shared managed resource: %w", err)
	}

	// Per-pool ManagedResources: one per worker pool (DaemonSet + ConfigMap only).
	currentPoolMRNames := make(map[string]struct{}, len(poolManifests))
	for _, pm := range poolManifests {
		mrName := constants.ManagedResourcePoolPrefix + pm.PoolName
		currentPoolMRNames[mrName] = struct{}{}
		if err := managedresources.CreateForShootWithLabels(ctx, a.client, ns, mrName,
			constants.ExtensionServiceName, false,
			map[string]string{constants.PoolManagedResourceLabel: "true"},
			map[string][]byte{"config.yaml": pm.Manifest}); err != nil {
			return fmt.Errorf("could not create managed resource for pool %q: %w", pm.PoolName, err)
		}
	}

	// Orphan cleanup: delete MRs for pools that no longer exist.
	if err := a.deleteOrphanedPoolManagedResources(ctx, log, ns, currentPoolMRNames); err != nil {
		return err
	}

	return nil
}

func (a *actuator) deleteOrphanedPoolManagedResources(ctx context.Context, log logr.Logger, namespace string, currentNames map[string]struct{}) error {
	mrList := &resourcesv1alpha1.ManagedResourceList{}
	if err := a.client.List(ctx, mrList,
		client.InNamespace(namespace),
		client.MatchingLabels{constants.PoolManagedResourceLabel: "true"}); err != nil {
		return fmt.Errorf("could not list pool managed resources: %w", err)
	}
	for _, mr := range mrList.Items {
		if _, current := currentNames[mr.Name]; !current {
			log.Info("deleting orphaned pool managed resource", "name", mr.Name)
			if err := managedresources.DeleteForShoot(ctx, a.client, namespace, mr.Name); err != nil && !apierror.IsNotFound(err) {
				return fmt.Errorf("could not delete orphaned managed resource %q: %w", mr.Name, err)
			}
		}
	}
	return nil
}

func (a *actuator) createControlPlaneResources(ctx context.Context, log logr.Logger, reconcileCtx *utils.ReconcileContext) error {
	// TODO: seed and garden deployments will need their own control-plane resources (e.g. monitoring);
	// for now only the shoot-specific chart (token-requestor, ScrapeConfig) is deployed.
	if !reconcileCtx.IsShootDeployment {
		return nil
	}
	log.Info("Creating Falco control plane resources for " + reconcileCtx.Namespace)
	values := map[string]interface{}{
		"falcosidekick": map[string]interface{}{
			"enabled": reconcileCtx.FalcosidekickEnabled,
		},
	}

	renderer, err := chartrenderer.NewForConfig(a.config)
	if err != nil {
		return fmt.Errorf("could not create chart renderer: %w", err)
	}

	log.Info("Component is being applied", "component", "shoot-falco-service", "namespace", reconcileCtx.Namespace)

	return a.createManagedResource(ctx, log, reconcileCtx.Namespace, constants.ManagedResourceNameFalcoSeed, "seed", renderer, constants.ManagedResourceNameFalcoChartSeed, reconcileCtx.Namespace, values, nil)
}

func (a *actuator) createManagedResource(ctx context.Context, log logr.Logger, namespace, name, class string, renderer chartrenderer.Interface, chartName, chartNamespace string, chartValues map[string]interface{}, injectedLabels map[string]string) error {
	chartPath := filepath.Join(charts.InternalChartsPath, chartName)
	log.Info("Rendering chart", "chart", chartName, "chart path", chartPath)
	chart, err := renderer.RenderEmbeddedFS(charts.InternalChart, chartPath, chartName, chartNamespace, chartValues)
	if err != nil {
		return err
	}
	data := map[string][]byte{"config.yaml": chart.Manifest()}
	keepObjects := false
	forceOverwriteAnnotations := false
	return managedresources.Create(ctx, a.client, namespace, name, nil, false, class, data, &keepObjects, injectedLabels, &forceOverwriteAnnotations)
}

// Delete the Extension resource.
func (a *actuator) Delete(ctx context.Context, log logr.Logger, ex *extensionsv1alpha1.Extension) error {
	namespace := ex.GetNamespace()
	var (
		cluster *controller.Cluster
		err     error
	)

	if isShootDeployment(ex) {
		cluster, err = controller.GetCluster(ctx, a.client, namespace)
		if err != nil {
			return fmt.Errorf("failed to get cluster config for shoot for Falco exension delete operation: %w", err)
		}
		log.Info("Deleting falco resources for shoot " + cluster.Shoot.Name)
	}
	err = a.deleteFalcoResources(ctx, log, namespace, ex)
	if err != nil {
		return fmt.Errorf("error deleting Falco resources for %s: %w", namespace, err)
	}
	err = a.deleteControlPlaneResources(ctx, log, namespace)
	if err != nil {
		return fmt.Errorf("error deleting Falco control plane resources for %s: %w", namespace, err)
	}
	return nil
}

// ForceDelete the Extension resource.
func (a *actuator) ForceDelete(ctx context.Context, log logr.Logger, ex *extensionsv1alpha1.Extension) error {
	return a.Delete(ctx, log, ex)
}

// deleteFalcoResources dispatches Falco resource deletion by deployment class, mirroring
// createFalcoResources: shoots have per-pool ManagedResources, seeds and gardens have a single
// ManagedResource plus the falco namespace to clean up.
func (a *actuator) deleteFalcoResources(ctx context.Context, log logr.Logger, namespace string, ex *extensionsv1alpha1.Extension) error {
	switch {
	case isShootDeployment(ex):
		return a.deleteShootFalcoResources(ctx, log, namespace)
	case isSeedDeployment(ex), isGardenDeployment(ex):
		return a.deleteSeedOrGardenFalcoResources(ctx, log, namespace)
	default:
		return nil
	}
}

// deleteShootFalcoResources deletes the shared ManagedResource and every per-pool ManagedResource
// of a shoot, then waits for all of them to be gone.
func (a *actuator) deleteShootFalcoResources(ctx context.Context, log logr.Logger, namespace string) error {
	log.Info(fmt.Sprintf("Deleting managed resource %s/%s", namespace, constants.ManagedResourceNameFalco))
	if err := managedresources.DeleteForShoot(ctx, a.client, namespace, constants.ManagedResourceNameFalco); err != nil && !apierror.IsNotFound(err) {
		return err
	}

	// Delete all per-pool ManagedResources.
	mrList := &resourcesv1alpha1.ManagedResourceList{}
	if err := a.client.List(ctx, mrList,
		client.InNamespace(namespace),
		client.MatchingLabels{constants.PoolManagedResourceLabel: "true"}); err != nil {
		return fmt.Errorf("could not list pool managed resources for deletion: %w", err)
	}
	for _, mr := range mrList.Items {
		log.Info("Deleting pool managed resource", "name", mr.Name)
		if err := managedresources.DeleteForShoot(ctx, a.client, namespace, mr.Name); err != nil && !apierror.IsNotFound(err) {
			return fmt.Errorf("could not delete pool managed resource %q: %w", mr.Name, err)
		}
	}

	// Wait for the shared MR and all pool MRs to be gone.
	if err := a.waitUntilManagedResourceDeleted(ctx, namespace, constants.ManagedResourceNameFalco); err != nil {
		return err
	}
	for _, mr := range mrList.Items {
		if err := a.waitUntilManagedResourceDeleted(ctx, namespace, mr.Name); err != nil {
			return err
		}
	}
	log.Info(fmt.Sprintf("Successfully deleted managed resource %s/%s", namespace, constants.ManagedResourceNameFalco))
	return nil
}

// deleteSeedOrGardenFalcoResources deletes the single Falco ManagedResource on the runtime cluster
// and then removes the falco namespace, which the resource manager creates implicitly but never
// removes on its own.
func (a *actuator) deleteSeedOrGardenFalcoResources(ctx context.Context, log logr.Logger, namespace string) error {
	log.Info(fmt.Sprintf("Deleting managed resource %s/%s", namespace, constants.ManagedResourceNameFalco))
	if err := managedresources.DeleteForSeed(ctx, a.client, namespace, constants.ManagedResourceNameFalco); err != nil && !apierror.IsNotFound(err) {
		return err
	}
	if err := a.waitUntilManagedResourceDeleted(ctx, namespace, constants.ManagedResourceNameFalco); err != nil {
		return err
	}
	log.Info(fmt.Sprintf("Successfully deleted managed resource %s/%s", namespace, constants.ManagedResourceNameFalco))

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: constants.NamespaceFalco}}
	if err := client.IgnoreNotFound(a.client.Delete(ctx, ns)); err != nil {
		return fmt.Errorf("failed to delete falco namespace: %w", err)
	}
	log.Info("Deleted falco namespace", "namespace", constants.NamespaceFalco)
	return nil
}

// waitUntilManagedResourceDeleted waits (up to 2 minutes) for a ManagedResource to be fully removed.
func (a *actuator) waitUntilManagedResourceDeleted(ctx context.Context, namespace, name string) error {
	timeoutCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return managedresources.WaitUntilDeleted(timeoutCtx, a.client, namespace, name)
}

func (a *actuator) deleteControlPlaneResources(ctx context.Context, log logr.Logger, namespace string) error {
	certs := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.FalcoCertificatesSecretName,
			Namespace: namespace,
		},
	}
	err1 := client.IgnoreNotFound(a.client.Delete(ctx, certs))
	if err1 != nil {
		log.Error(err1, fmt.Sprintf("Failed to delete secret %s/%s", namespace, constants.FalcoCertificatesSecretName))
	}

	log.Info(fmt.Sprintf("Deleting managed resource %s/%s", namespace, constants.ManagedResourceNameFalcoSeed))

	if err := managedresources.Delete(ctx, a.client, namespace, constants.ManagedResourceNameFalcoSeed, false); err != nil {
		return err
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	err2 := managedresources.WaitUntilDeleted(timeoutCtx, a.client, namespace, constants.ManagedResourceNameFalcoSeed)

	return errors.Join(err1, err2)
}

// Restore the Extension resource.
func (a *actuator) Restore(ctx context.Context, log logr.Logger, ex *extensionsv1alpha1.Extension) error {
	return a.Reconcile(ctx, log, ex)
}

// Migrate the Extension resource.
func (a *actuator) Migrate(ctx context.Context, log logr.Logger, ex *extensionsv1alpha1.Extension) error {
	ns := ex.GetNamespace()
	// Keep objects for shoot managed resources so they are not deleted during migration.
	if err := managedresources.SetKeepObjects(ctx, a.client, ns, constants.ManagedResourceNameFalco, true); err != nil {
		return err
	}
	// Keep objects for all per-pool managed resources.
	mrList := &resourcesv1alpha1.ManagedResourceList{}
	if err := a.client.List(ctx, mrList,
		client.InNamespace(ns),
		client.MatchingLabels{constants.PoolManagedResourceLabel: "true"}); err != nil {
		return fmt.Errorf("could not list pool managed resources for migration: %w", err)
	}
	for _, mr := range mrList.Items {
		if err := managedresources.SetKeepObjects(ctx, a.client, ns, mr.Name, true); err != nil {
			return err
		}
	}
	return a.Delete(ctx, log, ex)
}

func (a *actuator) extractFalcoServiceConfig(ex *extensionsv1alpha1.Extension) (*apisservice.FalcoServiceConfig, error) {
	falcoServiceConfig := &apisservice.FalcoServiceConfig{}
	if ex.Spec.ProviderConfig != nil {
		if _, _, err := a.decoder.Decode(ex.Spec.ProviderConfig.Raw, nil, falcoServiceConfig); err != nil {
			return nil, fmt.Errorf("could not decode Falco service config: %w", err)
		}
	}
	return falcoServiceConfig, nil
}

func isShootDeployment(ex *extensionsv1alpha1.Extension) bool {
	return extensionsv1alpha1helper.GetExtensionClassOrDefault(ex.Spec.Class) == extensionsv1alpha1.ExtensionClassShoot
}

func isSeedDeployment(ex *extensionsv1alpha1.Extension) bool {
	return extensionsv1alpha1helper.GetExtensionClassOrDefault(ex.Spec.Class) == extensionsv1alpha1.ExtensionClassSeed
}

func isGardenDeployment(ex *extensionsv1alpha1.Extension) bool {
	return extensionsv1alpha1helper.GetExtensionClassOrDefault(ex.Spec.Class) == extensionsv1alpha1.ExtensionClassGarden
}

func getLocalClusterK8sVersion(cfg *rest.Config) (string, error) {
	discoveryClient, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return "", fmt.Errorf("cannot get discovery client for local cluster %v", err)
	}
	v, err := discoveryClient.ServerVersion()
	if err != nil {
		return "", fmt.Errorf("cannot get kubernertes version of local cluster %v", err)
	}
	return v.Major + "." + v.Minor, nil
}

func (a *actuator) getClusterResourcesForShoot(cluster *extensions.Cluster) []gardenerv1beta1.NamedResourceReference {
	return cluster.Shoot.Spec.Resources
}

func getSeed(ctx context.Context, client *dynamic.DynamicClient, seedName string) (*gardenerv1beta1.Seed, error) {
	return utils.GetSeed(ctx, client, seedName)
}

// reconcileGardenRefSecrets copies secrets/configmaps from Garden spec.resources into namespace
// as ref-<name>, mirroring what gardenlet does for Seed resources.
//
// Only references whose name is in referenced are replicated — this is the set of
// resources the FalcoServiceConfig actually uses (see falcoReferencedResourceNames).
// Replicating the whole Garden resource set would copy unrelated secrets into the
// extension namespace, which is a needless exposure.
func reconcileGardenRefSecrets(ctx context.Context, c client.Client, namespace string, resources []gardenerv1beta1.NamedResourceReference, referenced sets.Set[string]) error {
	// ownerLabels mark every ref- object this extension projects, so prune can later remove only
	// our own copies and never touch resources that happen to share the ref- name prefix.
	ownerLabels := map[string]string{constants.GardenRefResourceLabel: "true"}

	// Track the ref- names we (re)create this round so we can prune stale ones afterwards.
	wanted := sets.New[string]()

	for _, ref := range resources {
		if !referenced.Has(ref.Name) {
			continue
		}
		if ref.ResourceRef.APIVersion != "v1" {
			continue
		}
		dstName := "ref-" + ref.ResourceRef.Name
		switch ref.ResourceRef.Kind {
		case "Secret":
			src := &corev1.Secret{}
			if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ref.ResourceRef.Name}, src); err != nil {
				return fmt.Errorf("failed to read referenced secret %s: %w", ref.ResourceRef.Name, err)
			}
			dst := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: dstName, Labels: ownerLabels},
				Data:       src.Data,
			}
			if err := upsertRefObject(ctx, c, dst, func(existing client.Object) {
				existing.(*corev1.Secret).Data = src.Data
			}); err != nil {
				return err
			}
			wanted.Insert(dstName)
		case "ConfigMap":
			src := &corev1.ConfigMap{}
			if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ref.ResourceRef.Name}, src); err != nil {
				return fmt.Errorf("failed to read referenced configmap %s: %w", ref.ResourceRef.Name, err)
			}
			dst := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: dstName, Labels: ownerLabels},
				Data:       src.Data,
				BinaryData: src.BinaryData,
			}
			if err := upsertRefObject(ctx, c, dst, func(existing client.Object) {
				cm := existing.(*corev1.ConfigMap)
				cm.Data = src.Data
				cm.BinaryData = src.BinaryData
			}); err != nil {
				return err
			}
			wanted.Insert(dstName)
		}
	}

	return pruneOrphanedGardenRefResources(ctx, c, namespace, wanted)
}

// upsertRefObject creates obj, or (only if it already exists) fetches the existing one, applies
// mutate, and updates it. Any create error other than AlreadyExists is returned as-is rather than
// being masked by the update path.
func upsertRefObject(ctx context.Context, c client.Client, obj client.Object, mutate func(existing client.Object)) error {
	err := c.Create(ctx, obj)
	if err == nil {
		return nil
	}
	if !apierror.IsAlreadyExists(err) {
		return fmt.Errorf("failed to create ref resource %s: %w", obj.GetName(), err)
	}
	existing := obj.DeepCopyObject().(client.Object)
	if getErr := c.Get(ctx, client.ObjectKeyFromObject(obj), existing); getErr != nil {
		return fmt.Errorf("failed to get existing ref resource %s: %w", obj.GetName(), getErr)
	}
	mutate(existing)
	if updErr := c.Update(ctx, existing); updErr != nil {
		return fmt.Errorf("failed to update ref resource %s: %w", obj.GetName(), updErr)
	}
	return nil
}

// pruneOrphanedGardenRefResources deletes ref- Secrets/ConfigMaps that this extension previously
// projected (identified by GardenRefResourceLabel) but that are no longer in wanted — e.g. because
// the destination or custom rule that referenced them was removed from the FalcoServiceConfig.
// Only labelled objects are ever considered, so resources the extension does not own are never touched.
func pruneOrphanedGardenRefResources(ctx context.Context, c client.Client, namespace string, wanted sets.Set[string]) error {
	ownerSelector := client.MatchingLabels{constants.GardenRefResourceLabel: "true"}

	secrets := &corev1.SecretList{}
	if err := c.List(ctx, secrets, client.InNamespace(namespace), ownerSelector); err != nil {
		return fmt.Errorf("failed to list projected ref secrets: %w", err)
	}
	for i := range secrets.Items {
		s := &secrets.Items[i]
		if !wanted.Has(s.Name) {
			if err := client.IgnoreNotFound(c.Delete(ctx, s)); err != nil {
				return fmt.Errorf("failed to delete orphaned ref secret %s: %w", s.Name, err)
			}
		}
	}

	configMaps := &corev1.ConfigMapList{}
	if err := c.List(ctx, configMaps, client.InNamespace(namespace), ownerSelector); err != nil {
		return fmt.Errorf("failed to list projected ref configmaps: %w", err)
	}
	for i := range configMaps.Items {
		cm := &configMaps.Items[i]
		if !wanted.Has(cm.Name) {
			if err := client.IgnoreNotFound(c.Delete(ctx, cm)); err != nil {
				return fmt.Errorf("failed to delete orphaned ref configmap %s: %w", cm.Name, err)
			}
		}
	}
	return nil
}

// falcoReferencedResourceNames returns the set of resource reference names that the
// FalcoServiceConfig actually uses: event-destination secrets (Destinations[].ResourceSecretName)
// and custom-rule configmaps (Rules.CustomRules[].ResourceName). Only these are projected into
// the extension namespace for garden-class deployments; unrelated Garden resources are not copied.
func falcoReferencedResourceNames(falcoServiceConfig *apisservice.FalcoServiceConfig) sets.Set[string] {
	referenced := sets.New[string]()
	if falcoServiceConfig == nil {
		return referenced
	}
	for _, dest := range falcoServiceConfig.Destinations {
		if dest.ResourceSecretName != nil && *dest.ResourceSecretName != "" {
			referenced.Insert(*dest.ResourceSecretName)
		}
	}
	if falcoServiceConfig.Rules != nil {
		for _, rule := range falcoServiceConfig.Rules.CustomRules {
			if rule.ResourceName != "" {
				referenced.Insert(rule.ResourceName)
			}
		}
	}
	return referenced
}
