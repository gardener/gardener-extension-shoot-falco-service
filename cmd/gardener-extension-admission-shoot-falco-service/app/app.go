// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"os"
	"strconv"

	controllercmd "github.com/gardener/gardener/extensions/pkg/controller/cmd"
	"github.com/gardener/gardener/extensions/pkg/util"
	extensionswebhook "github.com/gardener/gardener/extensions/pkg/webhook"
	webhookcmd "github.com/gardener/gardener/extensions/pkg/webhook/cmd"
	"github.com/gardener/gardener/pkg/api/indexer"
	"github.com/gardener/gardener/pkg/apis/core/install"
	v1beta1constants "github.com/gardener/gardener/pkg/apis/core/v1beta1/constants"
	gardenerhealthz "github.com/gardener/gardener/pkg/healthz"
	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	componentbaseconfig "k8s.io/component-base/config/v1alpha1"
	"k8s.io/component-base/version"
	"k8s.io/component-base/version/verflag"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	runtimelog "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/admission/mutator"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/admission/validator"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/config"
	profileiinstall "github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/profile/install"
	serviceinstall "github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/service/install"
	pkgcmd "github.com/gardener/gardener-extension-shoot-falco-service/pkg/cmd"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/controller/maintenance"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/profile"
)

// AdmissionName is the name of the admission component.
const AdmissionName = "admission-shoot-falco-service"

var log = runtimelog.Log.WithName("gardener-extension-admission-shoot-falco-service")

// NewAdmissionCommand creates a new command for running an admission webhook.
func NewAdmissionCommand(ctx context.Context) *cobra.Command {
	var globalDefaults []config.GlobalDefaultDestination
	// falcoProfileManager is created once the manager exists (inside RunE) and captured by the
	// webhook factory closures below, which only run later at AddToManager time.
	var falcoProfileManager *profile.FalcoProfileManager

	var (
		restOpts = &controllercmd.RESTOptions{}
		mgrOpts  = &controllercmd.ManagerOptions{
			LeaderElection:          true,
			LeaderElectionID:        controllercmd.LeaderElectionNameID(AdmissionName),
			LeaderElectionNamespace: os.Getenv("LEADER_ELECTION_NAMESPACE"),
			WebhookServerPort:       443,
			HealthBindAddress:       ":8081",
			WebhookCertDir:          "/tmp/admission-shoot-falco-service-cert",
		}

		generalOpts = &controllercmd.GeneralOptions{}

		webhookServerOptions = &webhookcmd.ServerOptions{
			Namespace: os.Getenv("WEBHOOK_CONFIG_NAMESPACE"),
		}

		webhookSwitches = webhookcmd.NewSwitchOptions(
			webhookcmd.Switch(validator.ValidatorName, func(mgr manager.Manager) (*extensionswebhook.Webhook, error) {
				return validator.New(mgr, falcoProfileManager, globalDefaults)
			}),
			webhookcmd.Switch(mutator.MutatorName, func(mgr manager.Manager) (*extensionswebhook.Webhook, error) {
				return mutator.New(mgr, falcoProfileManager, globalDefaults)
			}),
		)
		webhookOptions = webhookcmd.NewAddToManagerOptions(
			AdmissionName,
			"",
			nil,
			generalOpts,
			webhookServerOptions,
			webhookSwitches,
		)

		falcoOptions  = &validator.FalcoWebhookOptions{}
		configOptions = &pkgcmd.FalcoOptions{}
		aggOption     = controllercmd.NewOptionAggregator(
			restOpts,
			mgrOpts,
			generalOpts,
			webhookOptions,
			falcoOptions,
			configOptions,
		)
	)

	cmd := &cobra.Command{
		Use: "admission webhooks of shoot-falco-service",
		RunE: func(cmd *cobra.Command, args []string) error {
			verflag.PrintAndExitIfRequested()

			log.Info("Starting "+AdmissionName, "version", version.Get())

			if gardenKubeconfig := os.Getenv("GARDEN_KUBECONFIG"); gardenKubeconfig != "" {
				log.Info("Getting rest config for garden from GARDEN_KUBECONFIG", "path", gardenKubeconfig)
				restOpts.Kubeconfig = gardenKubeconfig
			}

			if err := aggOption.Complete(); err != nil {
				runtimelog.Log.Error(err, "Error completing options")
				os.Exit(1)
			}

			util.ApplyClientConnectionConfigurationToRESTConfig(&componentbaseconfig.ClientConnectionConfiguration{
				QPS:   100.0,
				Burst: 130,
			}, restOpts.Completed().Config)

			managerOptions := mgrOpts.Completed().Options()

			// Operators can enable the source cluster option via SOURCE_CLUSTER environment variable.
			// In-cluster config will be used if no SOURCE_KUBECONFIG is specified.
			//
			// The source cluster is for instance used by Gardener's certificate controller, to maintain certificate
			// secrets in a different cluster ('runtime-garden') than the cluster where the webhook configurations
			// are maintained ('virtual-garden').
			var sourceClusterConfig *rest.Config
			if sourceClusterEnabled := os.Getenv("SOURCE_CLUSTER"); sourceClusterEnabled != "" {
				log.Info("Configuring source cluster option")
				var err error
				sourceClusterConfig, err = clientcmd.BuildConfigFromFlags("", os.Getenv("SOURCE_KUBECONFIG"))
				if err != nil {
					return err
				}
				managerOptions.LeaderElectionConfig = sourceClusterConfig
			} else {
				// Restrict the cache for secrets to the configured namespace to avoid the need for cluster-wide list/watch permissions.
				managerOptions.Cache = cache.Options{
					ByObject: map[client.Object]cache.ByObject{
						&corev1.Secret{}: {Namespaces: map[string]cache.Config{webhookOptions.Server.Completed().Namespace: {}}},
					},
				}
			}

			falcoOptions.Completed().Apply(&validator.DefaultFalcoWebhookOptions)

			if cfg := configOptions.Completed(); cfg != nil {
				if cfg.Configuration().Falco != nil {
					globalDefaults = cfg.Configuration().Falco.GlobalDefaultDestinations
				}
			}

			mgr, err := manager.New(restOpts.Completed().Config, managerOptions)
			if err != nil {
				runtimelog.Log.Error(err, "Could not instantiate manager")
				os.Exit(1)
			}

			install.Install(mgr.GetScheme())

			if err := serviceinstall.AddToScheme(mgr.GetScheme()); err != nil {
				runtimelog.Log.Error(err, "Could not update manager scheme")
				os.Exit(1)
			}

			if err := profileiinstall.AddToScheme(mgr.GetScheme()); err != nil {
				runtimelog.Log.Error(err, "could not update manager scheme")
				os.Exit(1)
			}

			if err := indexer.AddProjectNamespace(ctx, mgr.GetFieldIndexer()); err != nil {
				return err
			}

			var sourceCluster cluster.Cluster
			if sourceClusterConfig != nil {
				sourceCluster, err = cluster.New(sourceClusterConfig, func(opts *cluster.Options) {
					opts.Logger = log
					opts.Cache.DefaultNamespaces = map[string]cache.Config{v1beta1constants.GardenNamespace: {}}
				})
				if err != nil {
					return err
				}

				if err := mgr.AddReadyzCheck("source-informer-sync", gardenerhealthz.NewCacheSyncHealthz(sourceCluster.GetCache())); err != nil {
					return err
				}
				if err = mgr.Add(sourceCluster); err != nil {
					return err
				}
			}

			falcoProfileManager = profile.NewFalcoProfileManager()
			if err := profile.AddToManager(mgr, mgr, falcoProfileManager, true); err != nil {
				return fmt.Errorf("failed to add FalcoProfile controller: %w", err)
			}

			log.Info("Setting up webhook server")
			if _, err := webhookOptions.Completed().AddToManager(
				ctx,
				mgr,
				sourceCluster); err != nil {
				return err
			}

			if err := mgr.AddReadyzCheck("informer-sync", gardenerhealthz.NewCacheSyncHealthz(mgr.GetCache())); err != nil {
				return fmt.Errorf("could not add readycheck for informers: %w", err)
			}

			if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
				return fmt.Errorf("could not add healthcheck: %w", err)
			}

			if err := mgr.AddReadyzCheck("webhook-server", mgr.GetWebhookServer().StartedChecker()); err != nil {
				return fmt.Errorf("could not add readycheck of webhook to manager: %w", err)
			}

			if err := maintenance.AddToManager(ctx, mgr, falcoProfileManager); err != nil {
				return err
			}

			alphaUsage, _ := strconv.ParseBool(os.Getenv("RESTRICTED_USAGE"))
			if alphaUsage {
				log.Info("Alpha usage restriction is enabled")
			}

			return mgr.Start(ctx)
		},
	}

	aggOption.AddFlags(cmd.Flags())

	return cmd
}
