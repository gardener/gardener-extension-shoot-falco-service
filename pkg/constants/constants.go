// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package constants

import "time"

const (
	// ExtensionType is the name of the extension type.
	ExtensionType = "shoot-falco-service"

	// ServiceName is the name of the service.
	ServiceName                  = ExtensionType
	ExtensionServiceName         = "extension-" + ServiceName
	GardenerExtensionServiceName = "gardener-" + ExtensionServiceName

	// ManagedResourceNamesControllerSeed is the name used to describe the managed seed resources for the controller.
	ManagedResourceNameFalco = ExtensionServiceName + "-shoot"

	ManagedResourceNameFalcoSeed = ExtensionServiceName + "-seed"

	// Name of the chart deployed in control plane (seed)
	ManagedResourceNameFalcoChartSeed = ExtensionServiceName + "-chart-seed"

	// Prefix for additional operator-configured ManagedResources
	AdditionalManagedResourcePrefix = "falco-additional-"

	// Label to identify ManagedResources created by the additional resources controller
	AdditionalManagedResourceLabel = "falco.gardener.cloud/additional-resource"

	// ManagedResourcePoolPrefix is the name prefix for per-worker-pool ManagedResources.
	// Each pool gets a ManagedResource named ManagedResourcePoolPrefix+poolName.
	ManagedResourcePoolPrefix = ExtensionServiceName + "-pool-"

	// PoolManagedResourceLabel is applied to every per-pool ManagedResource so they
	// can be listed and cleaned up when pools are removed.
	PoolManagedResourceLabel = "falco.gardener.cloud/pool-managed-resource"

	// GardenRefResourceLabel marks the ref-<name> Secrets/ConfigMaps that the extension
	// projects into its own namespace for garden-class deployments. It lets the extension
	// prune its own projected copies without ever touching resources it does not own.
	GardenRefResourceLabel = "falco.gardener.cloud/garden-ref-resource"

	// Name of the Falco certificate secret file in shoot namespace
	FalcoCertificatesSecretName = GardenerExtensionServiceName + "-certificates"

	// NamespaceKubeSystem kube-system namespace
	NamespaceKubeSystem = "kube-system"

	// NamespaceFalco is the namespace used for Falco deployments on seed and garden clusters
	NamespaceFalco = "falco"

	// FalcoChartname is the name of the Falco Helm chart to be deployed in shoot clusters
	FalcoChartname = "falco"

	FalcoServerCaKey  = "server-ca.key"
	FalcoServerCaCert = "server-ca.cert"
	FalcoClientCaKey  = "client-ca.key"
	FalcoClientCaCert = "client-ca.crt"

	FalcoServerKey  = "server.key"
	FalcoServerCert = "server.crt"
	FalcoClientKey  = "client.key"
	FalcoClientCert = "client.crt"

	FalcoEventDestinationStdout     = "stdout"
	FalcoEventDestinationLogging    = "logging"
	FalcoEventDestinationCustom     = "custom"
	FalcoEventDestinationOpenSearch = "opensearch"
	FalcoEventDestinationSplunk     = "splunk"
	// FalcoEventDestinationCentral is deprecated and now a no-op; it is retained so that
	// existing shoots that still reference it do not fail validation. No events are forwarded.
	FalcoEventDestinationCentral = "central"

	DefaultCALifetime   = time.Hour * 24 * 365 * 2
	DefaultCARenewAfter = DefaultCALifetime - 60*24*time.Hour

	DefaultCertificateLifetime   = time.Hour * 24 * 180
	DefaultCertificateRenewAfter = DefaultCertificateLifetime - 30*24*time.Hour

	DefaultTokenLifetime = time.Hour * 24 * 21

	// DefaultSeedGardenPriorityClassName is the priority class used for Falco on seed/garden
	// (runtime) clusters when no explicit priority class is configured.
	DefaultSeedGardenPriorityClassName = "gardener-system-900"

	DefaultClusterIdentityTokenLifetime = time.Hour * 24 * 21

	FalcoRules           = "falco_rules.yaml"
	FalcoIncubatingRules = "falco-incubating_rules.yaml"
	FalcoSandboxRules    = "falco-sandbox_rules.yaml"
	HeartbeatRule        = "heartbeat_rule.yaml"

	CustomRulesMaxSize = 1048576 // 1 << 20 == 1MiB

	NamespaceEnableAnnotation         = "falco.gardener.cloud/enabled"
	SkipDefaultDestinationsAnnotation = "falco.gardener.cloud/skip-default-destinations"

	// limit the number of rule files with custom rules per config map
	MaxCustomRulesFilesPerConfigMap = 10

	ConfigFalcoRules           = "falco-rules"
	ConfigFalcoIncubatingRules = "falco-incubating-rules"
	ConfigFalcoSandboxRules    = "falco-sandbox-rules"
)

var (
	AlwaysEnabledNamespaces   = []string{"garden"}
	AllowedDestinations       = []string{FalcoEventDestinationCentral, FalcoEventDestinationLogging, FalcoEventDestinationStdout, FalcoEventDestinationCustom, FalcoEventDestinationOpenSearch, FalcoEventDestinationSplunk}
	AllowedDestinationsSeed   = []string{FalcoEventDestinationCentral, FalcoEventDestinationStdout, FalcoEventDestinationCustom, FalcoEventDestinationOpenSearch, FalcoEventDestinationSplunk}
	AllowedDestinationsGarden = []string{FalcoEventDestinationCentral, FalcoEventDestinationStdout, FalcoEventDestinationCustom, FalcoEventDestinationOpenSearch, FalcoEventDestinationSplunk}

	// DeprecatedDestinations are destination names that are still accepted for backwards
	// compatibility but have no effect (no-op). They should be removed from shoot configurations.
	DeprecatedDestinations = []string{FalcoEventDestinationCentral}

	// Default Event logger if not specified in controller configuration
	// (apis.Falco.DefaultEventDestination)
	DefaultEventDestination string = "logging"

	AllowedStandardRules = []string{
		ConfigFalcoRules,
		ConfigFalcoIncubatingRules,
		ConfigFalcoSandboxRules,
	}

	DestinationOutputKeys = map[string][]string{
		FalcoEventDestinationLogging:    {"loki", "otlp"},
		FalcoEventDestinationCustom:     {"webhook"},
		FalcoEventDestinationOpenSearch: {"elasticsearch"},
		FalcoEventDestinationSplunk:     {"splunk"},
	}
)
