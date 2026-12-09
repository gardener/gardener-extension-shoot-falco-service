// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// Falco cluster configuration resource
type FalcoServiceConfig struct {
	metav1.TypeMeta

	// additional Falco configuration
	// +optional
	FalcoConfig *FalcoConfig

	// Falco version to use
	FalcoVersion *string

	// Automatically update Falco
	// +optional
	AutoUpdate *bool

	// Enable periodic heartbeat events
	// +optional
	HeartbeatEvent *bool

	// nodeSelector for Falco pods
	// +optional
	NodeSelector *map[string]string

	// tolerations for Falco pods
	// +optional
	Tolerations []corev1.Toleration

	Rules *Rules

	Destinations []Destination

	// Talon configures Falco Talon, the automated response engine.
	// +optional
	Talon *TalonConfig
}

// TalonConfig holds the configuration for Falco Talon.
type TalonConfig struct {
	// Enabled activates the Talon deployment.
	Enabled bool

	// Rules references a shoot resource (ConfigMap) containing the Talon rules YAML.
	// Required when Enabled is true. The ConfigMap must be listed under spec.resources.
	Rules *TalonRulesRef
}

// TalonRulesRef references a named entry in shoot.spec.resources.
type TalonRulesRef struct {
	// ResourceName is the name of the entry in spec.resources of the shoot.
	ResourceName string
}

type Destination struct {
	Name               string
	Enabled            *bool
	ResourceSecretName *string
}

type Rules struct {
	StandardRules []string
	CustomRules   []CustomRule
}

type CustomRule struct {
	ResourceName   string
	ShootConfigMap string
}

type FalcoCtl struct {
	Indexes      []FalcoCtlIndex
	AllowedTypes []string

	Install *Install
	Follow  *Follow
}

type FalcoCtlIndex struct {
	Name *string
	Url  *string
}

type Follow struct {
	Refs  []string
	Every *string
}

type Install struct {
	Refs        []string
	ResolveDeps *bool
}

type Gardener struct {
	// use Falco rules from correspoonging rules release, defaults to true
	// +optional
	UseFalcoRules *bool

	// use Falco incubating rules from correspoonging rules release
	// +optional
	UseFalcoIncubatingRules *bool

	// use Falco sandbox rules from corresponding rules release
	// +optional
	UseFalcoSandboxRules *bool

	// References to custom rules files
	// +optional
	CustomRules []string
}

type Webhook struct {
	Enabled       *bool
	Address       *string
	Method        *string
	CustomHeaders *map[string]string
	Checkcerts    *bool
	SecretRef     *string
}

type OpenSearch struct {
	HostPort         *string
	Index            *string
	Suffix           *string
	Username         *string
	Password         *string
	Checkcert        *bool
	MinimumPriority  *string
	CustomHeaders    *map[string]string
	NumberOfShards   *int
	NumberOfReplicas *int
	FlattenFields    *bool
}

type Output struct {
	// Log Falco events to the pod log where it can be scraped by the
	// log collector. Defaults to true. Logs are automatically collected
	// in the Gardener context.
	LogFalcoEvents *bool

	// Specify the log collector to use. There are currently three options;
	// one of them requires additional configuration:
	// - "none": do not collect Falco event logs. This is useful if you
	//   scrape and process the event logs yourself.
	// - "cluster": us the gardener logging stack to collect and store
	//   Falco event logs. This is the default.
	// - "central": use the Gardener central Falco event storage
	// - "custom": push Falco events to a custom collector. This option
	//   requires the custom webhook configuration.
	EventCollector *string

	// Configuration for custom webhook. Default is empty
	CustomWebhook *Webhook
}

type FalcoConfig struct {
	// Resources defines default resource requests/limits applied to all worker
	// pools. Each value field accepts either a plain Kubernetes quantity
	// ("500m", "2Gi") or an arithmetic expression evaluated against node
	// capacity variables:
	//   NodeCPU         – number of CPU cores (float)
	//   NodeMemoryMi    – RAM in MiB (float)
	//   NodeMemoryGi    – RAM in GiB (float)
	//   NodeEphemeralGi – ephemeral storage in GiB (float)
	// CPU expression results are interpreted as millicores; memory as MiB.
	// If nil, system defaults apply.
	// +optional
	Resources *FalcoResources

	// WorkerPoolResources allows per-worker-pool resource overrides, keyed by
	// pool name. A pool listed here inherits Resources for any field it does
	// not set. Pools not listed use Resources directly. If Resources is also
	// nil, system defaults apply.
	// +optional
	WorkerPoolResources map[string]*FalcoResources

	// EngineConfig holds global Falco engine tuning parameters. If nil, the
	// chart defaults apply (cpus_for_each_buffer: 2, buf_size_preset: 4).
	// +optional
	EngineConfig *FalcoEngineConfig

	// WorkerPoolEngineConfig allows per-worker-pool engine config overrides,
	// keyed by pool name. A pool listed here inherits EngineConfig for any
	// field it does not set. Pools not listed use EngineConfig directly. If
	// EngineConfig is also nil, chart defaults apply.
	// +optional
	WorkerPoolEngineConfig map[string]*FalcoEngineConfig
}

// FalcoEngineConfig holds Falco kernel-driver ring-buffer tuning parameters.
// Both fields map to the modern_ebpf section of falco.yaml.
type FalcoEngineConfig struct {
	// CpusForEachBuffer controls how many CPUs share one syscall ring buffer.
	// Lower values mean more buffers (more memory, less contention).
	// Valid range: 1–64. If nil, the chart default (2) applies.
	// +optional
	CpusForEachBuffer *int

	// BufSizePreset selects the ring-buffer size preset (1 = smallest … 10 = largest).
	// Larger presets reduce event drops under high syscall rates at the cost of memory.
	// Valid range: 1–10. If nil, the chart default (4) applies.
	// +optional
	BufSizePreset *int
}

// FalcoResources mirrors the existing structure exactly so that existing shoot
// specs require no migration. The Cpu and Memory fields now additionally accept
// arithmetic expressions (see FalcoConfig.Resources for the variable set).
type FalcoResources struct {
	// +optional
	Limits *ResourceValues

	// +optional
	Requests *ResourceValues
}

// ResourceValues holds a CPU and memory value, each of which is either a plain
// Kubernetes quantity or an arithmetic expression.
type ResourceValues struct {
	// Kubernetes quantity ("500m", "2") or arithmetic expression.
	// +optional
	Cpu *string
	// Kubernetes quantity ("2Gi", "512Mi") or arithmetic expression.
	// +optional
	Memory *string
}
