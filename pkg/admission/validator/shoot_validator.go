// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package validator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"

	extensionswebhook "github.com/gardener/gardener/extensions/pkg/webhook"
	"github.com/gardener/gardener/pkg/apis/core"
	gardencorev1beta1 "github.com/gardener/gardener/pkg/apis/core/v1beta1"
	operatorv1alpha1 "github.com/gardener/gardener/pkg/apis/operator/v1alpha1"
	"github.com/spf13/pflag"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/adaptiveresources/formula"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/config"
	confighelper "github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/config/helper"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/service"
	servicehelper "github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/service/helper"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/constants"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/profile"
)

// extra Falco options
type FalcoWebhookOptions struct {
	// if set to true, project namespace must be annotated with falco.gardener.cloud/enabled=true to
	// deploy Falco in their shoot clusters
	RestrictedUsage bool

	// if set to true, project namespace must be annotated with falco.gardener.cloud/centralized-logging=true
	// to use the Gardener manged centralized logging solution
	RestrictedCentralizedLogging bool
}

var DefaultFalcoWebhookOptions = FalcoWebhookOptions{}

// Complete implements Completer.Complete.
func (o *FalcoWebhookOptions) Complete() error {
	return nil
}

// Completed returns the completed Config. Only call this if `Complete` was successful.
func (c *FalcoWebhookOptions) Completed() *FalcoWebhookOptions {
	return c
}

// AddFlags implements Flagger.AddFlags.
func (c *FalcoWebhookOptions) AddFlags(fs *pflag.FlagSet) {
	fs.BoolVar(&c.RestrictedUsage, "restricted-usage", false, "if set to true, project namespaces must be annotated with falco.gardener.cloud/enabled=true to deploy Falco in their shoot clusters")
	fs.BoolVar(&c.RestrictedCentralizedLogging, "restricted-centralized-logging", false, "if set to true, project namespaces must be annotated with falco.gardener.cloud/centralized-logging=true to use the Gardener manged centralized logging solution")
}

// Apply sets the values of this Config in the given config.ControllerConfiguration.
func (c *FalcoWebhookOptions) Apply(config *FalcoWebhookOptions) {
	config.RestrictedCentralizedLogging = c.RestrictedCentralizedLogging
	config.RestrictedUsage = c.RestrictedUsage
}

// NewShootValidator returns a new instance of a shoot validator.
func NewShootValidator(mgr manager.Manager) extensionswebhook.Validator {
	return NewShootValidatorWithOption(mgr, &DefaultFalcoWebhookOptions, nil)
}

func NewShootValidatorWithOption(mgr manager.Manager, options *FalcoWebhookOptions, globalDefaults []config.GlobalDefaultDestination) extensionswebhook.Validator {

	restrictedUsage := options.RestrictedUsage
	// environment overwrites command line option
	if val, exists := os.LookupEnv("RESTRICTED_USAGE"); exists {
		if envOverwrite, err := strconv.ParseBool(val); err == nil {
			restrictedUsage = envOverwrite
		}
	}

	return &shoot{
		client:                   mgr.GetClient(),
		decoder:                  serializer.NewCodecFactory(mgr.GetScheme(), serializer.EnableStrict).UniversalDecoder(),
		restrictedUsage:          restrictedUsage,
		restrictedCentralLogging: options.RestrictedCentralizedLogging,
		globalDefaultKeys:        confighelper.GlobalDefaultKeyMap(globalDefaults),
	}
}

// shoot validates shoots
type shoot struct {
	client                   client.Reader
	decoder                  runtime.Decoder
	restrictedUsage          bool
	restrictedCentralLogging bool
	globalDefaultKeys        map[string]string
}

// Validate implements extensionswebhook.Validator.Validate
// Note: the Garden case below is not currently reachable — operatorv1alpha1.Garden is not registered
// as a webhook target because the Garden CRD lives on the runtime cluster, not the virtual garden
// where this admission service runs. The validation logic is kept here for future use.
func (s *shoot) Validate(ctx context.Context, new, old client.Object) error {

	switch newObj := new.(type) {
	case *core.Shoot:
		oldShoot, ok := old.(*core.Shoot)
		if !ok {
			oldShoot = nil
		}
		return s.validateShoot(ctx, newObj, oldShoot)

	case *core.Seed:
		return s.validateSeed(ctx, newObj)

	case *operatorv1alpha1.Garden:
		return s.validateGarden(ctx, newObj)

	default:
		return fmt.Errorf("wrong object type %T", new)
	}
}

func (s *shoot) validateShoot(ctx context.Context, shoot *core.Shoot, oldShoot *core.Shoot) error {
	// Need check here
	if s.isDisabled(shoot) {
		return nil
	}

	falcoConf, err := s.extractFalcoConfig(shoot)
	if err != nil {
		return err
	}

	oldFalcoConf, oldFalcoConfErr := s.extractFalcoConfig(oldShoot)

	if s.restrictedUsage {
		oldExt := s.findExtension(oldShoot)
		oldEffectivelyEnabled := oldExt != nil && (oldExt.Disabled == nil || !*oldExt.Disabled) && oldFalcoConfErr == nil && oldFalcoConf != nil
		if !oldEffectivelyEnabled {
			if ok, err := s.verifyNamespaceEligibility(ctx, shoot.Namespace); err != nil {
				return fmt.Errorf("failed to check namespace eligibility: %w", err)
			} else if !ok {
				return fmt.Errorf("namespace %s is not eligible for Falco extension", shoot.Namespace)
			}
		}
	}

	if s.restrictedCentralLogging && isCentralLoggingEnabled(falcoConf) {
		if ok, err := s.verifyNamespaceEligibilityForCentralLogging(ctx, shoot.Namespace); err != nil {
			return fmt.Errorf("failed to check namespace eligibility for central logging: %w", err)
		} else if !ok {
			return fmt.Errorf(
				"namespace %s is not eligible for centralized logging. Set destination to %s, %s or %s",
				shoot.Namespace,
				constants.FalcoEventDestinationStdout,
				constants.FalcoEventDestinationLogging,
				constants.FalcoEventDestinationCustom,
			)
		}
	}

	allErrs := []error{}

	if err := verifyFalcoVersion(falcoConf, oldFalcoConf); err != nil {
		allErrs = append(allErrs, err)
	}

	if err := verifyRules(falcoConf, shoot.Spec.Resources); err != nil {
		allErrs = append(allErrs, err)
	}

	if err := s.verifyEventDestinations(falcoConf, shoot); err != nil {
		allErrs = append(allErrs, err)
	}

	if err := verifyFalcoConfigResources(falcoConf); err != nil {
		allErrs = append(allErrs, err)
	}

	if err := verifyTalonConfig(falcoConf, shoot.Spec.Resources); err != nil {
		allErrs = append(allErrs, err)
	}

	if len(allErrs) > 0 {
		return errors.Join(allErrs...)
	}

	return nil
}

func (s *shoot) validateSeed(_ context.Context, seed *core.Seed) error {
	falcoConf, err := s.extractFalcoConfig(seed)
	if err != nil {
		return err
	}
	if falcoConf == nil {
		return nil
	}

	allErrs := []error{}

	if err := verifyFalcoVersion(falcoConf, falcoConf); err != nil {
		allErrs = append(allErrs, err)
	}

	if err := verifyRules(falcoConf, seed.Spec.Resources); err != nil {
		allErrs = append(allErrs, err)
	}

	if err := s.verifyEventDestinationsSeed(falcoConf, seed); err != nil {
		allErrs = append(allErrs, err)
	}

	if len(allErrs) > 0 {
		return errors.Join(allErrs...)
	}

	return nil
}

func (s *shoot) validateGarden(_ context.Context, garden *operatorv1alpha1.Garden) error {
	falcoConf, err := s.extractFalcoConfigFromGarden(garden)
	if err != nil {
		return err
	}
	if falcoConf == nil {
		return nil
	}

	allErrs := []error{}

	if err := verifyFalcoVersion(falcoConf, falcoConf); err != nil {
		allErrs = append(allErrs, err)
	}

	if err := verifyRules(falcoConf, toNamedResourceRefs(garden.Spec.Resources)); err != nil {
		allErrs = append(allErrs, err)
	}

	if err := s.verifyEventDestinationsGarden(falcoConf, garden); err != nil {
		allErrs = append(allErrs, err)
	}

	if len(allErrs) > 0 {
		return errors.Join(allErrs...)
	}

	return nil
}

func unique(slice []string) bool {
	seen := make(map[string]bool, len(slice))
	for _, elem := range slice {
		if seen[elem] {
			return false
		}
		seen[elem] = true
	}
	return true
}

func verifyRules(falcoConf *service.FalcoServiceConfig, resources []core.NamedResourceReference) error {
	if falcoConf.Rules == nil {
		return fmt.Errorf("rules property is not defined")
	}

	if falcoConf.Rules.StandardRules != nil {
		if standardRulesErr := verifyStandardRules(falcoConf.Rules.StandardRules); standardRulesErr != nil {
			return standardRulesErr
		}
	}

	if falcoConf.Rules.CustomRules != nil {
		if customRulesErr := verifyCustomRules(falcoConf.Rules.CustomRules, resources); customRulesErr != nil {
			return customRulesErr
		}
	}

	numRules := 0
	if falcoConf.Rules.StandardRules != nil {
		numRules += len(falcoConf.Rules.StandardRules)
	}
	if falcoConf.Rules.CustomRules != nil {
		numRules += len(falcoConf.Rules.CustomRules)
	}
	if numRules == 0 {
		return fmt.Errorf("falco deployment without any rules is not allowed")
	}

	return nil
}

func verifyStandardRules(standardRules []string) error {
	for _, rule := range standardRules {
		if !slices.Contains(constants.AllowedStandardRules, rule) {
			return fmt.Errorf("unknown standard rule %s", rule)
		}
	}

	if !unique(standardRules) {
		return fmt.Errorf("duplicate entry in standard rules")
	}
	return nil
}

func verifyCustomRules(customRules []service.CustomRule, resources []core.NamedResourceReference) error {
	customRulesNames := make([]string, 0)
	for _, rule := range customRules {
		if rule.ResourceName != "" && rule.ShootConfigMap != "" {
			return fmt.Errorf("found custom rule with both resource name and shoot config map defined")
		}
		if rule.ResourceName == "" && rule.ShootConfigMap == "" {
			return fmt.Errorf("found custom rule with neither resource name nor shoot config map defined")
		}
		if rule.ResourceName != "" {
			customRulesNames = append(customRulesNames, rule.ResourceName)
		}
	}

	if !unique(customRulesNames) {
		return fmt.Errorf("duplicate entry in custom rules")
	}

	// note: we only verify rules defined in the shoot spec. we do not
	// verify custom rules stored in the shoot cluster
	// the reason is that the admission controller should not attempt to
	// contact the shoot cluster to verify the rules.
	for _, ruleName := range customRulesNames {
		found := false
		for _, r := range resources {
			if r.ResourceRef.Kind == "ConfigMap" && r.Name == ruleName {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("custom rule %s not found in resources", ruleName)
		}
	}
	return nil
}

func (s *shoot) verifyEventDestinations(falcoConf *service.FalcoServiceConfig, sh *core.Shoot) error {
	for _, dest := range falcoConf.Destinations {
		if dest.Name == constants.FalcoEventDestinationLogging && servicehelper.IsDestinationEnabled(dest) {
			if sh.Spec.Purpose != nil && *sh.Spec.Purpose == core.ShootPurposeTesting {
				return fmt.Errorf("destination %q is not available for shoots with purpose %q: the logging stack is not deployed for testing shoots",
					constants.FalcoEventDestinationLogging, core.ShootPurposeTesting)
			}
		}
	}
	return s.verifyEventDestinationsCommon(falcoConf, sh.Spec.Resources, constants.AllowedDestinations)
}

func (s *shoot) verifyEventDestinationsSeed(falcoConf *service.FalcoServiceConfig, seed *core.Seed) error {
	return s.verifyEventDestinationsCommon(falcoConf, seed.Spec.Resources, constants.AllowedDestinationsSeed)
}

func (s *shoot) verifyEventDestinationsGarden(falcoConf *service.FalcoServiceConfig, garden *operatorv1alpha1.Garden) error {
	return s.verifyEventDestinationsCommon(falcoConf, toNamedResourceRefs(garden.Spec.Resources), constants.AllowedDestinationsGarden)
}

// toNamedResourceRefs converts operator v1alpha1 NamedResourceReference slice to core NamedResourceReference slice.
func toNamedResourceRefs(refs []gardencorev1beta1.NamedResourceReference) []core.NamedResourceReference {
	result := make([]core.NamedResourceReference, 0, len(refs))
	for _, r := range refs {
		result = append(result, core.NamedResourceReference{
			Name: r.Name,
			ResourceRef: autoscalingv1.CrossVersionObjectReference{
				APIVersion: r.ResourceRef.APIVersion,
				Kind:       r.ResourceRef.Kind,
				Name:       r.ResourceRef.Name,
			},
		})
	}
	return result
}

func (s *shoot) verifyEventDestinationsCommon(falcoConf *service.FalcoServiceConfig, resources []core.NamedResourceReference, allowedDestinations []string) error {
	if falcoConf.Destinations == nil {
		return fmt.Errorf("event destination property is not defined")
	}

	if len(falcoConf.Destinations) == 0 {
		return fmt.Errorf("no event destination is set")
	}

	eventDestinationNames := make([]string, 0, len(falcoConf.Destinations))
	usedOutputKeys := make(map[string]string)

	for _, dest := range falcoConf.Destinations {
		isDisabled := !servicehelper.IsDestinationEnabled(dest)

		if !slices.Contains(allowedDestinations, dest.Name) && len(s.globalDefaultKeys[dest.Name]) == 0 {
			return fmt.Errorf("unknown event destination: %s", dest.Name)
		}
		eventDestinationNames = append(eventDestinationNames, dest.Name)

		if !isDisabled {
			keys, ok := constants.DestinationOutputKeys[dest.Name]
			if !ok {
				if singleKey, ok2 := s.globalDefaultKeys[dest.Name]; ok2 {
					keys = []string{singleKey}
				}
			}
			for _, key := range keys {
				if len(usedOutputKeys[key]) != 0 {
					return fmt.Errorf("multiple enabled destinations use the same output key %q", key)
				}
				usedOutputKeys[key] = dest.Name
			}
		}
	}

	if !unique(eventDestinationNames) {
		return fmt.Errorf("duplicate entry in event destinations")
	}

	enabledDestNames := make([]string, 0)
	for _, dest := range falcoConf.Destinations {
		if !servicehelper.IsDestinationEnabled(dest) {
			continue
		}
		enabledDestNames = append(enabledDestNames, dest.Name)
	}

	if len(enabledDestNames) > 1 {
		hasLogging := slices.Contains(enabledDestNames, constants.FalcoEventDestinationLogging)
		hasCustom := slices.Contains(enabledDestNames, constants.FalcoEventDestinationCustom)

		if hasLogging && hasCustom {
			return fmt.Errorf("logging and custom destinations cannot be used together")
		}
	}

	idxCustom := slices.IndexFunc(falcoConf.Destinations, func(dest service.Destination) bool {
		return dest.Name == constants.FalcoEventDestinationCustom && servicehelper.IsDestinationEnabled(dest)
	})

	if idxCustom != -1 {
		if err := verifyCustomDestination(falcoConf.Destinations[idxCustom], resources); err != nil {
			return err
		}
	}

	idxSplunk := slices.IndexFunc(falcoConf.Destinations, func(dest service.Destination) bool {
		return dest.Name == constants.FalcoEventDestinationSplunk && servicehelper.IsDestinationEnabled(dest)
	})

	if idxSplunk != -1 {
		if err := verifySplunkDestination(falcoConf.Destinations[idxSplunk], resources); err != nil {
			return err
		}
	}

	idxOpenSearch := slices.IndexFunc(falcoConf.Destinations, func(dest service.Destination) bool {
		return dest.Name == constants.FalcoEventDestinationOpenSearch && servicehelper.IsDestinationEnabled(dest)
	})

	if idxOpenSearch != -1 {
		if err := verifyOpenSearchDestination(falcoConf.Destinations[idxOpenSearch], resources); err != nil {
			return err
		}
	}

	return nil
}

func verifyCustomDestination(customDest service.Destination, resources []core.NamedResourceReference) error {
	if customDest.ResourceSecretName == nil {
		return fmt.Errorf("custom event destination is set but no custom config is defined")
	}

	found := false
	for _, s := range resources {
		if s.ResourceRef.Kind == "Secret" && s.Name == *customDest.ResourceSecretName {
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("custom event destination config %s not found in resources", *customDest.ResourceSecretName)
	}
	return nil
}

func verifyOpenSearchDestination(openSearchDest service.Destination, resources []core.NamedResourceReference) error {
	if openSearchDest.ResourceSecretName == nil {
		return fmt.Errorf("opensearch event destination is set but no secret config is defined")
	}

	found := false
	for _, s := range resources {
		if s.ResourceRef.Kind == "Secret" && s.Name == *openSearchDest.ResourceSecretName {
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("opensearch event destination config %s not found in resources", *openSearchDest.ResourceSecretName)
	}
	return nil
}

func verifySplunkDestination(splunkDest service.Destination, resources []core.NamedResourceReference) error {
	if splunkDest.ResourceSecretName == nil {
		return fmt.Errorf("splunk event destination is set but no secret config is defined")
	}

	found := false
	for _, s := range resources {
		if s.ResourceRef.Kind == "Secret" && s.Name == *splunkDest.ResourceSecretName {
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("splunk event destination config %s not found in resources", *splunkDest.ResourceSecretName)
	}
	return nil
}

// verifyTalonConfig validates the Talon configuration when it is enabled.
func verifyTalonConfig(falcoConf *service.FalcoServiceConfig, resources []core.NamedResourceReference) error {
	if falcoConf.Talon == nil || !falcoConf.Talon.Enabled {
		return nil
	}

	// Rules are mandatory when Talon is enabled.
	if falcoConf.Talon.Rules == nil || falcoConf.Talon.Rules.ResourceName == "" {
		return fmt.Errorf("talon.rules.resourceName must be set when talon is enabled")
	}

	// The rules ConfigMap must be listed in shoot.spec.resources.
	resourceName := falcoConf.Talon.Rules.ResourceName
	found := false
	for _, r := range resources {
		if r.ResourceRef.Kind == "ConfigMap" && r.Name == resourceName {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("talon rules ConfigMap %q not found in shoot spec.resources", resourceName)
	}

	// Talon uses the webhook output key; reject destinations that also use it.
	for _, dest := range falcoConf.Destinations {
		if !servicehelper.IsDestinationEnabled(dest) {
			continue
		}
		if dest.Name == constants.FalcoEventDestinationCustom || dest.Name == constants.FalcoEventDestinationCentral {
			return fmt.Errorf("talon cannot be enabled together with destination %q: both use the same Falcosidekick webhook output", dest.Name)
		}
	}

	// Talon requires Falcosidekick, which requires at least one non-stdout destination.
	hasFalcosidekickDest := false
	for _, dest := range falcoConf.Destinations {
		if servicehelper.IsDestinationEnabled(dest) && dest.Name != constants.FalcoEventDestinationStdout {
			hasFalcosidekickDest = true
			break
		}
	}
	if !hasFalcosidekickDest {
		return fmt.Errorf("talon requires at least one non-stdout destination to be enabled (Falcosidekick must be running)")
	}

	return nil
}

func verifyFalcoVersion(falcoConf *service.FalcoServiceConfig, oldFalcoConf *service.FalcoServiceConfig) error {
	if oldFalcoConf != nil && oldFalcoConf.FalcoVersion != nil && falcoConf.FalcoVersion != nil && *oldFalcoConf.FalcoVersion == *falcoConf.FalcoVersion { // no version change
		return nil
	}

	versions := profile.FalcoProfileManagerInstance.GetFalcoVersions()
	if err := verifyFalcoVersionInVersions(falcoConf, versions); err != nil {
		return err
	}
	return nil
}

func verifyFalcoVersionInVersions(falcoConf *service.FalcoServiceConfig, versions *map[string]profile.FalcoVersion) error {
	chosenVersion := falcoConf.FalcoVersion
	if chosenVersion == nil {
		return fmt.Errorf("falcoVersion is nil")
	}

	for _, ver := range *versions {
		if *chosenVersion == ver.Version {
			if ver.Classification == "deprecated" &&
				ver.ExpirationDate != nil &&
				ver.ExpirationDate.Before(time.Now()) {
				return fmt.Errorf("chosen version is marked as deprecated")
			}
			return nil
		}
	}
	return fmt.Errorf("version not found in possible versions")
}

// isDisabled returns true if extension is explicitly disabled.
func (s *shoot) isDisabled(shoot *core.Shoot) bool {
	ext := s.findExtension(shoot)
	if ext == nil {
		return true
	}

	if ext.Disabled != nil {
		return *ext.Disabled
	}
	return false
}

// verifyFalcoConfigResources validates the Resources and WorkerPoolResources fields in FalcoServiceConfig
func verifyFalcoConfigResources(falcoConf *service.FalcoServiceConfig) error {
	if falcoConf == nil || falcoConf.FalcoConfig == nil {
		return nil
	}

	fc := falcoConf.FalcoConfig
	var allErrs []error

	if fc.Resources != nil {
		if err := validateFalcoResources(fc.Resources, "falcoConfig.resources"); err != nil {
			allErrs = append(allErrs, err)
		}
	}

	for poolName, poolResources := range fc.WorkerPoolResources {
		if poolResources == nil {
			continue
		}
		prefix := fmt.Sprintf("falcoConfig.workerPoolResources[%s]", poolName)
		if err := validateFalcoResources(poolResources, prefix); err != nil {
			allErrs = append(allErrs, err)
		}
	}

	if fc.EngineConfig != nil {
		if err := validateFalcoEngineConfig(fc.EngineConfig, "falcoConfig.engineConfig"); err != nil {
			allErrs = append(allErrs, err)
		}
	}

	for poolName, poolEngine := range fc.WorkerPoolEngineConfig {
		if poolEngine == nil {
			continue
		}
		prefix := fmt.Sprintf("falcoConfig.workerPoolEngineConfig[%s]", poolName)
		if err := validateFalcoEngineConfig(poolEngine, prefix); err != nil {
			allErrs = append(allErrs, err)
		}
	}

	if len(allErrs) > 0 {
		return errors.Join(allErrs...)
	}

	return nil
}

// validateFalcoResources validates a single FalcoResources value under the given field path prefix.
// Fields that are valid k8s quantities are range-checked here at admission time. Fields that are
// not valid quantities are compiled as expr-lang expressions — syntax and variable errors are caught
// here too, since expr.Compile validates both against the NodeEnv environment.
func validateFalcoResources(resources *service.FalcoResources, prefix string) error {
	var allErrs []error

	validateField := func(value, fieldPath string, validateQuantity func(string) error) {
		if _, err := resource.ParseQuantity(value); err == nil {
			if err2 := validateQuantity(value); err2 != nil {
				allErrs = append(allErrs, fmt.Errorf("%s: %w", fieldPath, err2))
			}
		} else {
			// Not a quantity — compile as an expr-lang expression to catch syntax/variable errors.
			if _, err2 := formula.CompileExpression(value); err2 != nil {
				allErrs = append(allErrs, fmt.Errorf("%s: invalid expression: %w", fieldPath, err2))
			}
		}
	}

	// Validate Requests
	if resources.Requests != nil {
		if resources.Requests.Cpu != nil {
			validateField(*resources.Requests.Cpu, prefix+".requests.cpu", validateCPUQuantity)
		}
		if resources.Requests.Memory != nil {
			validateField(*resources.Requests.Memory, prefix+".requests.memory", validateMemoryQuantity)
		}
	}

	// Validate Limits
	if resources.Limits != nil {
		if resources.Limits.Cpu != nil {
			validateField(*resources.Limits.Cpu, prefix+".limits.cpu", validateCPUQuantity)
		}
		if resources.Limits.Memory != nil {
			validateField(*resources.Limits.Memory, prefix+".limits.memory", validateMemoryQuantity)
		}
	}

	// Validate that requests <= limits (only for plain quantities; expressions are skipped)
	if resources.Requests != nil && resources.Limits != nil {
		if resources.Requests.Cpu != nil && resources.Limits.Cpu != nil {
			_, reqErr := resource.ParseQuantity(*resources.Requests.Cpu)
			_, limErr := resource.ParseQuantity(*resources.Limits.Cpu)
			if reqErr == nil && limErr == nil {
				if err := validateRequestNotGreaterThanLimit(*resources.Requests.Cpu, *resources.Limits.Cpu); err != nil {
					allErrs = append(allErrs, fmt.Errorf("%s: cpu request must be less than or equal to limit: %w", prefix, err))
				}
			}
		}
		if resources.Requests.Memory != nil && resources.Limits.Memory != nil {
			_, reqErr := resource.ParseQuantity(*resources.Requests.Memory)
			_, limErr := resource.ParseQuantity(*resources.Limits.Memory)
			if reqErr == nil && limErr == nil {
				if err := validateRequestNotGreaterThanLimit(*resources.Requests.Memory, *resources.Limits.Memory); err != nil {
					allErrs = append(allErrs, fmt.Errorf("%s: memory request must be less than or equal to limit: %w", prefix, err))
				}
			}
		}
	}

	if len(allErrs) > 0 {
		return errors.Join(allErrs...)
	}

	return nil
}

// validateFalcoEngineConfig validates a FalcoEngineConfig under the given field path prefix.
func validateFalcoEngineConfig(cfg *service.FalcoEngineConfig, prefix string) error {
	var allErrs []error

	if cfg.CpusForEachBuffer != nil {
		v := *cfg.CpusForEachBuffer
		if v < 1 || v > 64 {
			allErrs = append(allErrs, fmt.Errorf("%s.cpusForEachBuffer: must be between 1 and 64, got %d", prefix, v))
		}
	}

	if cfg.BufSizePreset != nil {
		v := *cfg.BufSizePreset
		if v < 1 || v > 10 {
			allErrs = append(allErrs, fmt.Errorf("%s.bufSizePreset: must be between 1 and 10, got %d", prefix, v))
		}
	}

	if len(allErrs) > 0 {
		return errors.Join(allErrs...)
	}
	return nil
}

// validateCPUQuantity validates a CPU resource quantity string
func validateCPUQuantity(quantityStr string) error {
	quantity, err := resource.ParseQuantity(quantityStr)
	if err != nil {
		return fmt.Errorf("invalid CPU format: %w", err)
	}

	if quantity.Sign() <= 0 {
		return fmt.Errorf("CPU must be a positive value, got: %s", quantityStr)
	}

	cpuMillis := quantity.MilliValue()
	if cpuMillis > 1000000 {
		return fmt.Errorf("CPU is unreasonably large (max 1000 cores), got: %s", quantityStr)
	}

	return nil
}

// validateMemoryQuantity validates a memory resource quantity string
func validateMemoryQuantity(quantityStr string) error {
	quantity, err := resource.ParseQuantity(quantityStr)
	if err != nil {
		return fmt.Errorf("invalid memory format: %w", err)
	}

	if quantity.Sign() <= 0 {
		return fmt.Errorf("memory must be a positive value, got: %s", quantityStr)
	}

	memoryBytes := quantity.Value()
	if memoryBytes < 1024*1024 {
		return fmt.Errorf("memory is too small (minimum 1Mi), got: %s", quantityStr)
	}

	if memoryBytes > 1024*1024*1024*1024 {
		return fmt.Errorf("memory is unreasonably large (max 1Ti), got: %s", quantityStr)
	}

	return nil
}

// validateRequestNotGreaterThanLimit validates that a resource request is not greater than its limit
// This properly handles different units (e.g., MiB vs GiB, millicores vs cores)
func validateRequestNotGreaterThanLimit(requestStr, limitStr string) error {
	request, err := resource.ParseQuantity(requestStr)
	if err != nil {
		return fmt.Errorf("invalid request format: %w", err)
	}

	limit, err := resource.ParseQuantity(limitStr)
	if err != nil {
		return fmt.Errorf("invalid limit format: %w", err)
	}

	if request.Cmp(limit) > 0 {
		return fmt.Errorf("request %s is greater than limit %s", requestStr, limitStr)
	}

	return nil
}

// findExtension returns shoot-falco-service extension.
func (s *shoot) findExtension(obj client.Object) *core.Extension {
	var extensions []core.Extension
	switch o := obj.(type) {
	case *core.Shoot:
		if o == nil {
			return nil
		}
		extensions = o.Spec.Extensions
	case *core.Seed:
		if o == nil {
			return nil
		}
		extensions = o.Spec.Extensions
	default:
		return nil
	}
	for i := range extensions {
		if extensions[i].Type == constants.ExtensionType {
			return &extensions[i]
		}
	}
	return nil
}

func (s *shoot) extractFalcoConfig(obj client.Object) (*service.FalcoServiceConfig, error) {
	if obj == nil {
		return nil, fmt.Errorf("resource pointer was nil")
	}

	ext := s.findExtension(obj)
	if ext != nil && ext.ProviderConfig != nil {
		falcoConfig := &service.FalcoServiceConfig{}
		if _, _, err := s.decoder.Decode(ext.ProviderConfig.Raw, nil, falcoConfig); err != nil {
			return nil, fmt.Errorf("failed to decode %s provider config: %w", ext.Type, err)
		}
		return falcoConfig, nil
	}
	return nil, nil
}

func (s *shoot) extractFalcoConfigFromGarden(garden *operatorv1alpha1.Garden) (*service.FalcoServiceConfig, error) {
	if garden == nil {
		return nil, fmt.Errorf("resource pointer was nil")
	}
	for i := range garden.Spec.Extensions {
		if garden.Spec.Extensions[i].Type == constants.ExtensionType {
			ext := &garden.Spec.Extensions[i]
			if ext.ProviderConfig != nil {
				falcoConfig := &service.FalcoServiceConfig{}
				if _, _, err := s.decoder.Decode(ext.ProviderConfig.Raw, nil, falcoConfig); err != nil {
					return nil, fmt.Errorf("failed to decode %s provider config: %w", ext.Type, err)
				}
				return falcoConfig, nil
			}
		}
	}
	return nil, nil
}

func (s *shoot) verifyNamespaceEligibility(ctx context.Context, namespace string) (bool, error) {
	return s.checkNamespaceAnnotation(ctx, namespace, constants.AlwaysEnabledNamespaces[:], constants.NamespaceEnableAnnotation)
}

func (s *shoot) verifyNamespaceEligibilityForCentralLogging(ctx context.Context, namespace string) (bool, error) {
	return s.checkNamespaceAnnotation(ctx, namespace, constants.CentralLoggingAllowedNamespaces[:], constants.NamespaceCentralLoggingAnnotation)
}

// checkNamespaceAnnotation checks if a namespace is in the alwaysAllowed list or has the given annotation set to true.
func (s *shoot) checkNamespaceAnnotation(ctx context.Context, namespace string, alwaysAllowed []string, annotation string) (bool, error) {
	if slices.Contains(alwaysAllowed, namespace) {
		return true, nil
	}

	ns := &corev1.Namespace{}
	if err := s.client.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return false, fmt.Errorf("failed to get namespace %s: %w", namespace, err)
	}

	val, ok := ns.Annotations[annotation]
	if !ok {
		return false, nil
	}

	enabled, err := strconv.ParseBool(val)
	if err != nil {
		return false, nil
	}
	return enabled, nil
}

func isCentralLoggingEnabled(falcoConf *service.FalcoServiceConfig) bool {
	if len(falcoConf.Destinations) > 0 {
		for _, dest := range falcoConf.Destinations {
			if dest.Name == constants.FalcoEventDestinationCentral {
				return true
			}
		}
	}
	return false
}

// ValidateForGarden validates a FalcoServiceConfig in the context of a Garden object.
// Called from the lifecycle actuator because no admission webhook runs for garden-class extensions.
func ValidateForGarden(ctx context.Context, falcoConf *service.FalcoServiceConfig, garden *operatorv1alpha1.Garden, globalDefaultDestinations []config.GlobalDefaultDestination) error {
	s := &shoot{
		globalDefaultKeys: confighelper.GlobalDefaultKeyMap(globalDefaultDestinations),
	}
	allErrs := []error{}
	if err := s.verifyEventDestinationsGarden(falcoConf, garden); err != nil {
		allErrs = append(allErrs, err)
	}
	if err := verifySeedGardenFalcoConfig(falcoConf); err != nil {
		allErrs = append(allErrs, err)
	}
	return errors.Join(allErrs...)
}

// ValidateForSeed validates a FalcoServiceConfig in the context of a Seed object.
// Called from the lifecycle actuator because the admission webhook may not run for seed-class extensions.
func ValidateForSeed(ctx context.Context, falcoConf *service.FalcoServiceConfig, seed *gardencorev1beta1.Seed, globalDefaultDestinations []config.GlobalDefaultDestination) error {
	s := &shoot{
		globalDefaultKeys: confighelper.GlobalDefaultKeyMap(globalDefaultDestinations),
	}
	resources := toNamedResourceRefs(seed.Spec.Resources)
	allErrs := []error{}
	if err := verifyFalcoVersion(falcoConf, falcoConf); err != nil {
		allErrs = append(allErrs, err)
	}
	if err := verifyRules(falcoConf, resources); err != nil {
		allErrs = append(allErrs, err)
	}
	if err := s.verifyEventDestinationsCommon(falcoConf, resources, constants.AllowedDestinationsSeed); err != nil {
		allErrs = append(allErrs, err)
	}
	if err := verifySeedGardenFalcoConfig(falcoConf); err != nil {
		allErrs = append(allErrs, err)
	}
	return errors.Join(allErrs...)
}

// verifySeedGardenFalcoConfig rejects adaptive-resources configuration that cannot be
// honored on a seed or garden ("soil"/runtime) cluster, which has no Gardener worker pools:
//   - WorkerPoolResources / WorkerPoolEngineConfig are keyed by worker-pool name and are
//     meaningless without pools.
//   - Resources cpu/memory values must be plain Kubernetes quantities; formula expressions
//     (e.g. "NodeCPU < 2 ? 200 : 400") can only be evaluated against per-pool machine-type
//     capacity, which does not exist here.
//
// Global EngineConfig and plain-quantity Resources are allowed.
func verifySeedGardenFalcoConfig(falcoConf *service.FalcoServiceConfig) error {
	if falcoConf == nil || falcoConf.FalcoConfig == nil {
		return nil
	}
	fc := falcoConf.FalcoConfig
	allErrs := []error{}

	if len(fc.WorkerPoolResources) > 0 {
		allErrs = append(allErrs, fmt.Errorf("falcoConfig.workerPoolResources is not supported on seed/garden deployments: there are no worker pools"))
	}
	if len(fc.WorkerPoolEngineConfig) > 0 {
		allErrs = append(allErrs, fmt.Errorf("falcoConfig.workerPoolEngineConfig is not supported on seed/garden deployments: there are no worker pools"))
	}
	if fc.Resources != nil {
		for field, value := range falcoResourceValues(fc.Resources) {
			if value == "" {
				continue
			}
			if _, err := resource.ParseQuantity(value); err != nil {
				allErrs = append(allErrs, fmt.Errorf(
					"falcoConfig.resources.%s must be a plain quantity on seed/garden deployments (got %q): resource formulas require worker-pool node capacity, which does not exist here",
					field, value))
			}
		}
	}
	return errors.Join(allErrs...)
}

// falcoResourceValues flattens a FalcoResources into a field-path→value map for validation.
func falcoResourceValues(r *service.FalcoResources) map[string]string {
	out := map[string]string{}
	add := func(prefix string, rv *service.ResourceValues) {
		if rv == nil {
			return
		}
		if rv.Cpu != nil {
			out[prefix+".cpu"] = *rv.Cpu
		}
		if rv.Memory != nil {
			out[prefix+".memory"] = *rv.Memory
		}
	}
	add("requests", r.Requests)
	add("limits", r.Limits)
	return out
}

// ValidateForShoot validates an (already extracted) FalcoServiceConfig for a shoot.
// It is called inline from the lifecycle actuator so the config is still validated when no
// admission webhook is deployed. It covers the config-correctness checks (version, rules,
// destinations, resources) but NOT the admission-only policy checks (restricted usage /
// centralized logging), which depend on admission options the controller does not have.
func ValidateForShoot(ctx context.Context, falcoConf *service.FalcoServiceConfig, resources []gardencorev1beta1.NamedResourceReference, globalDefaultDestinations []config.GlobalDefaultDestination) error {
	s := &shoot{
		globalDefaultKeys: confighelper.GlobalDefaultKeyMap(globalDefaultDestinations),
	}
	namedRefs := toNamedResourceRefs(resources)
	allErrs := []error{}
	if err := verifyFalcoVersion(falcoConf, falcoConf); err != nil {
		allErrs = append(allErrs, err)
	}
	if err := verifyRules(falcoConf, namedRefs); err != nil {
		allErrs = append(allErrs, err)
	}
	if err := s.verifyEventDestinationsCommon(falcoConf, namedRefs, constants.AllowedDestinations); err != nil {
		allErrs = append(allErrs, err)
	}
	if err := verifyFalcoConfigResources(falcoConf); err != nil {
		allErrs = append(allErrs, err)
	}
	return errors.Join(allErrs...)
}
