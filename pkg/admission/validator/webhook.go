// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package validator

import (
	extensionswebhook "github.com/gardener/gardener/extensions/pkg/webhook"
	"github.com/gardener/gardener/pkg/apis/core"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/apis/config"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/profile"
)

const (
	// ValidatorName is a common name for a validation webhook.
	ValidatorName = "validator"
	// ValidatorPath is a common path for a validation webhook.
	ValidatorPath = "/webhooks/validate"
)

var loggerInstance = log.Log.WithName("shoot-falco-service-validator-webhook")

// New creates a new webhook that validates Shoot resources.
func New(mgr manager.Manager, profileManager *profile.FalcoProfileManager, globalDefaults []config.GlobalDefaultDestination) (*extensionswebhook.Webhook, error) {
	loggerInstance.Info("Setting up webhook", "name", ValidatorName)

	// Keep a concrete reference to the validator so the warning decorator can reuse its
	// decoder and Falco config extraction to detect deprecated destinations.
	validator := NewShootValidatorWithOption(mgr, profileManager, &DefaultFalcoWebhookOptions, globalDefaults)

	wh, err := extensionswebhook.New(mgr, extensionswebhook.Args{
		Name: ValidatorName,
		Path: ValidatorPath,
		Validators: map[extensionswebhook.Validator][]extensionswebhook.Type{
			validator: {
				{Obj: &core.Shoot{}},
				{Obj: &core.Seed{}},
			},
		},
		Target: extensionswebhook.TargetSeed,
		ObjectSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"extensions.extensions.gardener.cloud/shoot-falco-service": "true"},
		},
	})
	if err != nil {
		return nil, err
	}

	// Decorate the handler so that accepted (allowed) requests still surface user-facing
	// admission warnings for deprecated, no-op event destinations such as "central".
	if s, ok := validator.(*shoot); ok && wh.Webhook != nil && wh.Webhook.Handler != nil {
		wh.Webhook.Handler = newWarningHandler(wh.Webhook.Handler, s)
	}

	return wh, nil
}
