// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package maintenance

import (
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/admission/mutator"
	"github.com/gardener/gardener-extension-shoot-falco-service/pkg/profile"
)

// SetMutator sets the mutator on the reconciler (test-only export).
func (r *Reconciler) SetMutator(m *mutator.Shoot) {
	r.mutator = m
}

// SetProfileManager sets the profile manager on the reconciler (test-only export).
func (r *Reconciler) SetProfileManager(pm *profile.FalcoProfileManager) {
	r.profileManager = pm
}
